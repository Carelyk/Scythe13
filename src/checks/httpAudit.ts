import type { AuditContext, AuditRequestOptions, AuditRequestResult } from '../auditContext';
import type { CatalogCheck, CheckResult, EvidenceItem } from '../types';
import { buildTargetUrl, parseAllowedTarget, type AllowedTarget } from '../guard';
import { getHeader, getHeaders, type PinnedResponse } from '../httpClient';
import { BudgetError, StopError } from '../rateLimiter';
import {
  analyzeRobots,
  directoryListingSignature,
  dsStoreSignature,
  envSignature,
  evaluateAllow,
  evaluateCookies,
  evaluateCors,
  parseSetCookie,
  evaluateCsp,
  evaluateFrameOptions,
  evaluateHsts,
  evaluateReferrerPolicy,
  evaluateServerHeaders,
  evaluateXcto,
  gitHeadSignature,
  sanitizeHeaders,
  type CorsProbe,
  type Evaluation,
} from '../httpChecks';

const CORS_TEST_ORIGINS = [
  'https://pentest-origin-a.invalid',
  'https://pentest-origin-b.invalid',
];

interface CheckState {
  allowed: AllowedTarget;
  baseline?: AuditRequestResult;
  baselineError?: string;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function isControlError(error: unknown): boolean {
  return error instanceof StopError || error instanceof BudgetError || (error instanceof Error && error.name === 'StopError');
}

function redirectNote(response: PinnedResponse): string | undefined {
  if (response.redirects.length === 0) return undefined;
  return response.redirects
    .map((hop) => `${hop.from} -> ${hop.location} (${hop.allowed ? 'in scope' : 'blocked, outside scope'})`)
    .join('; ');
}

function evidenceFor(
  state: CheckState,
  requestResult: AuditRequestResult,
  label: string,
  signature?: string,
  note?: string,
  observation?: string,
): EvidenceItem {
  return {
    label,
    request: requestResult.evidenceRequest,
    response: {
      status: requestResult.response.status,
      headers: sanitizeHeaders(requestResult.response.headerEntries),
      ...(signature ? { signature } : {}),
      ...(note ? { note } : {}),
    },
    ...(observation ? { observation } : {}),
  };
}

// Only parsed cookie attributes are kept on the job. Cookie values are
// discarded immediately and are never included in artifacts or API responses.
function collectCookies(ctx: AuditContext, requestResult: AuditRequestResult): void {
  const cookies = requestResult.response.setCookies.length > 0
    ? requestResult.response.setCookies
    : getHeaders(requestResult.response.headerEntries, 'set-cookie');
  for (const raw of cookies) {
    const observation = parseSetCookie(raw);
    const exists = ctx.job.cookieObservations.some((item) => item.sanitized === observation.sanitized);
    if (!exists) ctx.job.cookieObservations.push(observation);
  }
}

function cookieEvidence(ctx: AuditContext, state: CheckState): EvidenceItem[] {
  const evidence: EvidenceItem[] = [];
  const seen = new Set<string>();
  const add = (item: EvidenceItem) => {
    const hasCookie = (item.response?.headers || []).some(([key]) => key.toLowerCase() === 'set-cookie');
    if (!hasCookie) return;
    const fingerprint = JSON.stringify(item);
    if (seen.has(fingerprint)) return;
    seen.add(fingerprint);
    evidence.push(item);
  };
  for (const result of Object.values(ctx.job.results)) {
    for (const item of result.evidence) add(item);
  }
  if (state.baseline) add(evidenceFor(state, state.baseline, 'baseline response'));
  return evidence;
}

async function tryRequest(ctx: AuditContext, state: CheckState, options: AuditRequestOptions): Promise<{ ok: true; value: AuditRequestResult } | { ok: false; error: string }> {
  try {
    const value = await ctx.request(options);
    collectCookies(ctx, value);
    return { ok: true, value };
  } catch (error) {
    if (isControlError(error)) throw error;
    return { ok: false, error: errorMessage(error) };
  }
}

function baseResult(check: CatalogCheck, status: CheckResult['status'], summary: string, evidence: EvidenceItem[], extra?: { reason?: string; notes?: string[] }): CheckResult {
  return {
    checkId: check.id,
    status,
    ranAt: new Date().toISOString(),
    summary,
    ...(extra?.reason ? { reason: extra.reason } : {}),
    notes: extra?.notes ?? [],
    evidence,
  };
}

function evaluateBaselineHeaderCheck(check: CatalogCheck, state: CheckState, ctx: AuditContext, evaluate: (headers: Array<[string, string]>) => Evaluation): CheckResult {
  if (!state.baseline) {
    const reason = `${check.alasan_tidak_bisa_diuji}${state.baselineError ? ` (${state.baselineError})` : ''}`;
    return baseResult(check, 'TIDAK BISA DIUJI', reason, [], { reason });
  }
  const evaluation = evaluate(state.baseline.response.headerEntries);
  const note = redirectNote(state.baseline.response);
  const evidence = [evidenceFor(state, state.baseline, 'baseline response', undefined, note)];
  return baseResult(check, evaluation.status, evaluation.detail, evidence);
}

async function runCheck(check: CatalogCheck, state: CheckState, ctx: AuditContext): Promise<CheckResult> {
  const { allowed } = state;

  if (check.id === 'A1') {
    const label = 'A1 /.git/HEAD';
    const attempted = await tryRequest(ctx, state, { method: 'GET', checkPath: '/.git/HEAD', label });
    if (!attempted.ok) {
      const reason = `${check.alasan_tidak_bisa_diuji} (${attempted.error})`;
      return baseResult(check, 'TIDAK BISA DIUJI', reason, [], { reason });
    }
    const res = attempted.value.response;
    const matched = res.status === 200 && gitHeadSignature(res.body);
    const evidence = [evidenceFor(state, attempted.value, label, matched ? 'git_head_ref' : 'no_match', 'response body withheld; signature evaluated only', redirectNote(res))];
    const summary = matched
      ? 'HTTP 200 with git HEAD ref signature at /.git/HEAD'
      : `No git HEAD signature at /.git/HEAD (HTTP ${res.status})`;
    return baseResult(check, matched ? 'TEMUAN' : 'BERSIH', summary, evidence, { notes: [redirectNote(res) || ''].filter(Boolean) });
  }

  if (check.id === 'A2') {
    const label = 'A2 /.env';
    const attempted = await tryRequest(ctx, state, { method: 'GET', checkPath: '/.env', label });
    if (!attempted.ok) {
      const reason = `${check.alasan_tidak_bisa_diuji} (${attempted.error})`;
      return baseResult(check, 'TIDAK BISA DIUJI', reason, [], { reason });
    }
    const res = attempted.value.response;
    const signature = res.status === 200 ? envSignature(res.body) : { matched: false, lines: 0 };
    const note = 'response body withheld; secret values were never stored or printed';
    const evidence = [evidenceFor(state, attempted.value, label, signature.matched ? 'env_assignments' : 'no_match', note, redirectNote(res))];
    const summary = signature.matched
      ? `HTTP 200 with environment assignment signature at /.env (${signature.lines} assignment line(s), values withheld)`
      : `No environment assignment signature at /.env (HTTP ${res.status})`;
    return baseResult(check, signature.matched ? 'TEMUAN' : 'BERSIH', summary, evidence);
  }

  if (check.id === 'A3') {
    const label = 'A3 /.DS_Store';
    const attempted = await tryRequest(ctx, state, { method: 'GET', checkPath: '/.DS_Store', label });
    if (!attempted.ok) {
      const reason = `${check.alasan_tidak_bisa_diuji} (${attempted.error})`;
      return baseResult(check, 'TIDAK BISA DIUJI', reason, [], { reason });
    }
    const res = attempted.value.response;
    const matched = res.status === 200 && dsStoreSignature(res.body);
    const evidence = [evidenceFor(state, attempted.value, label, matched ? 'ds_store_magic' : 'no_match', 'response body withheld; magic bytes evaluated only', redirectNote(res))];
    const summary = matched
      ? 'HTTP 200 with .DS_Store magic signature'
      : `No .DS_Store magic signature at /.DS_Store (HTTP ${res.status})`;
    return baseResult(check, matched ? 'TEMUAN' : 'BERSIH', summary, evidence);
  }

  if (check.id === 'A4') {
    const label = 'A4 /robots.txt';
    const attempted = await tryRequest(ctx, state, { method: 'GET', checkPath: '/robots.txt', label });
    if (!attempted.ok) {
      const reason = `${check.alasan_tidak_bisa_diuji} (${attempted.error})`;
      return baseResult(check, 'TIDAK BISA DIUJI', reason, [], { reason });
    }
    const res = attempted.value.response;
    if (res.status !== 200) {
      const evidence = [evidenceFor(state, attempted.value, label, undefined, `robots.txt returned HTTP ${res.status}`, redirectNote(res))];
      return baseResult(check, 'BERSIH', `robots.txt absent (HTTP ${res.status}); no paths disclosed`, evidence);
    }
    const analysis = analyzeRobots(res.body.toString('utf8'));
    if (!analysis.looksLikeRobots) {
      const evidence = [evidenceFor(state, attempted.value, label, undefined, 'HTTP 200 without Disallow/Allow directives')];
      return baseResult(check, 'BERSIH', 'HTTP 200 response contains no robots directives', evidence);
    }
    const note = `paths listed (not visited): ${analysis.paths.join(', ')}`;
    const evidence = [evidenceFor(state, attempted.value, label, analysis.sensitivePaths.length > 0 ? 'sensitive_disallow' : 'disallow_only', note)];
    if (analysis.sensitivePaths.length > 0) {
      return baseResult(check, 'TEMUAN', `robots.txt lists sensitive Disallow paths: ${analysis.sensitivePaths.join(', ')}`, evidence, { notes: ['Listed paths were not requested.'] });
    }
    return baseResult(check, 'BERSIH', `robots.txt lists no sensitive Disallow paths (${analysis.paths.length} path(s) recorded, not visited)`, evidence);
  }

  if (check.id === 'B1') {
    return evaluateBaselineHeaderCheck(check, state, ctx, (headers) => evaluateCsp(getHeader(headers, 'content-security-policy')));
  }
  if (check.id === 'B2') {
    if (allowed.scheme !== 'https') {
      const reason = check.alasan_tidak_bisa_diuji;
      return baseResult(check, 'TIDAK BISA DIUJI', reason, [], { reason });
    }
    return evaluateBaselineHeaderCheck(check, state, ctx, (headers) => evaluateHsts(getHeader(headers, 'strict-transport-security')));
  }
  if (check.id === 'B3') {
    return evaluateBaselineHeaderCheck(check, state, ctx, (headers) =>
      evaluateFrameOptions(getHeader(headers, 'x-frame-options'), getHeader(headers, 'content-security-policy')));
  }
  if (check.id === 'B4') {
    return evaluateBaselineHeaderCheck(check, state, ctx, (headers) => evaluateXcto(getHeader(headers, 'x-content-type-options')));
  }
  if (check.id === 'B5') {
    return evaluateBaselineHeaderCheck(check, state, ctx, (headers) => evaluateReferrerPolicy(getHeader(headers, 'referrer-policy')));
  }
  if (check.id === 'B6') {
    const evidence: EvidenceItem[] = [];
    const probes: CorsProbe[] = [];
    let failures = 0;
    for (const origin of CORS_TEST_ORIGINS) {
      const label = `B6 CORS probe Origin: ${origin}`;
      const attempted = await tryRequest(ctx, state, {
        method: 'GET',
        checkPath: '',
        headers: { Origin: origin },
        follow: true,
        label,
      });
      if (!attempted.ok) {
        failures += 1;
        evidence.push({
          label,
          request: { method: 'GET', url: buildTargetUrl(allowed, ''), headers: { Origin: origin } },
          observation: `request failed: ${attempted.error}`,
        });
        continue;
      }
      const res = attempted.value.response;
      probes.push({
        origin,
        acao: getHeader(res.headerEntries, 'access-control-allow-origin'),
        acac: getHeader(res.headerEntries, 'access-control-allow-credentials'),
      });
      evidence.push(evidenceFor(state, attempted.value, label, undefined, undefined, redirectNote(res)));
    }
    if (failures > 0) {
      const reason = `${check.alasan_tidak_bisa_diuji} (${failures} of ${CORS_TEST_ORIGINS.length} probes failed)`;
      return baseResult(check, 'TIDAK BISA DIUJI', reason, evidence, { reason });
    }
    const evaluation = evaluateCors(probes);
    return baseResult(check, evaluation.status, evaluation.detail, evidence);
  }
  if (check.id === 'B7') {
    const cookies = ctx.job.cookieObservations;
    const evaluation = evaluateCookies(allowed.scheme, cookies);
    if (evaluation.status === 'TIDAK BISA DIUJI') {
      const reason = check.alasan_tidak_bisa_diuji;
      return baseResult(check, 'TIDAK BISA DIUJI', reason, [], { reason });
    }
    const names = cookies.map((cookie) => cookie.name);
    return baseResult(check, evaluation.status, evaluation.detail, cookieEvidence(ctx, state), {
      notes: [`Observed cookie names: ${names.join(', ')} (values redacted and not persisted)`],
    });
  }
  if (check.id === 'B8') {
    const label = 'B8 OPTIONS';
    const attempted = await tryRequest(ctx, state, { method: 'OPTIONS', checkPath: '', label });
    if (!attempted.ok) {
      const reason = `${check.alasan_tidak_bisa_diuji} (${attempted.error})`;
      return baseResult(check, 'TIDAK BISA DIUJI', reason, [], { reason });
    }
    const res = attempted.value.response;
    const allow = getHeader(res.headerEntries, 'allow');
    const evaluation = evaluateAllow(allow);
    const evidence = [evidenceFor(state, attempted.value, label, undefined, allow ? `Allow: ${allow}` : 'Allow header absent', redirectNote(res))];
    if (evaluation.status === 'TIDAK BISA DIUJI') {
      return baseResult(check, 'TIDAK BISA DIUJI', evaluation.detail, evidence, { reason: check.alasan_tidak_bisa_diuji });
    }
    return baseResult(check, evaluation.status, evaluation.detail, evidence);
  }
  if (check.id === 'B9') {
    const paths = check.paths ?? [];
    const evidence: EvidenceItem[] = [];
    const matched: string[] = [];
    const failures: string[] = [];
    for (const checkPath of paths) {
      const label = `B9 directory listing ${checkPath}`;
      const attempted = await tryRequest(ctx, state, { method: 'GET', checkPath, label });
      if (!attempted.ok) {
        failures.push(`${checkPath} (${attempted.error})`);
        evidence.push({
          label,
          request: { method: 'GET', url: buildTargetUrl(allowed, checkPath), headers: {} },
          observation: `request failed: ${attempted.error}`,
        });
        continue;
      }
      const res = attempted.value.response;
      const signature = res.status === 200 ? directoryListingSignature(res.body) : null;
      if (signature) matched.push(`${checkPath} (${signature})`);
      evidence.push(evidenceFor(state, attempted.value, label, signature || 'no_match', signature ? undefined : `HTTP ${res.status}; no directory listing signature`, redirectNote(res)));
    }
    if (matched.length > 0) {
      return baseResult(check, 'TEMUAN', `Directory listing signature found at ${matched.join(', ')}`, evidence, {
        notes: ['Only fixed catalog paths were requested; linked files were not fetched.'],
      });
    }
    if (failures.length > 0) {
      const reason = `${check.alasan_tidak_bisa_diuji} (failed: ${failures.join('; ')})`;
      return baseResult(check, 'TIDAK BISA DIUJI', reason, evidence, { reason });
    }
    return baseResult(check, 'BERSIH', `Checked ${paths.length} fixed catalog paths; no directory listing signature found`, evidence);
  }
  if (check.id === 'B10') {
    return evaluateBaselineHeaderCheck(check, state, ctx, (headers) =>
      evaluateServerHeaders(getHeader(headers, 'server'), getHeader(headers, 'x-powered-by')));
  }

  const reason = 'pemeriksaan belum diimplementasikan pada aplikasi';
  return baseResult(check, 'TIDAK BISA DIUJI', reason, [], { reason });
}

export async function runHttpAudit(ctx: AuditContext): Promise<void> {
  const target = parseAllowedTarget(ctx.job.scope.target);
  const state: CheckState = { allowed: target };
  const pending = ctx.catalog.checks.filter((check) => !ctx.job.results[check.id]);
  const baselineIds = new Set(['B1', 'B2', 'B3', 'B4', 'B5', 'B7', 'B10']);
  const needsBaseline = pending.some((check) => baselineIds.has(check.id));

  if (needsBaseline) {
    try {
      const baseline = await ctx.request({ method: 'GET', checkPath: '', follow: true, label: 'baseline' });
      state.baseline = baseline;
      collectCookies(ctx, baseline);
    } catch (error) {
      if (isControlError(error)) throw error;
      state.baselineError = errorMessage(error);
    }
  }

  for (const check of ctx.catalog.checks) {
    if (ctx.job.results[check.id]) continue;
    if (ctx.signal.aborted) throw new StopError();
    const result = await runCheck(check, state, ctx);
    await ctx.record(result);
  }
}
