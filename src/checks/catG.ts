import type { AuditContext } from '../auditContext';
import type { CheckModule, ModuleResult } from '../registry';
import type { EvidenceItem } from '../types';
import { bodyText, evidenceFromResult, header, safeExcerpt } from './helpers';
import { getApiProbes, tryRequest } from './shared';

function res(status: ModuleResult['status'], detail: string, evidence: EvidenceItem[], notes?: string[], reason?: string): ModuleResult {
  return { status, detail, evidence, ...(notes && notes.length > 0 ? { notes } : {}), ...(reason ? { reason } : {}) };
}

const G1_PROBES = 10;
const G1_PATH = '/api';

const G1: CheckModule = {
  id: 'G1',
  prasyarat: (ctx) => Boolean(ctx.allowed),
  async run(ctx) {
    const evidence: EvidenceItem[] = [];
    let limitedAt: number | undefined;
    let lastStatus = 0;
    let lastItem: EvidenceItem | undefined;
    let completed = 0;
    for (let i = 1; i <= G1_PROBES; i += 1) {
      const probe = await tryRequest(ctx, { path: G1_PATH, method: 'GET', follow: false, label: `rate limit probe ${i}`, checkId: 'G1' });
      if (!probe.ok) {
        return res('TIDAK BISA DIUJI', `Rate limit probe failed at request ${i}: ${probe.error}`, evidence.concat(lastItem ? [lastItem] : []), undefined, 'Probe request failed');
      }
      completed = i;
      lastStatus = probe.result.response.status;
      const retryAfter = header(probe.result, 'retry-after');
      const item = evidenceFromResult(`Rate limit probe ${i} (${G1_PATH})`, probe.result, {
        note: `status=${lastStatus}; retry-after=${retryAfter ?? 'absent'}`,
      });
      if (i === 1) evidence.push(item);
      lastItem = item;
      if (lastStatus === 429 || retryAfter !== undefined) {
        limitedAt = i;
        break;
      }
    }
    if (lastItem && !evidence.includes(lastItem)) evidence.push(lastItem);
    if (limitedAt !== undefined) {
      return res('BERSIH', `Rate limiting observed at request ${limitedAt} to ${G1_PATH} (status ${lastStatus})`, evidence);
    }
    if (completed === G1_PROBES) {
      return res('TEMUAN', `${G1_PROBES} rapid GET requests to ${G1_PATH} produced no 429 or Retry-After`, evidence);
    }
    return res('TIDAK BISA DIUJI', 'Rate limit probe did not complete', evidence, undefined, 'Probe request failed');
  },
};

const SENSITIVE_FIELD_RE = /(password|passwd|hash|salt|token|secret|api_key|nik|ktp|npwp|no_rekening|cvv|pin|internal_|is_admin|role|deleted_at)/i;

function collectFields(value: unknown, path: string, out: string[]): void {
  if (Array.isArray(value)) {
    for (const item of value) collectFields(item, `${path}[]`, out);
    return;
  }
  if (!value || typeof value !== 'object') return;
  for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
    const nextPath = path ? `${path}.${key}` : key;
    if (SENSITIVE_FIELD_RE.test(key)) out.push(nextPath);
    collectFields(child, nextPath, out);
  }
}

function parseJsonBody(text: string): unknown | undefined {
  const trimmed = text.trim();
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return undefined;
  try {
    return JSON.parse(trimmed);
  } catch {
    return undefined;
  }
}

const G2: CheckModule = {
  id: 'G2',
  prasyarat: (ctx) => Boolean(ctx.allowed),
  async run(ctx) {
    await getApiProbes(ctx);
    const evidence: EvidenceItem[] = [];
    const findings: string[] = [];
    const seen = new Set<string>();
    let jsonResponses = 0;
    for (const obs of ctx.observations) {
      if (/^(image|font|audio|video)\//i.test(obs.headerEntries.find(([key]) => key === 'content-type')?.[1] || '')) continue;
      if (obs.bodyText.length > 128 * 1024) continue;
      const parsed = parseJsonBody(obs.bodyText);
      if (parsed === undefined) continue;
      jsonResponses += 1;
      const fields: string[] = [];
      collectFields(parsed, '', fields);
      const unique = Array.from(new Set(fields));
      if (unique.length === 0) continue;
      const key = `${obs.url}|${unique.join(',')}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push(`${obs.url}: ${unique.join(', ')}`);
      if (evidence.length < 8) {
        evidence.push({
          label: `JSON response fields from ${obs.url}`,
          request: { method: obs.method, url: obs.url, headers: {} },
          response: { status: obs.status, headers: [], note: `sensitive field names=${unique.join(', ')}` },
          observation: `field names only; values omitted`,
        });
      }
    }
    if (findings.length > 0) {
      return res('TEMUAN', `Excessive data exposure field names observed: ${findings.join('; ')}`, evidence);
    }
    if (jsonResponses === 0) {
      return res('TIDAK BISA DIUJI', 'No JSON response was observed from unauthenticated catalog GET probes', [], undefined, 'Endpoint publik mengembalikan JSON');
    }
    return res('BERSIH', `${jsonResponses} JSON response(s) observed; no sensitive field name matched`, evidence);
  },
};

const G5: CheckModule = {
  id: 'G5',
  prasyarat: (ctx) => Boolean(ctx.allowed),
  async run(ctx) {
    const path = '/graphql';
    const query = encodeURIComponent('{__schema{types{name}}}');
    const probe = await tryRequest(ctx, { path: `${path}?query=${query}`, method: 'GET', follow: false, label: 'GraphQL introspection query', checkId: 'G5' });
    if (!probe.ok) return res('TIDAK BISA DIUJI', `GraphQL probe failed: ${probe.error}`, [], [probe.error], 'Probe request failed');
    const status = probe.result.response.status;
    const text = bodyText(probe.result.response);
    const parsed = parseJsonBody(text) as Record<string, unknown> | undefined;
    const evidence = [evidenceFromResult(`GET ${path}?query={__schema{types{name}}}`, probe.result, {
      note: `status=${status}; json=${parsed !== undefined}; body excerpt=${safeExcerpt(text, 160)}`,
      bodyExcerpt: safeExcerpt(text, 200),
    })];
    if (parsed === undefined) {
      return res('TIDAK BISA DIUJI', `GraphQL endpoint not detected at ${path} (status ${status}, non-JSON response)`, evidence, undefined, 'Endpoint GraphQL terdeteksi');
    }
    const data = parsed.data as Record<string, unknown> | undefined;
    if ((data && typeof data === 'object' && '__schema' in data) || (parsed.data !== undefined && JSON.stringify(parsed.data).includes('__schema'))) {
      return res('TEMUAN', 'GraphQL introspection is enabled and returned __schema', evidence);
    }
    if (parsed.errors !== undefined || status === 400 || status === 401 || status === 403) {
      return res('BERSIH', `GraphQL endpoint responded but did not return __schema (status ${status})`, evidence);
    }
    return res('BERSIH', `GraphQL endpoint responded without __schema (status ${status})`, evidence);
  },
};

function looksLikeLoginPage(text: string): boolean {
  return /<form[^>]*>[\s\S]{0,2000}(?:type=["']password["']|name=["']password["'])/i.test(text) || /\b(login|sign in|masuk)\b/i.test(text.slice(0, 400));
}

const G6: CheckModule = {
  id: 'G6',
  prasyarat: (ctx) => Boolean(ctx.allowed),
  async run(ctx) {
    const probes = await getApiProbes(ctx);
    const evidence: EvidenceItem[] = [];
    const hits: string[] = [];
    for (const probe of probes.results) {
      const result = probe.result;
      const text = bodyText(result.response);
      const status = result.response.status;
      let hasData = false;
      if (status === 200) {
        const parsed = parseJsonBody(text);
        if (parsed !== undefined) {
          hasData = Array.isArray(parsed) ? parsed.length > 0 : typeof parsed === 'object' && parsed !== null && Object.keys(parsed as object).length > 0;
        } else {
          hasData = text.trim().length > 0 && !looksLikeLoginPage(text);
        }
      }
      if (hasData) hits.push(`${probe.path} (status ${status})`);
      evidence.push(evidenceFromResult(`Unauthenticated GET ${probe.path}`, result, {
        note: `status=${status}; data=${hasData ? 'present' : 'none'}`,
      }));
    }
    if (hits.length > 0) {
      return res('TEMUAN', `Unauthenticated catalog endpoints returned data: ${hits.join(', ')}`, evidence);
    }
    if (probes.errors.length > 0 || evidence.length === 0) {
      return res('TIDAK BISA DIUJI', `API probes incomplete: ${probes.errors.map((item) => `${item.path}: ${item.error}`).join('; ') || 'no responses'}`, evidence, undefined, 'Probe request failed');
    }
    return res('BERSIH', `All ${evidence.length} unauthenticated catalog API probes were rejected or returned no data`, evidence);
  },
};

export const modulesG: CheckModule[] = [G1, G2, G5, G6];
