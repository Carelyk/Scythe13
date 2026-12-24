import type { CheckModule, ModuleResult } from '../registry';
import type { EvidenceItem } from '../types';
import { bodyText, evidenceFromResult, header, headers, safeExcerpt } from './helpers';
import { getBaseline, getProbeErrors, tryRequest } from './shared';
import { maskAbsolutePath } from '../redact';

function res(status: ModuleResult['status'], detail: string, evidence: EvidenceItem[], notes?: string[], reason?: string): ModuleResult {
  return { status, detail, evidence, ...(notes && notes.length > 0 ? { notes } : {}), ...(reason ? { reason } : {}) };
}

const B1: CheckModule = {
  id: 'B1',
  prasyarat: (ctx) => Boolean(ctx.allowed),
  async run(ctx) {
    const base = await getBaseline(ctx);
    if (!base.ok) return res('TIDAK BISA DIUJI', `Baseline request failed: ${base.error}`, [], [base.error], 'Probe request failed');
    const result = base.result;
    const entries = result.response.headerEntries;
    const issues: string[] = [];
    const csp = header(result, 'content-security-policy');
    if (!csp) {
      issues.push('Content-Security-Policy missing');
    } else {
      const hasNonceOrHash = /'(?:nonce-|sha(?:256|384|512)-)/i.test(csp);
      if (/unsafe-eval/i.test(csp)) issues.push('CSP allows unsafe-eval');
      if (/unsafe-inline/i.test(csp) && !hasNonceOrHash) issues.push('CSP allows unsafe-inline without nonce or hash');
    }
    const isHttps = ctx.allowed?.scheme === 'https';
    if (isHttps && !header(result, 'strict-transport-security')) issues.push('Strict-Transport-Security missing on HTTPS target');
    const xfo = header(result, 'x-frame-options');
    const frameAncestors = csp ? /frame-ancestors/i.test(csp) : false;
    if (!xfo && !frameAncestors) issues.push('X-Frame-Options missing and CSP has no frame-ancestors');
    const xcto = header(result, 'x-content-type-options');
    if (!xcto || xcto.trim().toLowerCase() !== 'nosniff') issues.push('X-Content-Type-Options missing or not nosniff');
    if (!header(result, 'referrer-policy')) issues.push('Referrer-Policy missing');
    const evidence = [evidenceFromResult('GET / baseline response headers', result, {
      note: `CSP=${csp ? 'present' : 'absent'}; XFO=${xfo ? 'present' : 'absent'}; XCTO=${xcto || 'absent'}; Referrer-Policy=${header(result, 'referrer-policy') || 'absent'}`,
    })];
    if (issues.length > 0) return res('TEMUAN', `Security header issues: ${issues.join('; ')}`, evidence);
    return res('BERSIH', 'CSP, frame protection, nosniff, and Referrer-Policy are present and not weak; HSTS checked only for HTTPS', evidence);
  },
};

const CORS_ORIGINS = ['https://probe-a.invalid', 'https://probe-b.invalid'];

const B2: CheckModule = {
  id: 'B2',
  prasyarat: (ctx) => Boolean(ctx.allowed),
  async run(ctx) {
    const evidence: EvidenceItem[] = [];
    const errors: string[] = [];
    let reflectedWithCredentials = false;
    let reflectedWithoutCredentials = false;
    let wildcard = false;
    for (const origin of CORS_ORIGINS) {
      const probe = await tryRequest(ctx, { path: '/', method: 'GET', headers: { Origin: origin }, follow: false, label: `CORS probe ${origin}`, checkId: 'B2' });
      if (!probe.ok) {
        errors.push(`${origin}: ${probe.error}`);
        continue;
      }
      const acao = header(probe.result, 'access-control-allow-origin');
      const acac = header(probe.result, 'access-control-allow-credentials');
      const reflective = acao === origin;
      const credentials = (acac || '').trim().toLowerCase() === 'true';
      if (reflective && credentials) reflectedWithCredentials = true;
      if (reflective && !credentials) reflectedWithoutCredentials = true;
      if (acao === '*') wildcard = true;
      evidence.push(evidenceFromResult(`GET / with Origin ${origin}`, probe.result, {
        note: `Access-Control-Allow-Origin=${acao ?? 'absent'}; Access-Control-Allow-Credentials=${acac ?? 'absent'}`,
      }));
    }
    if (reflectedWithCredentials) {
      return res('TEMUAN', 'CORS reflects probe origins exactly with Access-Control-Allow-Credentials: true', evidence);
    }
    if (errors.length > 0 || evidence.length < CORS_ORIGINS.length) {
      return res('TIDAK BISA DIUJI', `CORS probes incomplete: ${errors.join('; ')}`, evidence, errors, 'Probe request failed');
    }
    if (reflectedWithoutCredentials) {
      return res('BERSIH', 'Origin is reflected but credentials are not allowed', evidence);
    }
    if (wildcard) return res('BERSIH', 'Wildcard Access-Control-Allow-Origin without credentials', evidence);
    return res('BERSIH', 'Neither probe origin is reflected and no wildcard CORS header was returned', evidence);
  },
};

const B3: CheckModule = {
  id: 'B3',
  prasyarat: (ctx) => Boolean(ctx.allowed),
  async run(ctx) {
    const probe = await tryRequest(ctx, { path: '/', method: 'OPTIONS', follow: false, label: 'OPTIONS / Allow header', checkId: 'B3' });
    if (!probe.ok) return res('TIDAK BISA DIUJI', `OPTIONS request failed: ${probe.error}`, [], [probe.error], 'Probe request failed');
    const allow = header(probe.result, 'allow');
    const evidence = [evidenceFromResult('OPTIONS /', probe.result, { note: `Allow=${allow ?? 'absent'}` })];
    if (allow && /\b(PUT|DELETE|TRACE)\b/i.test(allow)) {
      const dangerous = allow.split(',').map((item) => item.trim()).filter((item) => /^(PUT|DELETE|TRACE)$/i.test(item));
      return res('TEMUAN', `Allow header advertises unsafe methods: ${dangerous.join(', ')} (not sent)`, evidence);
    }
    return res('BERSIH', allow ? `Allow header does not advertise PUT, DELETE, or TRACE: ${allow}` : 'No Allow header advertised', evidence);
  },
};

const LISTING_SIGNATURES: Array<{ name: string; re: RegExp }> = [
  { name: 'Index of title', re: /<title>\s*Index of \//i },
  { name: 'Directory listing for', re: /Directory listing for/i },
  { name: 'Parent Directory table', re: /Parent Directory/i },
];

const B5: CheckModule = {
  id: 'B5',
  prasyarat: (ctx) => Boolean(ctx.allowed) && ctx.paths.direktori.length > 0,
  async run(ctx) {
    const evidence: EvidenceItem[] = [];
    const hits: string[] = [];
    const errors: string[] = [];
    for (const path of ctx.paths.direktori) {
      const probe = await tryRequest(ctx, { path, method: 'GET', follow: false, label: `directory probe ${path}`, checkId: 'B5' });
      if (!probe.ok) {
        errors.push(`${path}: ${probe.error}`);
        continue;
      }
      const text = bodyText(probe.result.response);
      const signature = probe.result.response.status === 200 ? LISTING_SIGNATURES.find((candidate) => candidate.re.test(text)) : undefined;
      if (signature) hits.push(`${path} (${signature.name})`);
      evidence.push(evidenceFromResult(`GET ${path}`, probe.result, {
        note: `status=${probe.result.response.status}; listing signature=${signature ? signature.name : 'none'}`,
      }));
    }
    if (hits.length > 0) return res('TEMUAN', `Directory listing exposed at ${hits.join(', ')}`, evidence);
    if (errors.length > 0 || evidence.length === 0) {
      return res('TIDAK BISA DIUJI', `Directory probes failed: ${errors.join('; ') || 'no responses'}`, evidence, errors, 'Probe request failed');
    }
    return res('BERSIH', `No directory listing signature matched across ${evidence.length} catalog directory paths`, evidence);
  },
};

const DEBUG_MARKERS: Array<{ name: string; re: RegExp }> = [
  { name: 'Traceback', re: /Traceback \(most recent call last\)/ },
  { name: 'at Object.<anonymous>', re: /at Object\.<anonymous>/ },
  { name: 'Whoops', re: /Whoops/ },
  { name: 'Symfony', re: /Symfony/ },
  { name: 'Laravel', re: /Laravel/ },
  { name: 'Debug mode', re: /Debug mode/i },
  { name: 'NODE_ENV=development', re: /NODE_ENV=development/ },
];

const B6: CheckModule = {
  id: 'B6',
  prasyarat: (ctx) => Boolean(ctx.allowed),
  async run(ctx) {
    const probes = await getProbeErrors(ctx);
    const evidence: EvidenceItem[] = [];
    const hits: string[] = [];
    for (const probe of probes.results) {
      const text = bodyText(probe.result.response);
      const matched = DEBUG_MARKERS.filter((marker) => marker.re.test(text)).map((marker) => marker.name);
      if (header(probe.result, 'x-debug-token') !== undefined) matched.push('X-Debug-Token');
      if (matched.length > 0) hits.push(`${probe.path}: ${matched.join(', ')}`);
      evidence.push(evidenceFromResult(`GET ${probe.path}`, probe.result, {
        note: `status=${probe.result.response.status}; debug markers=${matched.length > 0 ? matched.join(', ') : 'none'}`,
      }));
    }
    if (hits.length > 0) return res('TEMUAN', `Debug markers exposed by error probes: ${hits.join('; ')}`, evidence);
    if (probes.errors.length > 0 || evidence.length === 0) {
      return res('TIDAK BISA DIUJI', `Error probes incomplete: ${probes.errors.map((item) => `${item.path}: ${item.error}`).join('; ') || 'no probes'}`, evidence, undefined, 'Probe request failed');
    }
    return res('BERSIH', `No debug marker found in ${evidence.length} error probe responses`, evidence);
  },
};

const B7: CheckModule = {
  id: 'B7',
  prasyarat: (ctx) => Boolean(ctx.allowed),
  async run(ctx) {
    const base = await getBaseline(ctx);
    if (!base.ok) return res('TIDAK BISA DIUJI', `Baseline request failed: ${base.error}`, [], [base.error], 'Probe request failed');
    const names = ['server', 'x-powered-by', 'x-aspnet-version', 'x-generator'];
    const found: Array<{ name: string; value: string; version: boolean }> = [];
    for (const name of names) {
      const value = header(base.result, name);
      if (value) found.push({ name, value, version: /\d/.test(value) });
    }
    const versioned = found.filter((item) => item.version);
    const evidence = [evidenceFromResult('GET / version headers', base.result, {
      note: found.length > 0 ? found.map((item) => `${item.name}=${item.value}`).join('; ') : 'no version headers',
    })];
    if (versioned.length > 0) {
      return res('TEMUAN', `Software version exposed in headers: ${versioned.map((item) => `${item.name}=${item.value}`).join('; ')}`, evidence);
    }
    return res('BERSIH', found.length > 0 ? 'Version headers present but without version numbers' : 'No Server, X-Powered-By, X-AspNet-Version, or X-Generator header exposed', evidence);
  },
};

const I1: CheckModule = {
  id: 'I1',
  prasyarat: (ctx) => Boolean(ctx.allowed),
  async run(ctx) {
    const probes = await getProbeErrors(ctx);
    const evidence: EvidenceItem[] = [];
    const hits: string[] = [];
    for (const probe of probes.results) {
      const text = bodyText(probe.result.response);
      const markers: string[] = [];
      if (/Traceback \(most recent call last\)/.test(text)) markers.push('Python traceback');
      if (/\bat\s+(?:Object\.<anonymous>|[\w$.<>]+\s*\()/.test(text)) markers.push('JavaScript stack frame');
      if (/\b[\w./-]+\.(?:js|ts|py|rb|php|java|go|cs):\d+\b/.test(text)) markers.push('file:line reference');
      if (/line\s+\d+,\s+in\s+\w+/.test(text)) markers.push('Python frame line');
      if (/SQLSTATE\[|OperationalError|Exception in /i.test(text)) markers.push('stack trace exception');
      if (markers.length > 0) hits.push(`${probe.path}: ${markers.join(', ')}`);
      evidence.push(evidenceFromResult(`GET ${probe.path}`, probe.result, {
        note: `status=${probe.result.response.status}; stack trace markers=${markers.length > 0 ? markers.join(', ') : 'none'}`,
        ...(markers.length > 0 ? { bodyExcerpt: safeExcerpt(text, 300) } : {}),
      }));
    }
    if (hits.length > 0) return res('TEMUAN', `Stack trace exposed by error probes: ${hits.join('; ')}`, evidence);
    if (probes.errors.length > 0 || evidence.length === 0) {
      return res('TIDAK BISA DIUJI', `Error probes incomplete: ${probes.errors.map((item) => `${item.path}: ${item.error}`).join('; ') || 'no probes'}`, evidence, undefined, 'Probe request failed');
    }
    return res('BERSIH', `No stack trace marker found in ${evidence.length} error probe responses`, evidence);
  },
};

const I2: CheckModule = {
  id: 'I2',
  prasyarat: (ctx) => Boolean(ctx.allowed),
  async run(ctx) {
    const probes = await getProbeErrors(ctx);
    const evidence: EvidenceItem[] = [];
    const hits: string[] = [];
    const verboseChecks: Array<{ name: string; re: RegExp }> = [
      { name: 'SQL query detail', re: /\b(SQLSTATE|SELECT\b[^\n]{0,80}\bFROM\b|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|no such (?:table|column)|table\s+[`'"]?\w+|column\s+[`'"]?\w+)/i },
      { name: 'library with version', re: /\b(?:PHP|Apache|nginx|Express|Flask|Django|Laravel|Symfony|Node\.js|Tomcat)[\/\s-]*v?\d+\.\d+/i },
      { name: 'absolute server path', re: /(?:\/var\/|\/home\/|\/usr\/src\/|\/app\/|\/srv\/|[A-Za-z]:\\)[^\s"'<>]+/ },
      { name: 'database error class', re: /\b(?:OperationalError|ProgrammingError|PDOException|SQLException|QueryException)\b/ },
    ];
    const messages = new Set<string>();
    for (const probe of probes.results) {
      const text = bodyText(probe.result.response);
      messages.add(text.trim());
      const matched = verboseChecks.filter((check) => check.re.test(text)).map((check) => check.name);
      if (matched.length > 0) hits.push(`${probe.path}: ${matched.join(', ')}`);
      evidence.push(evidenceFromResult(`GET ${probe.path}`, probe.result, {
        note: `status=${probe.result.response.status}; verbose error markers=${matched.length > 0 ? matched.join(', ') : 'none'}`,
        ...(matched.length > 0 ? { bodyExcerpt: safeExcerpt(text, 300) } : {}),
      }));
    }
    if (hits.length > 0) return res('TEMUAN', `Verbose error details exposed: ${hits.join('; ')}`, evidence);
    if (probes.errors.length > 0 || evidence.length === 0) {
      return res('TIDAK BISA DIUJI', `Error probes incomplete: ${probes.errors.map((item) => `${item.path}: ${item.error}`).join('; ') || 'no probes'}`, evidence, undefined, 'Probe request failed');
    }
    return res('BERSIH', `Error messages across ${evidence.length} probes (${messages.size} distinct responses) are generic`, evidence);
  },
};

const PATH_PATTERNS = /\/var\/www\/[^\s"'<>)]*|\/home\/[^\s"'<>)]*|\/usr\/src\/[^\s"'<>)]*|\/app\/[^\s"'<>)]*|\/srv\/[^\s"'<>)]*|\b[A-Za-z]:\\[^\s"'<>)]*/g;

const I3: CheckModule = {
  id: 'I3',
  prasyarat: (ctx) => Boolean(ctx.allowed),
  async run(ctx) {
    const evidence: EvidenceItem[] = [];
    const hits: string[] = [];
    const seen = new Set<string>();
    for (const obs of ctx.observations) {
      const haystacks = [obs.bodyText, ...obs.headerEntries.map(([key, value]) => `${key}: ${value}`)];
      for (const haystack of haystacks) {
        PATH_PATTERNS.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = PATH_PATTERNS.exec(haystack)) !== null) {
          const masked = maskAbsolutePath(match[0]);
          const key = `${obs.url}|${masked}`;
          if (seen.has(key)) continue;
          seen.add(key);
          hits.push(`${obs.url}: ${masked}`);
          if (evidence.length < 12) {
            evidence.push({
              label: `Absolute server path observed in response from ${obs.url}`,
              request: { method: obs.method, url: obs.url, headers: {} },
              response: { status: obs.status, headers: [], note: `masked path=${masked}` },
              observation: `pattern=${match[0].split('/')[1] || 'windows-drive'}; masked=${masked}`,
            });
          }
        }
      }
    }
    if (hits.length > 0) return res('TEMUAN', `Absolute server paths exposed in ${hits.length} observation(s): ${hits.slice(0, 6).join('; ')}`, evidence);
    if (ctx.observations.length === 0) return res('TIDAK BISA DIUJI', 'No response observations were collected', [], undefined, 'Probe request failed');
    return res('BERSIH', `No absolute server path pattern found in ${ctx.observations.length} observed responses`, evidence);
  },
};

export const modulesB: CheckModule[] = [B1, B2, B3, B5, B6, B7, I1, I2, I3];
