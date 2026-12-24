import type { CookieObservation, CoverageStatus } from './types';

export interface Evaluation {
  status: CoverageStatus;
  detail: string;
}

function clip(value: string, max = 160): string {
  const oneLine = value.replace(/\s+/g, ' ').trim();
  return oneLine.length > max ? `${oneLine.slice(0, max)}...` : oneLine;
}

function parseCspPolicies(header: string): Array<Map<string, string[]>> {
  return header.split(',').map((policy) => {
    const directives = new Map<string, string[]>();
    for (const part of policy.split(';')) {
      const tokens = part.trim().split(/\s+/).filter(Boolean);
      if (tokens.length === 0) continue;
      const name = tokens[0].toLowerCase();
      if (!directives.has(name)) directives.set(name, tokens.slice(1));
    }
    return directives;
  });
}

export function evaluateCsp(header: string | undefined): Evaluation {
  if (!header || !header.trim()) {
    return { status: 'TEMUAN', detail: 'Content-Security-Policy header is absent' };
  }
  const policies = parseCspPolicies(header);
  let sawScriptDirective = false;
  for (const directives of policies) {
    const effective = directives.get('script-src') ?? directives.get('default-src');
    if (!effective) continue;
    sawScriptDirective = true;
    const lowered = effective.map((token) => token.toLowerCase());
    const unsafeInline = lowered.includes("'unsafe-inline'");
    const nonceOrHash = lowered.some((token) =>
      /^'nonce-[^']+'$/.test(token) ||
      /^'(?:sha256|sha384|sha512)-[^']+'$/.test(token) ||
      token === "'strict-dynamic'",
    );
    if (!unsafeInline || nonceOrHash) {
      return { status: 'BERSIH', detail: `CSP present and restricts scripts (${clip(header)})` };
    }
  }
  if (!sawScriptDirective) {
    return { status: 'TEMUAN', detail: `CSP present but has no script-src or default-src directive (${clip(header)})` };
  }
  return { status: 'TEMUAN', detail: `CSP allows 'unsafe-inline' in the script directive without nonce, hash, or 'strict-dynamic' (${clip(header)})` };
}

export function evaluateHsts(header: string | undefined): Evaluation {
  if (!header || !header.trim()) {
    return { status: 'TEMUAN', detail: 'Strict-Transport-Security header is absent' };
  }
  const match = /(?:^|;)\s*max-age\s*=\s*(\d+)/i.exec(header);
  if (!match || Number(match[1]) <= 0) {
    return { status: 'TEMUAN', detail: `Strict-Transport-Security has no positive max-age (${clip(header)})` };
  }
  return { status: 'BERSIH', detail: `Strict-Transport-Security present with max-age=${match[1]}` };
}

export function evaluateFrameOptions(xfo: string | undefined, cspHeader: string | undefined): Evaluation {
  const xfoValue = (xfo || '').trim().toUpperCase();
  if (xfoValue === 'DENY' || xfoValue === 'SAMEORIGIN') {
    return { status: 'BERSIH', detail: `X-Frame-Options: ${xfoValue}` };
  }
  if (cspHeader && cspHeader.trim()) {
    for (const directives of parseCspPolicies(cspHeader)) {
      const frameAncestors = directives.get('frame-ancestors');
      if (!frameAncestors || frameAncestors.length === 0) continue;
      const lower = frameAncestors.map((token) => token.toLowerCase());
      const restrictive = lower.every((token) =>
        token === "'none'" ||
        token === "'self'" ||
        /^https?:\/\/[^\s;]+$/.test(token),
      );
      if (restrictive) {
        return { status: 'BERSIH', detail: `CSP frame-ancestors present (${clip(frameAncestors.join(' '), 120)})` };
      }
    }
  }
  return { status: 'TEMUAN', detail: 'Neither X-Frame-Options (DENY/SAMEORIGIN) nor a restrictive CSP frame-ancestors is present' };
}

export function evaluateXcto(header: string | undefined): Evaluation {
  if ((header || '').trim().toLowerCase() === 'nosniff') {
    return { status: 'BERSIH', detail: 'X-Content-Type-Options: nosniff' };
  }
  return { status: 'TEMUAN', detail: header && header.trim() ? `X-Content-Type-Options is ${clip(header)} (not nosniff)` : 'X-Content-Type-Options header is absent' };
}

const SAFE_REFERRER_POLICIES = new Set([
  'no-referrer',
  'same-origin',
  'strict-origin',
  'strict-origin-when-cross-origin',
]);

export function evaluateReferrerPolicy(header: string | undefined): Evaluation {
  if (!header || !header.trim()) {
    return { status: 'TEMUAN', detail: 'Referrer-Policy header is absent' };
  }
  const first = header.split(',')[0].trim().toLowerCase();
  if (SAFE_REFERRER_POLICIES.has(first)) {
    return { status: 'BERSIH', detail: `Referrer-Policy: ${first}` };
  }
  return { status: 'TEMUAN', detail: `Referrer-Policy is weak or unrecognized (${clip(header)})` };
}

export interface CorsProbe {
  origin: string;
  acao?: string;
  acac?: string;
}

export function evaluateCors(probes: CorsProbe[]): Evaluation {
  if (probes.length === 0) {
    return { status: 'TIDAK BISA DIUJI', detail: 'No CORS probe responses were collected' };
  }
  const reflectedWithCredentials: string[] = [];
  const details: string[] = [];
  for (const probe of probes) {
    const acao = probe.acao;
    const acac = probe.acac;
    const reflected = !!acao && acao.trim().toLowerCase() === probe.origin.toLowerCase();
    const credentials = !!acac && acac.trim().toLowerCase() === 'true';
    if (reflected && credentials) reflectedWithCredentials.push(probe.origin);
    details.push(`${probe.origin}: ACAO=${acao ? clip(acao, 80) : 'absent'}, ACAC=${acac ? clip(acac, 20) : 'absent'}`);
  }
  if (reflectedWithCredentials.length > 0) {
    return {
      status: 'TEMUAN',
      detail: `Origin reflected with credentials=true for ${reflectedWithCredentials.length} of ${probes.length} probes. ${details.join(' | ')}`,
    };
  }
  return {
    status: 'BERSIH',
    detail: `No test Origin reflected with credentials=true across ${probes.length} probes. ${details.join(' | ')}`,
  };
}

export function parseSetCookie(raw: string): CookieObservation {
  const parts = raw.split(';');
  const first = parts[0] || '';
  const eq = first.indexOf('=');
  const name = (eq >= 0 ? first.slice(0, eq) : first).trim() || '<unnamed>';
  let secure = false;
  let httpOnly = false;
  let sameSite: string | null = null;
  const attributes: string[] = [];
  for (const part of parts.slice(1)) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const [rawKey, ...rest] = trimmed.split('=');
    const key = rawKey.trim().toLowerCase();
    const value = rest.join('=').trim();
    if (key === 'secure') secure = true;
    else if (key === 'httponly') httpOnly = true;
    else if (key === 'samesite') sameSite = value.toLowerCase() || 'unspecified';
    attributes.push(trimmed);
  }
  const sanitized = `${name}=<redacted>${attributes.length ? `; ${attributes.join('; ')}` : ''}`;
  return { name, secure, httpOnly, sameSite, sanitized };
}

export function evaluateCookies(scheme: 'http' | 'https', cookies: CookieObservation[]): Evaluation {
  if (cookies.length === 0) {
    return { status: 'TIDAK BISA DIUJI', detail: 'No Set-Cookie header was observed' };
  }
  const issues: string[] = [];
  for (const cookie of cookies) {
    if (!cookie.httpOnly) issues.push(`${cookie.name}: missing HttpOnly`);
    if (!cookie.sameSite) issues.push(`${cookie.name}: missing SameSite`);
    if (cookie.sameSite === 'none' && !cookie.secure) issues.push(`${cookie.name}: SameSite=None without Secure`);
    if (scheme === 'https' && !cookie.secure) issues.push(`${cookie.name}: missing Secure on HTTPS`);
  }
  if (issues.length > 0) {
    return { status: 'TEMUAN', detail: issues.join('; ') };
  }
  return { status: 'BERSIH', detail: `${cookies.length} cookie(s) checked; Secure/HttpOnly/SameSite criteria satisfied` };
}

const RISKY_METHODS = ['PUT', 'DELETE', 'PATCH', 'TRACE', 'CONNECT'];

export function evaluateAllow(header: string | undefined): Evaluation {
  if (!header || !header.trim()) {
    return { status: 'TIDAK BISA DIUJI', detail: 'OPTIONS response did not include an Allow header' };
  }
  const tokens = header.split(',').map((token) => token.trim().toUpperCase()).filter(Boolean);
  const risky = RISKY_METHODS.filter((method) => tokens.includes(method));
  if (risky.length > 0) {
    return { status: 'TEMUAN', detail: `Allow lists ${tokens.join(', ')}; risky methods advertised: ${risky.join(', ')} (not sent)` };
  }
  return { status: 'BERSIH', detail: `Allow lists ${tokens.join(', ')}; none of ${RISKY_METHODS.join(', ')} are advertised` };
}

export function directoryListingSignature(body: Buffer | string): string | null {
  const text = typeof body === 'string' ? body : body.toString('utf8');
  const patterns: Array<[string, RegExp]> = [
    ["title 'Index of'", /<title>\s*index of\b/i],
    ["'Index of /'", /index of \//i],
    ["'Directory listing for'", /directory listing for/i],
  ];
  for (const [label, pattern] of patterns) {
    if (pattern.test(text)) return label;
  }
  return null;
}

export function evaluateServerHeaders(server: string | undefined, xPoweredBy: string | undefined): Evaluation {
  const reasons: string[] = [];
  if (xPoweredBy && xPoweredBy.trim()) reasons.push(`X-Powered-By: ${clip(xPoweredBy, 120)}`);
  if (server && /(?:^|[\s(])[^\s()/]+\/\d[\w.\-]*/.test(server.trim())) {
    reasons.push(`Server: ${clip(server, 120)}`);
  }
  if (reasons.length > 0) {
    return { status: 'TEMUAN', detail: `Version or technology banner exposed: ${reasons.join('; ')}` };
  }
  return { status: 'BERSIH', detail: `No version banner exposed (Server=${server ? clip(server, 80) : 'absent'}, X-Powered-By=${xPoweredBy ? clip(xPoweredBy, 80) : 'absent'})` };
}

export function gitHeadSignature(body: Buffer): boolean {
  const firstLine = body.toString('utf8').split(/\r?\n/)[0]?.trim() || '';
  return /^ref:\s+\S+$/.test(firstLine) || /^[0-9a-f]{40}$/i.test(firstLine);
}

export function envSignature(body: Buffer): { matched: boolean; lines: number } {
  const text = body.toString('utf8');
  let lines = 0;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    if (/^(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*\S+/.test(line)) lines += 1;
  }
  return { matched: lines > 0, lines };
}

export function dsStoreSignature(body: Buffer): boolean {
  const magic = [0x00, 0x00, 0x00, 0x01, 0x42, 0x75, 0x64, 0x31];
  if (body.length < magic.length) return false;
  return magic.every((byte, index) => body[index] === byte);
}

const ROBOTS_SENSITIVE_KEYWORDS = [
  'admin', 'backup', 'secret', 'private', 'internal', 'config', 'db', 'dump', 'sql', 'token', 'key', 'passwd', '.git', '.env',
];

export function analyzeRobots(text: string): {
  paths: string[];
  disallow: string[];
  allow: string[];
  sensitivePaths: string[];
  looksLikeRobots: boolean;
} {
  const disallow: string[] = [];
  const allow: string[] = [];
  const paths: string[] = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    const match = /^(disallow|allow)\s*:\s*(.*)$/i.exec(line);
    if (!match) continue;
    const value = match[2].trim();
    if (!value) continue;
    const kind = match[1].toLowerCase();
    if (kind === 'disallow') disallow.push(value);
    else allow.push(value);
    if (!paths.includes(value)) paths.push(value);
  }
  const sensitivePaths = disallow.filter((value) => {
    const lowered = value.toLowerCase();
    return ROBOTS_SENSITIVE_KEYWORDS.some((keyword) => lowered.includes(keyword));
  });
  return {
    paths: paths.slice(0, 50),
    disallow,
    allow,
    sensitivePaths,
    looksLikeRobots: disallow.length + allow.length > 0,
  };
}

const SENSITIVE_HEADERS = new Set(['set-cookie', 'cookie', 'authorization', 'proxy-authorization', 'x-api-key', 'api-key']);

export function sanitizeHeaders(entries: Array<[string, string]>): Array<[string, string]> {
  return entries.map(([key, value]) => {
    const lowered = key.toLowerCase();
    if (lowered === 'set-cookie') return [key, parseSetCookie(value).sanitized];
    if (SENSITIVE_HEADERS.has(lowered)) return [key, '<redacted>'];
    return [key, value];
  });
}

export function sanitizeRequestHeaders(headers: Record<string, string>): Record<string, string> {
  const safe: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (SENSITIVE_HEADERS.has(key.toLowerCase())) safe[key] = '<redacted>';
    else safe[key] = value;
  }
  return safe;
}
