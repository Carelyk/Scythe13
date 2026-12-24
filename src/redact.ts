// Central redaction. Every artifact passes through redaction before it is
// written. Sensitive values are removed, not masked, so they never reach disk,
// logs, reports, manifests, or exports.

const JWT_RE = /\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{0,}\b/g;
const AUTH_HEADER_RE = /((?:^|[\r\n])\s*authorization\s*:\s*)(?:bearer\s+|basic\s+)?[^\r\n]+/gi;
const SET_COOKIE_RE = /((?:^|[\r\n])\s*set-cookie\s*:\s*)[^\r\n]+/gi;
const COOKIE_HEADER_RE = /((?:^|[\r\n])\s*cookie\s*:\s*)[^\r\n]+/gi;
const BEARER_RE = /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/g;
const SECRET_FIELD_RE = /("(?:password|passwd|pwd|token|access_token|api_key|apikey|secret|authorization|cookie|set-cookie)"\s*:\s*")([^"]*)(")/gi;
const SECRET_ASSIGN_RE = /\b((?:api[_-]?key|apikey|secret|token|password|passwd|private[_-]?key)\s*[:=]\s*)(["'])([^"']{4,})\2/gi;
const SENSITIVE_QUERY_RE = /([?&](?:token|access_token|api_key|apikey|session|auth|password|secret)=)([^&#\s"'<>]+)/gi;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const NIK_RE = /\b\d{16}\b/g;
const CARD_RE = /\b(?:\d[ -]?){13,19}\b/g;
const PHONE_ID_RE = /(?<!\d)(?:\+62|62|0)8[1-9][0-9]{6,10}(?!\d)/g;
const COORD_RE = /-?\d{1,2}\.\d{4,}\s*,\s*-?\d{1,3}\.\d{4,}/g;

export function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function redactSecrets(input: string, secrets: string[]): string {
  let out = input;
  out = out.replace(JWT_RE, '[redacted-jwt]');
  out = out.replace(BEARER_RE, 'Bearer [redacted]');
  out = out.replace(AUTH_HEADER_RE, '$1[redacted]');
  out = out.replace(SET_COOKIE_RE, '$1[redacted]');
  out = out.replace(COOKIE_HEADER_RE, '$1[redacted]');
  out = out.replace(SECRET_FIELD_RE, '$1[redacted]$3');
  out = out.replace(SECRET_ASSIGN_RE, '$1$2[redacted]$2');
  out = out.replace(SENSITIVE_QUERY_RE, '$1[redacted]');
  const values = Array.from(new Set(secrets.filter((value) => typeof value === 'string' && value.length >= 4))).sort((a, b) => b.length - a.length);
  for (const value of values) {
    out = out.replace(new RegExp(escapeRegExp(value), 'g'), '[redacted]');
  }
  return out;
}

// General redaction: secrets, tokens, cookies, and headers with sensitive values.
export function redactText(input: string, secrets: string[] = []): string {
  return redactSecrets(input, secrets);
}

export interface SecretFingerprint {
  length: number;
  digest: string;
}

// Removes exact secret occurrences using one-way digests instead of retaining
// the secret itself. Used after a sealed account is wiped at job end so later
// manual evidence can still be redacted without keeping the ciphertext.
export function redactFingerprintedText(
  input: string,
  fingerprints: SecretFingerprint[],
  digest: (value: string) => string,
): string {
  if (!input || fingerprints.length === 0) return input;
  const specs = Array.from(
    new Map(
      fingerprints
        .filter((item) => item && Number.isInteger(item.length) && item.length >= 4 && typeof item.digest === 'string')
        .map((item) => [`${item.length}:${item.digest}`, item]),
    ).values(),
  ).sort((a, b) => b.length - a.length);
  let out = input;
  for (const spec of specs) {
    if (spec.length > out.length) continue;
    let result = '';
    let index = 0;
    while (index < out.length) {
      if (index + spec.length <= out.length) {
        const candidate = out.slice(index, index + spec.length);
        if (candidate !== '[redacted]' && digest(candidate) === spec.digest) {
          result += '[redacted]';
          index += spec.length;
          continue;
        }
      }
      result += out[index];
      index += 1;
    }
    out = result;
  }
  return out;
}

// Evidence-safe text: general redaction plus third-party personal data patterns.
export function redactEvidenceText(input: string, secrets: string[] = []): string {
  let out = redactSecrets(input, secrets);
  out = out.replace(EMAIL_RE, '[redacted-email]');
  out = out.replace(NIK_RE, '[redacted-id]');
  out = out.replace(COORD_RE, '[redacted-coord]');
  out = out.replace(PHONE_ID_RE, '[redacted-phone]');
  out = out.replace(CARD_RE, '[redacted-number]');
  return out;
}

function mapDeep<T>(value: T, mapper: (text: string) => string): T {
  if (typeof value === 'string') return mapper(value) as unknown as T;
  if (Array.isArray(value)) return value.map((item) => mapDeep(item, mapper)) as unknown as T;
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
      out[key] = mapDeep(item, mapper);
    }
    return out as T;
  }
  return value;
}

export function redactDeep<T>(value: T, secrets: string[] = []): T {
  return mapDeep(value, (text) => redactText(text, secrets));
}

export function redactEvidenceDeep<T>(value: T, secrets: string[] = []): T {
  return mapDeep(value, (text) => redactEvidenceText(text, secrets));
}

// Partial paths such as /var/www/app/server.js are reduced to /var/www/[redacted].
export function maskAbsolutePath(value: string): string {
  const normalized = value.replace(/\\/g, '/');
  const parts = normalized.split('/').filter(Boolean);
  if (parts.length <= 2) return `/${parts[0] || ''}/[redacted]`;
  return `/${parts[0]}/${parts[1]}/[redacted]`;
}

export function maskSensitiveValue(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length <= 4) return '[redacted]';
  if (trimmed.includes('@')) {
    const [local, domain] = trimmed.split('@');
    return `${local.slice(0, 1)}***@${domain ? `${domain.slice(0, 1)}***` : '***'}`;
  }
  const digits = trimmed.replace(/\D/g, '');
  if (digits.length >= 8) {
    return `${trimmed.slice(0, 2)}${'*'.repeat(Math.max(2, trimmed.length - 4))}${trimmed.slice(-2)}`;
  }
  return `${trimmed.slice(0, 1)}***${trimmed.slice(-1)}`;
}

export function sanitizeUrlForLog(rawUrl: string, secrets: string[] = []): string {
  let out = rawUrl;
  try {
    const url = new URL(rawUrl);
    for (const key of Array.from(url.searchParams.keys())) {
      if (/token|key|secret|session|auth|password|passwd/i.test(key)) {
        url.searchParams.set(key, '[redacted]');
      }
    }
    url.username = '';
    url.password = '';
    out = url.toString();
  } catch {
    // Keep raw string and fall through to text redaction.
  }
  return redactText(out, secrets);
}
