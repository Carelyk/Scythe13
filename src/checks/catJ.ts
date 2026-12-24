import net from 'node:net';
import tls from 'node:tls';
import type { AuditContext } from '../auditContext';
import type { CheckModule, ModuleResult } from '../registry';
import type { EvidenceItem } from '../types';
import { resolveTargetAddress, type ResolveFn } from '../guard';
import { BudgetError, StopError } from '../rateLimiter';
import { maskAbsolutePath, maskSensitiveValue } from '../redact';

function res(status: ModuleResult['status'], detail: string, evidence: EvidenceItem[], notes?: string[], reason?: string): ModuleResult {
  return { status, detail, evidence, ...(notes && notes.length > 0 ? { notes } : {}), ...(reason ? { reason } : {}) };
}

function handshake(allowed: NonNullable<AuditContext['allowed']>, signal: AbortSignal, resolver?: ResolveFn): Promise<{ protocol: string; cipher: string }> {
  return resolveTargetAddress(allowed, resolver).then((resolved) => new Promise<{ protocol: string; cipher: string }>((resolve, reject) => {
    const options: tls.ConnectionOptions = {
      host: resolved.address,
      port: allowed.port,
      // J1 inspects the negotiated protocol and cipher. It does not carry
      // application data and does not validate the certificate chain.
      rejectUnauthorized: false,
      minVersion: 'TLSv1',
    };
    if (net.isIP(allowed.hostname) === 0) options.servername = allowed.hostname;
    let settled = false;
    const socket = tls.connect(options);
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(new Error('TLS handshake timed out'));
    }, 5000);
    const cleanup = () => {
      clearTimeout(timer);
      signal.removeEventListener('abort', onAbort);
    };
    const finish = (error: Error | null, value?: { protocol: string; cipher: string }) => {
      if (settled) return;
      settled = true;
      cleanup();
      socket.destroy();
      if (error) reject(error);
      else resolve(value as { protocol: string; cipher: string });
    };
    const onAbort = () => finish(new StopError());
    if (signal.aborted) {
      finish(new StopError());
      return;
    }
    signal.addEventListener('abort', onAbort, { once: true });
    socket.once('secureConnect', () => {
      const protocol = socket.getProtocol();
      const cipher = socket.getCipher();
      if (!protocol || !cipher || !cipher.name) {
        finish(new Error('TLS handshake returned no protocol or cipher'));
        return;
      }
      finish(null, { protocol, cipher: cipher.name });
    });
    socket.once('error', (error) => finish(error instanceof Error ? error : new Error(String(error))));
  }));
}

const J1: CheckModule = {
  id: 'J1',
  prasyarat: (ctx) => Boolean(ctx.allowed) && ctx.allowed?.scheme === 'https',
  async run(ctx) {
    const allowed = ctx.allowed;
    if (!allowed) return res('TIDAK BISA DIUJI', 'HTTPS target is required for a TLS handshake', [], undefined, 'Target HTTPS');
    // J1 counts against the same per-job rate limit and request budget as
    // every HTTP module.
    await ctx.acquireRequest();
    const logEntry = {
      time: new Date().toISOString(),
      method: 'TLS',
      url: `${allowed.scheme}://${allowed.hostname}:${allowed.port}/`,
      kind: 'tls' as const,
    } as import('../types').RequestLogEntry;
    ctx.job.logs.push(logEntry);
    const started = Date.now();
    try {
      const negotiated = await handshake(allowed, ctx.signal, ctx.resolver);
      logEntry.ms = Date.now() - started;
      const protocol = negotiated.protocol;
      const cipher = negotiated.cipher;
      const weakProtocol = protocol !== 'TLSv1.2' && protocol !== 'TLSv1.3';
      const forwardSecrecy = protocol === 'TLSv1.3' || (/ECDHE|DHE/i.test(cipher) && !/^TLS_RSA_/i.test(cipher));
      const evidence: EvidenceItem[] = [{
        label: `TLS handshake to ${allowed.hostname}:${allowed.port}`,
        request: { method: 'TLS', url: `${allowed.scheme}://${allowed.hostname}:${allowed.port}/`, headers: {} },
        response: {
          status: 0,
          headers: [],
          note: `protocol=${protocol}; cipher=${cipher}; forwardSecrecy=${forwardSecrecy ? 'yes' : 'no'}`,
        },
        observation: 'Handshake only; no application data was sent and no full cipher-suite enumeration was performed.',
      }];
      const notes = ['Handshake only: this does not enumerate every supported cipher suite.'];
      const issues: string[] = [];
      if (weakProtocol) issues.push(`protocol ${protocol} is below TLS 1.2`);
      if (!forwardSecrecy) issues.push(`cipher ${cipher} has no forward secrecy`);
      if (issues.length > 0) {
        return res('TEMUAN', `Negotiated TLS parameters are weak: ${issues.join('; ')}`, evidence, notes);
      }
      return res('BERSIH', `Negotiated ${protocol} with ${cipher} (forward secrecy present); handshake-only check`, evidence, notes);
    } catch (error) {
      logEntry.ms = Date.now() - started;
      if (error instanceof StopError) throw error;
      logEntry.error = error instanceof Error ? error.message : String(error);
      return res('TIDAK BISA DIUJI', `TLS handshake failed: ${logEntry.error}`, [], undefined, 'TLS handshake failed');
    }
  },
};

interface PatternHit {
  type: string;
  masked: string;
}

function luhnValid(digits: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = digits.charCodeAt(i) - 48;
    if (double) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    double = !double;
  }
  return sum % 10 === 0;
}

function scanSensitive(body: string): { counts: Record<string, number>; samples: Record<string, string> } {
  const counts: Record<string, number> = {};
  const samples: Record<string, string> = {};
  const consumed: Array<[number, number]> = [];
  const overlaps = (start: number, end: number) => consumed.some(([a, b]) => start < b && end > a);
  const add = (type: string, value: string) => {
    counts[type] = (counts[type] || 0) + 1;
    if (!samples[type]) samples[type] = type === 'coordinate' ? '[redacted-coord]' : maskSensitiveValue(value);
  };

  const nik = /(?<!\d)\d{16}(?!\d)/g;
  let m: RegExpExecArray | null;
  while ((m = nik.exec(body)) !== null) {
    consumed.push([m.index, m.index + m[0].length]);
    add('NIK (16 digits)', m[0]);
  }

  const card = /(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g;
  while ((m = card.exec(body)) !== null) {
    const raw = m[0];
    const digits = raw.replace(/\D/g, '');
    if (digits.length < 13 || digits.length > 19) continue;
    if (overlaps(m.index, m.index + raw.length)) continue;
    if (!luhnValid(digits)) continue;
    consumed.push([m.index, m.index + raw.length]);
    add('card number (Luhn valid)', digits);
  }

  const email = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
  while ((m = email.exec(body)) !== null) {
    if (overlaps(m.index, m.index + m[0].length)) continue;
    consumed.push([m.index, m.index + m[0].length]);
    add('email address', m[0]);
  }

  const phone = /(?<!\d)(?:\+62|62|0)8[1-9][0-9]{6,10}(?!\d)/g;
  while ((m = phone.exec(body)) !== null) {
    if (overlaps(m.index, m.index + m[0].length)) continue;
    consumed.push([m.index, m.index + m[0].length]);
    add('Indonesian phone number', m[0]);
  }

  const coord = /-?\d{1,2}\.\d{4,}\s*,\s*-?\d{1,3}\.\d{4,}/g;
  while ((m = coord.exec(body)) !== null) {
    if (overlaps(m.index, m.index + m[0].length)) continue;
    consumed.push([m.index, m.index + m[0].length]);
    add('coordinate pair', m[0]);
  }
  return { counts, samples };
}

const J3: CheckModule = {
  id: 'J3',
  prasyarat: (ctx) => Boolean(ctx.allowed),
  async run(ctx) {
    const evidence: EvidenceItem[] = [];
    const hits: string[] = [];
    for (const obs of ctx.observations) {
      if (!obs.bodyText) continue;
      const body = obs.bodyText.length > 512 * 1024 ? obs.bodyText.slice(0, 512 * 1024) : obs.bodyText;
      const { counts, samples } = scanSensitive(body);
      const types = Object.keys(counts);
      if (types.length === 0) continue;
      hits.push(`${obs.url}: ${types.map((type) => `${type} x${counts[type]}`).join(', ')}`);
      if (evidence.length < 12) {
        evidence.push({
          label: `Sensitive plaintext data in response body from ${obs.url}`,
          request: { method: obs.method, url: obs.url, headers: {} },
          response: {
            status: obs.status,
            headers: [],
            note: types.map((type) => `${type}: count=${counts[type]}, masked sample=${samples[type]}`).join('; '),
          },
          observation: 'Values are masked; raw third-party personal data is never stored.',
        });
      }
    }
    if (hits.length > 0) {
      return res('TEMUAN', `Unmasked sensitive data patterns found in responses: ${hits.slice(0, 8).join('; ')}`, evidence);
    }
    if (ctx.observations.length === 0) {
      return res('TIDAK BISA DIUJI', 'No response bodies were observed to scan', [], undefined, 'Prerequisite not met');
    }
    return res('BERSIH', `No NIK, Luhn-valid card, email, Indonesian phone, or coordinate pattern found in ${ctx.observations.length} observed response bodies`, evidence);
  },
};

const URL_TOKEN_PARAM = /(?:^|[?&])(token|access_token|api_key|session|auth)=([^&#\s"'<>]+)/gi;
const JWT_IN_URL = /eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{0,}/;

function findTokenInUrl(raw: string): string[] {
  const patterns: string[] = [];
  URL_TOKEN_PARAM.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = URL_TOKEN_PARAM.exec(raw)) !== null) {
    const name = match[1].toLowerCase();
    if (!patterns.includes(`${name} parameter`)) patterns.push(`${name} parameter`);
  }
  if (JWT_IN_URL.test(raw) && !patterns.includes('JWT in URL')) patterns.push('JWT in URL');
  return patterns;
}

function bodyUrlTokenPatterns(body: string): string[] {
  const out: string[] = [];
  const linkRe = /(?:https?:\/\/|\/)[^\s"'<>]+/g;
  let match: RegExpExecArray | null;
  let checked = 0;
  while ((match = linkRe.exec(body)) !== null && checked < 200) {
    checked += 1;
    const candidate = match[0];
    if (!/[?&](?:token|access_token|api_key|session|auth)=/i.test(candidate) && !JWT_IN_URL.test(candidate)) continue;
    for (const pattern of findTokenInUrl(candidate)) {
      if (!out.includes(pattern)) out.push(pattern);
    }
  }
  // Also catch bare JWT triples embedded in response text.
  if (JWT_IN_URL.test(body) && !out.includes('JWT in URL')) out.push('JWT in URL');
  return out;
}

const J4: CheckModule = {
  id: 'J4',
  prasyarat: (ctx) => Boolean(ctx.allowed),
  async run(ctx) {
    const evidence: EvidenceItem[] = [];
    const hits: string[] = [];
    const seen = new Set<string>();
    const addHit = (where: string, patterns: string[], item?: EvidenceItem) => {
      for (const pattern of patterns) {
        const key = `${where}|${pattern}`;
        if (seen.has(key)) continue;
        seen.add(key);
        hits.push(`${where}: ${pattern} (value redacted)`);
        if (evidence.length < 12) {
          evidence.push(item ?? {
            label: `Token-like URL pattern at ${where}`,
            request: { method: 'OBSERVE', url: where, headers: {} },
            response: { status: 0, headers: [], note: `${pattern}; value redacted` },
            observation: 'Token value is not stored.',
          });
        }
      }
    };

    for (const entry of ctx.job.logs) {
      const patterns = findTokenInUrl(entry.url);
      if (patterns.length === 0) continue;
      addHit(entry.url, patterns.map((p) => `${p} in request URL`), {
        label: `Token-like pattern in a request URL`,
        request: { method: entry.method, url: entry.url, headers: {} },
        response: { status: entry.status ?? 0, headers: [], note: `${patterns.join(', ')}; value redacted` },
        observation: 'Query values are redacted in evidence.',
      });
    }
    for (const obs of ctx.observations) {
      const patterns = [...findTokenInUrl(obs.url), ...bodyUrlTokenPatterns(obs.bodyText || '')];
      if (patterns.length === 0) continue;
      addHit(obs.url, patterns.map((p) => `${p} in response or URL`), {
        label: `Token-like URL pattern observed from ${obs.url}`,
        request: { method: obs.method, url: obs.url, headers: {} },
        response: { status: obs.status, headers: [], note: `${patterns.join(', ')}; value redacted` },
        observation: 'Token value is not stored.',
      });
    }
    if (hits.length > 0) {
      return res('TEMUAN', `Session tokens or API keys appear in URLs or response links: ${hits.slice(0, 8).join('; ')}`, evidence);
    }
    if (ctx.observations.length === 0 && ctx.job.logs.length === 0) {
      return res('TIDAK BISA DIUJI', 'No requests or responses were observed to inspect', [], undefined, 'Prerequisite not met');
    }
    return res('BERSIH', `No token query parameter or JWT URL pattern found in ${ctx.job.logs.length} request URLs and ${ctx.observations.length} observed responses`, evidence);
  },
};

export const modulesJ: CheckModule[] = [J1, J3, J4];
