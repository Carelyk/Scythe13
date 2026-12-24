import type { CheckModule, ModuleResult } from '../registry';
import type { EvidenceItem } from '../types';

function res(status: ModuleResult['status'], detail: string, evidence: EvidenceItem[], notes?: string[], reason?: string): ModuleResult {
  return { status, detail, evidence, ...(notes && notes.length > 0 ? { notes } : {}), ...(reason ? { reason } : {}) };
}

function decodeBase64Url(value: string): unknown {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/');
  const pad = padded.length % 4 === 0 ? '' : '='.repeat(4 - (padded.length % 4));
  const text = Buffer.from(padded + pad, 'base64').toString('utf8');
  return JSON.parse(text);
}

const D1: CheckModule = {
  id: 'D1',
  prasyarat: (ctx) => Boolean(ctx.allowed) && ctx.job.cookieObservations.length > 0,
  prasyaratDetail: (ctx) => (ctx.job.cookieObservations.length === 0 ? 'No Set-Cookie header observed in this job' : undefined),
  async run(ctx) {
    const isHttps = ctx.allowed?.scheme === 'https';
    const issues: string[] = [];
    const notes: string[] = [];
    for (const cookie of ctx.job.cookieObservations) {
      const missing: string[] = [];
      if (isHttps && !cookie.secure) missing.push('Secure');
      if (!cookie.httpOnly) missing.push('HttpOnly');
      if (!cookie.sameSite) missing.push('SameSite');
      notes.push(`${cookie.sanitized}${missing.length > 0 ? ` missing: ${missing.join(', ')}` : ''}`);
      if (missing.length > 0) issues.push(`${cookie.name} missing ${missing.join(', ')}`);
    }
    const evidence: EvidenceItem[] = [{
      label: 'Observed Set-Cookie attributes (values omitted)',
      request: { method: 'OBSERVED', url: ctx.allowed?.rawUrl || ctx.job.scope.target, headers: {} },
      observation: notes.join('; '),
    }];
    if (issues.length > 0) return res('TEMUAN', `Cookie flag issues: ${issues.join('; ')}`, evidence);
    return res('BERSIH', `${ctx.job.cookieObservations.length} observed cookie(s) include HttpOnly and SameSite${isHttps ? ' plus Secure on HTTPS' : ''}`, evidence);
  },
};

const D4: CheckModule = {
  id: 'D4',
  prasyarat: (ctx) => Boolean(ctx.jwtToken),
  prasyaratDetail: (ctx) => (ctx.jwtToken ? undefined : 'No JWT supplied by user in SCOPE'),
  async run(ctx) {
    const token = ctx.jwtToken;
    if (!token) return res('TIDAK BISA DIUJI', 'User-supplied JWT is required', [], undefined, 'User memberi token uji');
    const parts = token.split('.');
    let header: Record<string, unknown>;
    let payload: Record<string, unknown>;
    try {
      header = decodeBase64Url(parts[0]) as Record<string, unknown>;
      payload = decodeBase64Url(parts[1]) as Record<string, unknown>;
      if (!header || typeof header !== 'object' || !payload || typeof payload !== 'object') throw new Error('not an object');
    } catch {
      return res('TIDAK BISA DIUJI', 'Supplied token could not be decoded as a JWT header and payload', [], ['Token was not stored or printed'], 'Invalid JWT');
    }
    const findings: string[] = [];
    const notes: string[] = [];
    const alg = typeof header.alg === 'string' ? header.alg : '(missing)';
    if (alg.toLowerCase() === 'none') findings.push('alg is none');
    if (alg === 'HS256') notes.push('HS256 header observed; secret strength not tested because v1 performs no brute force or forging');
    const nowSec = Math.floor(Date.now() / 1000);
    const exp = typeof payload.exp === 'number' ? payload.exp : undefined;
    if (exp === undefined) findings.push('exp claim missing');
    else if (exp <= nowSec) findings.push('token is expired (exp in the past)');
    if (typeof payload.nbf === 'number' && payload.nbf > nowSec) findings.push('nbf is in the future');
    if (payload.role !== undefined || payload.roles !== undefined || payload.is_admin !== undefined) {
      notes.push('role-like claim present; protection cannot be assessed from the token alone');
    }
    notes.push('signature not verified, no forging attempted');
    const evidence: EvidenceItem[] = [{
      label: 'User-supplied JWT decoded locally (raw token omitted)',
      request: { method: 'DECODE', url: ctx.job.scope.target, headers: {} },
      observation: `alg=${alg}; exp=${exp === undefined ? 'missing' : exp <= nowSec ? 'expired' : 'valid'}; nbf=${typeof payload.nbf === 'number' ? (payload.nbf > nowSec ? 'future' : 'ok') : 'absent'}; claims=${Object.keys(payload).join(',') || 'none'}`,
    }];
    if (findings.length > 0) return res('TEMUAN', `JWT weaknesses: ${findings.join('; ')}`, evidence, notes);
    return res('BERSIH', 'JWT has a non-none alg, a valid exp claim, and no future nbf; signature/secret strength was not tested', evidence, notes);
  },
};

export const modulesD: CheckModule[] = [D1, D4];
