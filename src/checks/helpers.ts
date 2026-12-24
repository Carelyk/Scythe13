import type { AuditRequestResult } from '../auditContext';
import type { EvidenceItem, EvidenceResponse } from '../types';
import type { PinnedResponse } from '../httpClient';
import { getHeader, getHeaders } from '../httpClient';

export function bodyText(response: PinnedResponse): string {
  return response.body.toString('utf8');
}

export function safeExcerpt(text: string, max = 400): string {
  const flat = text.replace(/\s+/g, ' ').trim();
  return flat.length > max ? `${flat.slice(0, max)}...` : flat;
}

const SENSITIVE_HEADERS = new Set(['set-cookie', 'cookie', 'authorization', 'proxy-authorization']);

// Header pairs safe to show in evidence. Cookie values, Authorization values,
// and raw Set-Cookie values are never copied; cookie names are summarized by D1.
export function sanitizeHeaderEntries(entries: Array<[string, string]>): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  for (const [key, value] of entries) {
    const lower = key.toLowerCase();
    if (SENSITIVE_HEADERS.has(lower)) {
      if (lower === 'set-cookie') out.push([lower, '[redacted cookie value]']);
      continue;
    }
    out.push([lower, value]);
  }
  return out;
}

export function evidenceFromResult(
  label: string,
  result: AuditRequestResult,
  extras: { signature?: string; note?: string; bodyExcerpt?: string; observation?: string } = {},
): EvidenceItem {
  const response: EvidenceResponse = {
    status: result.response.status,
    headers: sanitizeHeaderEntries(result.response.headerEntries),
  };
  if (extras.signature) response.signature = extras.signature;
  if (extras.note) response.note = extras.note;
  if (extras.bodyExcerpt) response.bodyExcerpt = extras.bodyExcerpt;
  const item: EvidenceItem = {
    label,
    request: {
      method: result.method,
      url: result.url,
      headers: sanitizeRequestHeaders(result.requestHeaders),
    },
    response,
  };
  if (extras.observation) item.observation = extras.observation;
  return item;
}

function sanitizeRequestHeaders(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    const lower = key.toLowerCase();
    if (SENSITIVE_HEADERS.has(lower)) continue;
    out[key] = value;
  }
  return out;
}

export function header(result: AuditRequestResult, name: string): string | undefined {
  return getHeader(result.response.headerEntries, name);
}

export function headers(result: AuditRequestResult, name: string): string[] {
  return getHeaders(result.response.headerEntries, name);
}

export function htmlComments(html: string): string[] {
  const comments: string[] = [];
  const re = /<!--([\s\S]*?)-->/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(html)) !== null) comments.push(match[1].trim());
  return comments;
}

export interface ScriptTag {
  src: string;
  integrity?: string;
  crossorigin?: string;
}

export function scriptTags(html: string): ScriptTag[] {
  const tags: ScriptTag[] = [];
  const re = /<script\b([^>]*)>/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(html)) !== null) {
    const attrs = match[1] || '';
    const src = /\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs);
    const srcValue = src ? (src[1] ?? src[2] ?? src[3] ?? '') : '';
    if (!srcValue) continue;
    const integrity = /\bintegrity\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs);
    const crossorigin = /\bcrossorigin(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/i.exec(attrs);
    tags.push({
      src: srcValue,
      integrity: integrity ? (integrity[1] ?? integrity[2] ?? integrity[3] ?? '') : undefined,
      crossorigin: crossorigin ? (crossorigin[1] ?? crossorigin[2] ?? crossorigin[3] ?? 'anonymous') : undefined,
    });
  }
  return tags;
}

export function hrefValues(html: string): string[] {
  const values: string[] = [];
  const re = /\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(html)) !== null) {
    const value = match[1] ?? match[2] ?? '';
    if (value && !values.includes(value)) values.push(value);
  }
  return values;
}

export function isSameOriginPath(targetOrigin: string, targetHost: string, basePort: number, scheme: string, src: string): string | null {
  let url: URL;
  try {
    if (src.startsWith('/')) url = new URL(src, targetOrigin);
    else url = new URL(src);
  } catch {
    return null;
  }
  if (url.protocol !== `${scheme}:`) return null;
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (host !== targetHost) return null;
  const port = url.port ? Number(url.port) : scheme === 'https' ? 443 : 80;
  if (port !== basePort) return null;
  return `${url.pathname}${url.search}`;
}

export function parseCookieFlags(raw: string): { name: string; secure: boolean; httpOnly: boolean; sameSite: string | null } {
  const parts = raw.split(';').map((part) => part.trim());
  const first = parts.shift() || '';
  const name = first.split('=')[0]?.trim() || '(unknown)';
  let secure = false;
  let httpOnly = false;
  let sameSite: string | null = null;
  for (const part of parts) {
    const lower = part.toLowerCase();
    if (lower === 'secure') secure = true;
    else if (lower === 'httponly') httpOnly = true;
    else if (lower.startsWith('samesite=')) sameSite = part.slice('samesite='.length).trim();
  }
  return { name, secure, httpOnly, sameSite };
}

export function parseSetCookies(headersList: string[]): Array<{ name: string; secure: boolean; httpOnly: boolean; sameSite: string | null; sanitized: string }> {
  return headersList.map((raw) => {
    const parsed = parseCookieFlags(raw);
    const flags: string[] = [];
    if (parsed.secure) flags.push('Secure');
    if (parsed.httpOnly) flags.push('HttpOnly');
    if (parsed.sameSite) flags.push(`SameSite=${parsed.sameSite}`);
    return {
      ...parsed,
      sanitized: `${parsed.name}${flags.length > 0 ? ` (${flags.join(', ')})` : ' (no flags)'}`,
    };
  });
}

export function compareSemver(a: string, b: string): number {
  const pa = a.split('.').map((part) => Number.parseInt(part.replace(/[^\d].*$/, ''), 10) || 0);
  const pb = b.split('.').map((part) => Number.parseInt(part.replace(/[^\d].*$/, ''), 10) || 0);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i += 1) {
    const diff = (pa[i] || 0) - (pb[i] || 0);
    if (diff !== 0) return diff > 0 ? 1 : -1;
  }
  return 0;
}

export function dedupeBy<T>(items: T[], key: (item: T) => string): T[] {
  const seen = new Set<string>();
  const out: T[] = [];
  for (const item of items) {
    const k = key(item);
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(item);
  }
  return out;
}

export function normalizePath(pathValue: string): string {
  const trimmed = pathValue.trim();
  return trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
}
