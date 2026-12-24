import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import path from 'node:path';
import type { OwnershipProof, OwnershipStoreRecord } from './types';

export const OWNERSHIP_TTL_DAYS = 30;
export const OWNERSHIP_STORE_FILE = 'ownership.json';
const MAX_WELL_KNOWN_BYTES = 1024;
const VERIFY_TIMEOUT_MS = 5000;

export type OwnershipMethod = 'dns_txt' | 'well_known';

export interface OwnershipDeps {
  resolveTxt?: (name: string) => Promise<string[][]>;
  fetchImpl?: typeof fetch;
}

export class OwnershipError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'OwnershipError';
  }
}

export function sha256Hex(value: string | Buffer): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

export function normalizeDomain(raw: string): string {
  const domain = raw.trim().toLowerCase().replace(/\.$/, '');
  if (!domain || domain.length > 253) throw new OwnershipError('Domain is invalid');
  if (/^[0-9.]+$/.test(domain) || domain.includes(':')) throw new OwnershipError('Ownership verification requires a domain name, not an IP address');
  if (!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(domain)) {
    throw new OwnershipError('Domain is invalid');
  }
  return domain;
}

export function generateOwnershipToken(): string {
  return crypto.randomBytes(24).toString('base64url');
}

export function ownershipInstructions(domain: string, method: OwnershipMethod, token: string): string {
  if (method === 'dns_txt') {
    return `Create a DNS TXT record at _orca-verify.${domain} with the exact value: ${token}`;
  }
  return `Publish the token as https://${domain}/.well-known/${token}.txt with the token as the exact body (max 1 KB).`;
}

function storePath(outputDir: string): string {
  return path.join(path.resolve(outputDir), OWNERSHIP_STORE_FILE);
}

function readStore(outputDir: string): Record<string, OwnershipStoreRecord> {
  const file = storePath(outputDir);
  if (!fs.existsSync(file)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    return parsed as Record<string, OwnershipStoreRecord>;
  } catch {
    return {};
  }
}

function writeStore(outputDir: string, store: Record<string, OwnershipStoreRecord>): void {
  const root = path.resolve(outputDir);
  fs.mkdirSync(root, { recursive: true });
  const now = Date.now();
  const cleaned: Record<string, OwnershipStoreRecord> = {};
  for (const [domain, record] of Object.entries(store)) {
    if (!record || typeof record.expiresAt !== 'string') continue;
    if (new Date(record.expiresAt).getTime() > now) cleaned[domain] = record;
  }
  const file = storePath(outputDir);
  const temp = `${file}.tmp-${process.pid}`;
  fs.writeFileSync(temp, `${JSON.stringify(cleaned, null, 2)}\n`, 'utf8');
  fs.renameSync(temp, file);
}

export function lookupOwnership(outputDir: string, domainRaw: string): OwnershipProof | undefined {
  let domain: string;
  try {
    domain = normalizeDomain(domainRaw);
  } catch {
    return undefined;
  }
  const record = readStore(outputDir)[domain];
  if (!record) return undefined;
  if (!record.expiresAt || new Date(record.expiresAt).getTime() <= Date.now()) return undefined;
  if (record.method !== 'dns_txt' && record.method !== 'well_known') return undefined;
  return {
    domain: record.domain,
    method: record.method,
    verifiedAt: record.verifiedAt,
    expiresAt: record.expiresAt,
    tokenHash: record.tokenHash,
    tokenHashPrefix: record.tokenHash.slice(0, 12),
  };
}

export async function verifyOwnership(params: {
  outputDir: string;
  domain: string;
  method: OwnershipMethod;
  token: string;
  deps?: OwnershipDeps;
}): Promise<OwnershipProof> {
  if (!params.outputDir || !path.isAbsolute(params.outputDir)) {
    throw new OwnershipError('Output folder must be an absolute path before ownership verification');
  }
  const domain = normalizeDomain(params.domain);
  const token = params.token.trim();
  if (!/^[A-Za-z0-9_-]{20,128}$/.test(token)) throw new OwnershipError('Ownership token is invalid');
  if (params.method !== 'dns_txt' && params.method !== 'well_known') {
    throw new OwnershipError('Ownership method must be dns_txt or well_known');
  }

  if (params.method === 'dns_txt') {
    const resolveTxt = params.deps?.resolveTxt ?? ((name: string) => dns.resolveTxt(name));
    let records: string[][];
    try {
      records = await resolveTxt(`_orca-verify.${domain}`);
    } catch (error) {
      throw new OwnershipError(`DNS TXT lookup failed: ${error instanceof Error ? error.message : String(error)}`);
    }
    const joined = records.map((chunks) => chunks.join(''));
    if (!joined.includes(token)) throw new OwnershipError('DNS TXT token was not found at _orca-verify.' + domain);
  } else {
    const fetchImpl = params.deps?.fetchImpl ?? fetch;
    const url = `https://${domain}/.well-known/${token}.txt`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), VERIFY_TIMEOUT_MS);
    let response: Response;
    try {
      response = await fetchImpl(url, { method: 'GET', redirect: 'manual', signal: controller.signal });
    } catch (error) {
      throw new OwnershipError(`Well-known file request failed: ${error instanceof Error ? error.message : String(error)}`);
    } finally {
      clearTimeout(timer);
    }
    if (response.status !== 200) throw new OwnershipError(`Well-known file returned HTTP ${response.status}`);
    const declaredLength = Number(response.headers.get('content-length') || '0');
    if (Number.isFinite(declaredLength) && declaredLength > MAX_WELL_KNOWN_BYTES) {
      throw new OwnershipError('Well-known file exceeds 1 KB');
    }
    const text = await response.text();
    if (Buffer.byteLength(text, 'utf8') > MAX_WELL_KNOWN_BYTES) throw new OwnershipError('Well-known file exceeds 1 KB');
    if (text.trim() !== token) throw new OwnershipError('Well-known file content does not match the token');
  }

  const now = new Date();
  const expires = new Date(now.getTime() + OWNERSHIP_TTL_DAYS * 24 * 60 * 60 * 1000);
  const tokenHash = sha256Hex(token);
  const record: OwnershipStoreRecord = {
    domain,
    method: params.method,
    verifiedAt: now.toISOString(),
    expiresAt: expires.toISOString(),
    tokenHash,
  };
  const store = readStore(params.outputDir);
  store[domain] = record;
  writeStore(params.outputDir, store);
  return {
    domain,
    method: params.method,
    verifiedAt: record.verifiedAt,
    expiresAt: record.expiresAt,
    tokenHash,
    tokenHashPrefix: tokenHash.slice(0, 12),
  };
}
