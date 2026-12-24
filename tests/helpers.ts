import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AuditContext, AuditRequestResult } from '../src/auditContext';
import { loadCatalog } from '../src/catalog';
import { JobManager } from '../src/jobManager';
import type { Job, RequestLogEntry, ScopeInput } from '../src/types';

export const CATALOG = loadCatalog();
export const TMP_BASE = path.join(process.env.LOCALAPPDATA || os.tmpdir(), 'Temp', 'opencode');

// Keep signing keys and the default schedule registry inside a scratch state
// directory so tests never write into the user's real LOCALAPPDATA state.
if (!process.env.PENTEST_APP_STATE_DIR) {
  fs.mkdirSync(TMP_BASE, { recursive: true });
  process.env.PENTEST_APP_STATE_DIR = fs.mkdtempSync(path.join(TMP_BASE, 'pentest-app-state-'));
}

export const WEAK_JWT = `eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.${Buffer.from(
  JSON.stringify({ sub: 'sage', role: 'admin' }),
).toString('base64url')}.`;
export const STRONG_JWT = `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.${Buffer.from(
  JSON.stringify({ sub: 'sage', exp: Math.floor(Date.now() / 1000) + 3600 }),
).toString('base64url')}.synthetic-signature-value`;

export const TEST_USERNAME = 'lab-tester@example.invalid';
export const TEST_PASSWORD = 'Lab-Test-Password-1!';

export function makeTempDir(prefix = 'pentest-app-test-'): string {
  fs.mkdirSync(TMP_BASE, { recursive: true });
  return fs.mkdtempSync(path.join(TMP_BASE, prefix));
}

export function removeDir(dir: string | undefined): void {
  if (!dir) return;
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    // Best-effort cleanup for test fixtures only.
  }
}

export function scopeInput(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    owner: 'Test Owner (authorized lab fixture)',
    target: 'http://127.0.0.1:1/',
    exclusions: 'none',
    environment: 'lab',
    timeWindow: 'automated test window',
    allowedTechniques: 'GET and OPTIONS only, read-only folder audit',
    ratePerSecond: 2,
    maxRequests: 500,
    allowRaise: false,
    outputDir: path.join(TMP_BASE, 'pentest-app-unused-output'),
    stopConditions: 'stop on any error or budget limit',
    localOwnershipDeclared: true,
    ...overrides,
  };
}

export async function waitFor(predicate: () => boolean, timeoutMs = 7000, intervalMs = 10): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await Bun.sleep(intervalMs);
  }
  throw new Error(`waitFor timed out after ${timeoutMs} ms`);
}

export async function runJob(manager: JobManager, overrides: Record<string, unknown> = {}): Promise<Job> {
  const draft = manager.createDraft(scopeInput(overrides) as ScopeInput);
  if (draft.errors.length > 0 || !draft.job) {
    throw new Error(`Draft failed: ${draft.errors.join('; ')}`);
  }
  manager.approve(draft.job.id);
  return manager.waitForJob(draft.job.id);
}

export function apiHeaders(handle: { token: string; url: string }, extra: Record<string, string> = {}): Record<string, string> {
  return {
    'X-App-Token': handle.token,
    Origin: handle.url,
    ...extra,
  };
}

export function statusOf(job: Job, checkId: string): string | undefined {
  return job.results[checkId]?.status;
}

export function readAllJobText(jobDir: string): string {
  let out = '';
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else out += `\n--- ${path.relative(jobDir, full)} ---\n${fs.readFileSync(full, 'utf8')}`;
    }
  };
  walk(jobDir);
  return out;
}

export interface MockResponseInput {
  status: number;
  body?: string;
  headers?: Record<string, string>;
  ms?: number;
}

export function mockAuditResponse(input: MockResponseInput, url = 'http://localhost/api/login'): AuditRequestResult {
  const body = Buffer.from(input.body ?? '', 'utf8');
  const headerEntries = Object.entries(input.headers ?? {}).map(
    ([key, value]) => [key.toLowerCase(), value] as [string, string],
  );
  return {
    url,
    method: 'POST',
    requestHeaders: {},
    response: {
      url,
      status: input.status,
      headerEntries,
      body,
      bodyTruncated: false,
      bodyBytes: body.length,
      durationMs: input.ms ?? 10,
      redirects: [],
      setCookies: [],
    },
  };
}

export function mockAuditContext(
  request: (options: Parameters<AuditContext['request']>[0]) => Promise<AuditRequestResult>,
  overrides: Partial<AuditContext> = {},
): AuditContext {
  const logs: RequestLogEntry[] = [];
  const base = {
    job: {
      logs,
      scope: {
        loginEndpoint: '/api/login',
        allowLoginBurst: true,
        extraPaths: [],
      },
      results: {},
      manual: {},
      cookieObservations: [],
      stats: { requestsMade: 0 },
    },
    catalog: CATALOG,
    paths: {},
    baseline: { library: {} },
    signal: new AbortController().signal,
    account: { username: TEST_USERNAME, password: TEST_PASSWORD },
    secrets: [TEST_PASSWORD],
    observations: [],
    request,
    acquireRequest: async () => undefined,
    record: async () => undefined,
    persist: async () => undefined,
    getCached: async <T>(_key: string, loader: () => Promise<T>) => loader(),
  } as unknown as AuditContext;
  return { ...base, ...overrides };
}

export function hardenedHeaders(): Record<string, string> {
  return {
    'Content-Security-Policy': "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    Server: 'Hidden',
  };
}
