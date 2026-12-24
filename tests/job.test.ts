import { afterEach, describe, expect, test } from 'bun:test';
import fs from 'node:fs';
import path from 'node:path';
import { createLabServer } from '../lab/server';
import type { AuditContext, AuditRequestResult } from '../src/auditContext';
import { ALL_MODULES } from '../src/checks/index';
import { buildCoverage, buildFindings } from '../src/coverage';
import { JobManager, JobStateError } from '../src/jobManager';
import { sha256Hex } from '../src/lifecycle';
import { RateLimiter, StopError } from '../src/rateLimiter';
import { expandRegistrations, type CheckModule } from '../src/registry';
import { J2_REASON } from '../src/scope';
import { SIGNATURE_THREAT_MODEL, verifySignedObject } from '../src/signing';
import type { Job } from '../src/types';
import { APP_VERSION } from '../src/version';
import {
  CATALOG,
  STRONG_JWT,
  TEST_PASSWORD,
  TEST_USERNAME,
  WEAK_JWT,
  makeTempDir,
  readAllJobText,
  removeDir,
  runJob,
  scopeInput,
  waitFor,
} from './helpers';

const tempDirs: string[] = [];
const servers: Array<{ stop: (force?: boolean) => void }> = [];

const AUTO_IDS = CATALOG.checks.filter((check) => check.otomasi === 'otomatis').map((check) => check.id);

afterEach(() => {
  while (servers.length > 0) {
    try {
      servers.pop()?.stop(true);
    } catch {
      // Server already stopped.
    }
  }
  while (tempDirs.length > 0) removeDir(tempDirs.pop());
});

function track<T extends { stop: (force?: boolean) => void }>(server: T): T {
  servers.push(server);
  return server;
}

function tempOut(): string {
  const dir = makeTempDir('pentest-job-');
  tempDirs.push(dir);
  return dir;
}

function stubModules(overrides: Record<string, Partial<CheckModule>> = {}): CheckModule[] {
  return expandRegistrations(ALL_MODULES).expanded.map((mod) => {
    const override = overrides[mod.id];
    if (!override) {
      return {
        id: mod.id,
        prasyarat: () => false,
        prasyaratDetail: () => 'stubbed module is inactive in this test',
        run: async () => ({ status: 'TIDAK BISA DIUJI' as const, evidence: [], detail: 'stubbed module is inactive' }),
      };
    }
    return {
      id: mod.id,
      prasyarat: override.prasyarat ?? (() => true),
      ...(override.prasyaratDetail ? { prasyaratDetail: override.prasyaratDetail } : {}),
      run: override.run ?? (async () => ({ status: 'BERSIH' as const, evidence: [], detail: 'stub BERSIH' })),
    };
  });
}

function statusMap(job: Job): Record<string, string> {
  const map: Record<string, string> = {};
  for (const id of AUTO_IDS) map[id] = job.results[id]?.status ?? 'MISSING';
  return map;
}

function requestEvidence(result: AuditRequestResult, label: string) {
  return {
    label,
    request: { method: result.method, url: result.url, headers: result.requestHeaders },
    response: {
      status: result.response.status,
      headers: result.response.headerEntries,
      note: `status=${result.response.status}`,
    },
  };
}

describe('synthetic lab positive and negative runs', () => {
  test('Lab A over HTTPS with WEAK_JWT and a declared test account returns TEMUAN for every automatic check', async () => {
    const lab = createLabServer({ port: 0, vulnerable: true, tls: true });
    try {
      const manager = new JobManager(CATALOG);
      const outputDir = tempOut();
      const job = await runJob(manager, {
        target: lab.url,
        outputDir,
        ratePerSecond: 10,
        allowRaise: true,
        accountUsername: TEST_USERNAME,
        accountPassword: TEST_PASSWORD,
        loginEndpoint: '/api/login',
        allowLoginBurst: true,
        jwtToken: WEAK_JWT,
      });

      expect(job.status).toBe('completed');
      expect(job.kind).toBe('http');
      expect(job.schemaVersion).toBe(2);
      expect(job.catalogSha256).toHaveLength(64);
      expect(job.pathsSha256).toHaveLength(64);
      expect(job.baselineSha256).toHaveLength(64);
      expect(Object.keys(job.results).length).toBe(33);
      expect(job.results.J2).toBeUndefined();
      for (const id of AUTO_IDS) {
        expect(job.results[id]?.status).toBe('TEMUAN');
      }
      expect(job.results.J1.evidence[0]?.response?.note ?? '').toContain('protocol=TLSv1.2');
      expect(job.results.J1.evidence[0]?.response?.note ?? '').toContain('cipher=AES128-SHA');
      expect(job.results.C1.summary).toContain('30');

      const coverage = buildCoverage(job, CATALOG);
      expect(coverage.length).toBe(76);
      const rowsById = new Map(coverage.map((row) => [row.id, row]));
      expect(coverage.filter((row) => row.otomasi === 'otomatis' && row.status === 'TEMUAN').length).toBe(33);
      expect(coverage.filter((row) => row.otomasi === 'manual' && row.status === 'Belum').length).toBe(42);
      expect(rowsById.get('J2')).toMatchObject({ status: 'TIDAK BISA DIUJI', source: 'tidak_bisa', alasan: J2_REASON });

      const findings = buildFindings(job, CATALOG, manager.guidance);
      expect(findings.length).toBe(33);
      expect(new Set(findings.map((finding) => finding.id)).size).toBe(33);
      for (const finding of findings) {
        expect(finding.source).toBe('auto');
        expect(finding.lifecycleStatus).toBe('DITEMUKAN');
        expect(finding.id).toMatch(/^[A-Z]\d+-[0-9a-f]{8}$/);
        expect(finding.fix.length).toBeGreaterThan(0);
        expect(finding.steps.length).toBeGreaterThan(0);
      }

      const jobDir = job.jobDir as string;
      for (const name of ['job.json', 'findings.md', 'report.md', 'request-log.jsonl', 'manifest.json', 'fix-prompts.md']) {
        expect(fs.existsSync(path.join(jobDir, name))).toBe(true);
      }
      const promptFiles = fs
        .readdirSync(path.join(jobDir, 'fix-prompts'))
        .filter((name) => /^[A-Z]\d+-[0-9a-f]{8}\.md$/.test(name));
      expect(promptFiles.length).toBe(33);
      const prompts = manager.readFixPrompts(job.id);
      expect(Object.keys(prompts.prompts).length).toBe(33);
      expect(prompts.combined.startsWith('# Fix prompts - combined')).toBe(true);
      for (const finding of findings) {
        expect(prompts.prompts[finding.id]).toContain(`# Fix prompt - ${finding.id}`);
        expect(prompts.combined).toContain(`# Fix prompt - ${finding.id}`);
      }

      const manifest = JSON.parse(fs.readFileSync(path.join(jobDir, 'manifest.json'), 'utf8'));
      expect(manifest.manifestVersion).toBe(2);
      expect(manifest.appVersion).toBe(APP_VERSION);
      expect(manifest.appVersion).toBe('2.2.0');
      expect(manifest.jobId).toBe(job.id);
      expect(manifest.jobStatus).toBe('completed');
      expect(manifest.startedAt).toBeTruthy();
      expect(manifest.finishedAt).toBeTruthy();
      expect(manifest.checksRun.length).toBe(33);
      expect(manifest.checksRun.every((row: { status: string }) => row.status === 'TEMUAN')).toBe(true);
      expect(manifest.tidakBisa).toEqual([{ id: 'J2', otomasi: 'tidak_bisa', alasan: J2_REASON }]);
      expect(manifest.manualPending.length).toBe(42);
      expect(manifest.signatureAlgorithm).toBe('ed25519');
      expect(manifest.signature).toMatch(/^[A-Za-z0-9_-]+$/);
      expect(manifest.note).toContain('Evidence manifest hashed over every bundle file');
      expect(manifest.note).toContain(SIGNATURE_THREAT_MODEL);
      expect(verifySignedObject(manifest).valid).toBe(true);
      expect(manifest.runtime.appVersion).toBe(APP_VERSION);
      expect(manifest.authorization.target).toBe(job.scope.target);
      expect(manifest.authorization.approvedAt).toBe(job.approvedAt);
      for (const key of [
        'report.md',
        'job.json',
        'findings.md',
        'request-log.jsonl',
        'fix-prompts.md',
        'SHA256SUMS',
        'verify-manifest.mjs',
        'catalog/checks.json',
        'catalog/paths.json',
        'catalog/dependency-baseline.json',
        'catalog/guidance.json',
      ]) {
        expect(manifest.hashes[key]).toMatch(/^[0-9a-f]{64}$/);
      }
      for (const name of promptFiles) {
        expect(manifest.hashes[`fix-prompts/${name}`]).toBe(
          sha256Hex(fs.readFileSync(path.join(jobDir, 'fix-prompts', name))),
        );
      }
      expect(manifest.hashes['report.md']).toBe(sha256Hex(fs.readFileSync(path.join(jobDir, 'report.md'))));
      expect(manifest.hashes['job.json']).toBe(sha256Hex(fs.readFileSync(path.join(jobDir, 'job.json'))));
      expect(manifest.hashes['catalog/checks.json']).toBe(job.catalogSha256);

      const report = fs.readFileSync(path.join(jobDir, 'report.md'), 'utf8');
      for (const field of [
        '- **Title**',
        '- **Asset**',
        '- **Weakness**',
        '- **Severity**',
        '- **Summary**',
        '- **Steps to Reproduce**',
        '- **Impact**',
        '- **Evidence**',
        '- **Suggested Fix**',
        '- **Not Tested**',
      ]) {
        expect(report).toContain(field);
      }
      expect(report).toContain('## Confirmed findings (open)');
      expect(report).toContain('## Belum terbukti');
      expect(report).toContain('Result counts: 33 TEMUAN, 0 BERSIH, 1 TIDAK BISA DIUJI, 42 Belum');

      const methods = new Set(job.logs.map((entry) => entry.method));
      expect(Array.from(methods).sort()).toEqual(['GET', 'OPTIONS', 'POST', 'TLS']);
      const tlsLogs = job.logs.filter((entry) => entry.method === 'TLS');
      expect(tlsLogs.length).toBe(1);
      expect(tlsLogs[0]?.kind).toBe('tls');
      const httpPosts = job.logs.filter((entry) => entry.method === 'POST' && entry.source !== 'browser');
      expect(httpPosts.length).toBe(36);
      for (const post of httpPosts) {
        expect(new URL(post.url).pathname).toBe('/api/login');
        expect(['C1', 'C2']).toContain(post.checkId);
      }
      expect(httpPosts.some((entry) => entry.checkId === 'C1')).toBe(true);
      expect(httpPosts.some((entry) => entry.checkId === 'C2')).toBe(true);
      const browserPosts = job.logs.filter((entry) => entry.method === 'POST' && entry.source === 'browser');
      expect(browserPosts.length).toBe(1);
      expect(browserPosts[0]?.checkId).toBe('K3');
      expect(browserPosts[0]?.kind).toBe('browser');
      expect(new URL(browserPosts[0]?.url ?? '').pathname).toBe('/api/login');
      const browserLogs = job.logs.filter((entry) => entry.source === 'browser');
      expect(browserLogs.length).toBeGreaterThan(0);
      expect(browserLogs.every((entry) => entry.kind === 'browser')).toBe(true);
      // Blocked browser requests are logged for evidence but never consume budget.
      const blockedLogs = job.logs.filter((entry) => typeof entry.error === 'string' && entry.error.startsWith('blocked:'));
      expect(blockedLogs.length).toBeGreaterThan(0);
      expect(blockedLogs.every((entry) => entry.source === 'browser' && ['F5', 'K1', 'K2', 'K3'].includes(entry.checkId ?? ''))).toBe(true);
      const chargedLogs = job.logs.filter((entry) => !(typeof entry.error === 'string' && entry.error.startsWith('blocked:')));
      expect(job.stats.requestsMade).toBe(chargedLogs.length);

      const allText = readAllJobText(jobDir);
      for (const forbidden of [
        TEST_PASSWORD,
        TEST_USERNAME,
        WEAK_JWT,
        'synthetic-session-value',
        'synthetic-token-value',
        'refs/heads/main',
        'APP_ENV=local',
        'CREATE TABLE users',
        'synthetic-config-value',
      ]) {
        expect(allText).not.toContain(forbidden);
      }
    } finally {
      lab.stop();
    }
  }, 60000);

  test('Lab B over HTTPS is BERSIH for every automatic check with no false positives and redacted secrets', async () => {
    const lab = createLabServer({ port: 0, vulnerable: false, tls: true });
    try {
      const manager = new JobManager(CATALOG);
      const outputDir = tempOut();
      const job = await runJob(manager, {
        target: lab.url,
        outputDir,
        ratePerSecond: 10,
        allowRaise: true,
        accountUsername: TEST_USERNAME,
        accountPassword: TEST_PASSWORD,
        loginEndpoint: '/api/login',
        allowLoginBurst: true,
        jwtToken: STRONG_JWT,
      });

      expect(job.status).toBe('completed');
      expect(Object.keys(job.results).length).toBe(33);
      for (const id of AUTO_IDS) {
        expect(job.results[id]?.status).toBe('BERSIH');
      }
      expect(statusMap(job).J1).toBe('BERSIH');
      expect(job.results.J1.summary).toContain('TLSv1.3');
      expect(job.results.C1.summary).toContain('429');
      expect(buildFindings(job, CATALOG, manager.guidance)).toEqual([]);

      const coverage = buildCoverage(job, CATALOG);
      expect(coverage.length).toBe(76);
      expect(coverage.filter((row) => row.status === 'TEMUAN')).toEqual([]);
      expect(coverage.filter((row) => row.otomasi === 'otomatis' && row.status === 'BERSIH').length).toBe(33);
      expect(coverage.filter((row) => row.otomasi === 'manual' && row.status === 'Belum').length).toBe(42);
      expect(coverage.find((row) => row.id === 'J2')).toMatchObject({ status: 'TIDAK BISA DIUJI', alasan: J2_REASON });

      const jobDir = job.jobDir as string;
      const manifest = JSON.parse(fs.readFileSync(path.join(jobDir, 'manifest.json'), 'utf8'));
      expect(manifest.checksRun.length).toBe(33);
      expect(manifest.checksRun.every((row: { status: string }) => row.status === 'BERSIH')).toBe(true);
      expect(manifest.tidakBisa).toEqual([{ id: 'J2', otomasi: 'tidak_bisa', alasan: J2_REASON }]);
      expect(fs.readdirSync(path.join(jobDir, 'fix-prompts'))).toEqual([]);
      expect(fs.readFileSync(path.join(jobDir, 'fix-prompts.md'), 'utf8')).toContain('No confirmed findings');

      const report = fs.readFileSync(path.join(jobDir, 'report.md'), 'utf8');
      expect(report).toContain('No open confirmed findings were recorded in this job.');
      expect(report).toContain('Result counts: 0 TEMUAN, 33 BERSIH, 1 TIDAK BISA DIUJI, 42 Belum');
      expect(manager.readFixPrompts(job.id).prompts).toEqual({});

      const httpPosts = job.logs.filter((entry) => entry.method === 'POST' && entry.source !== 'browser');
      expect(httpPosts.length).toBeGreaterThan(0);
      for (const post of httpPosts) {
        expect(new URL(post.url).pathname).toBe('/api/login');
        expect(['C1', 'C2']).toContain(post.checkId);
      }
      const browserPosts = job.logs.filter((entry) => entry.method === 'POST' && entry.source === 'browser');
      expect(browserPosts.length).toBe(1);
      expect(browserPosts[0]?.checkId).toBe('K3');
      expect(browserPosts[0]?.kind).toBe('browser');
      for (const entry of job.logs) {
        expect(['GET', 'OPTIONS', 'POST', 'TLS']).toContain(entry.method);
        if (entry.method === 'TLS') expect(entry.kind).toBe('tls');
        if (entry.source === 'browser') expect(entry.kind).toBe('browser');
      }
      expect(job.stats.requestsMade).toBe(job.logs.length);

      const allText = readAllJobText(jobDir);
      for (const forbidden of [TEST_PASSWORD, TEST_USERNAME, STRONG_JWT, 'synthetic-session-value']) {
        expect(allText).not.toContain(forbidden);
      }
      expect(job.manual).toEqual({});
      expect(job.retests).toBeUndefined();
    } finally {
      lab.stop();
    }
  }, 60000);
});

describe('redirect handling, shared budget, rate limit, and stop/resume', () => {
  test('follows in-scope redirects, counts every hop, and blocks same-base-escape and cross-port redirects', async () => {
    const requested: string[] = [];
    let trapHits = 0;
    const trap = track(
      Bun.serve({
        hostname: '127.0.0.1',
        port: 0,
        fetch() {
          trapHits += 1;
          return new Response('TRAP', { status: 200 });
        },
      }),
    );
    const server = track(
      Bun.serve({
        hostname: '127.0.0.1',
        port: 0,
        fetch(req) {
          const url = new URL(req.url);
          requested.push(`${req.method} ${url.pathname}`);
          if (url.pathname === '/app/start') {
            return new Response(null, { status: 302, headers: { Location: '/app/next' } });
          }
          if (url.pathname === '/app/next') return new Response('<html><body>landed</body></html>', { status: 200 });
          if (url.pathname === '/app/escape-port') {
            return new Response(null, { status: 302, headers: { Location: `http://127.0.0.1:${trap.port}/trap` } });
          }
          if (url.pathname === '/app/escape-base') {
            return new Response(null, { status: 302, headers: { Location: '/outside' } });
          }
          if (url.pathname === '/outside') return new Response('OUTSIDE-BASE', { status: 200 });
          return new Response('Not Found', { status: 404 });
        },
      }),
    );

    const customA2: Partial<CheckModule> = {
      prasyarat: () => true,
      async run(ctx) {
        const inside = await ctx.request({ path: '/start', method: 'GET', follow: true, label: 'in-scope redirect', checkId: 'A2' });
        const portEscape = await ctx.request({ path: '/escape-port', method: 'GET', follow: true, label: 'cross-port redirect', checkId: 'A2' });
        const baseEscape = await ctx.request({ path: '/escape-base', method: 'GET', follow: true, label: 'base-escape redirect', checkId: 'A2' });
        const portBlocked = portEscape.response.redirects[0]?.allowed === false;
        const baseBlocked = baseEscape.response.redirects[0]?.allowed === false;
        return {
          status: 'BERSIH',
          detail: `inside status=${inside.response.status} hops=${inside.response.redirects.length}; port blocked=${portBlocked}; base blocked=${baseBlocked}`,
          evidence: [requestEvidence(inside, 'in-scope redirect result'), requestEvidence(portEscape, 'cross-port redirect result'), requestEvidence(baseEscape, 'base-escape redirect result')],
        };
      },
    };

    const manager = new JobManager(CATALOG, { modules: stubModules({ A2: customA2 }) });
    const job = await runJob(manager, {
      target: `http://127.0.0.1:${server.port}/app`,
      outputDir: tempOut(),
      ratePerSecond: 10,
      allowRaise: true,
      maxRequests: 20,
    });

    expect(job.status).toBe('completed');
    expect(job.results.A2.status).toBe('BERSIH');
    expect(job.results.A2.summary).toContain('inside status=200 hops=1');
    expect(job.results.A2.summary).toContain('port blocked=true');
    expect(job.results.A2.summary).toContain('base blocked=true');
    expect(trapHits).toBe(0);
    expect(requested).toContain('GET /app/start');
    expect(requested).toContain('GET /app/next');
    expect(requested).not.toContain('GET /outside');
    expect(requested).not.toContain('GET /trap');

    const urls = job.logs.map((entry) => new URL(entry.url).pathname);
    expect(urls).toEqual(['/app/start', '/app/next', '/app/escape-port', '/app/escape-base']);
    expect(job.logs[0]?.status).toBe(302);
    expect(job.logs[1]?.status).toBe(200);
    expect(job.logs[2]?.status).toBe(302);
    expect(job.logs[3]?.status).toBe(302);
    expect(job.stats.requestsMade).toBe(4);
    const firstResult = job.results.A2.evidence[0];
    expect(firstResult?.response?.status).toBe(200);
    const requestLogText = fs.readFileSync(path.join(job.jobDir as string, 'request-log.jsonl'), 'utf8');
    expect(requestLogText).not.toContain('/trap');
    const jobText = readAllJobText(job.jobDir as string);
    expect(jobText).not.toContain('OUTSIDE-BASE');
  }, 15000);

  test('POST to the declared login endpoint never follows a redirect', async () => {
    const requested: string[] = [];
    const server = track(
      Bun.serve({
        hostname: '127.0.0.1',
        port: 0,
        async fetch(req) {
          const url = new URL(req.url);
          requested.push(`${req.method} ${url.pathname}`);
          if (url.pathname === '/login') {
            await req.text().catch(() => '');
            return new Response(null, { status: 302, headers: { Location: '/after-login' } });
          }
          if (url.pathname === '/after-login') return new Response('SHOULD-NOT-BE-REACHED', { status: 200 });
          return new Response('other', { status: 200 });
        },
      }),
    );

    const customC2: Partial<CheckModule> = {
      prasyarat: () => true,
      async run(ctx) {
        const result = await ctx.request({
          path: '/login',
          method: 'POST',
          body: JSON.stringify({ username: 'synthetic', password: 'synthetic' }),
          follow: true,
          loginAttempt: 'C2',
          label: 'POST redirect test',
          checkId: 'C2',
        });
        return {
          status: 'BERSIH',
          detail: `post status=${result.response.status} redirects=${result.response.redirects.length} allowed=${String(result.response.redirects[0]?.allowed)}`,
          evidence: [requestEvidence(result, 'POST redirect result')],
        };
      },
    };

    const manager = new JobManager(CATALOG, { modules: stubModules({ C2: customC2 }) });
    const job = await runJob(manager, {
      target: `http://127.0.0.1:${server.port}/`,
      outputDir: tempOut(),
      ratePerSecond: 10,
      allowRaise: true,
      loginEndpoint: '/login',
      maxRequests: 10,
    });

    expect(job.status).toBe('completed');
    expect(job.results.C2.status).toBe('BERSIH');
    expect(job.results.C2.summary).toBe('post status=302 redirects=1 allowed=true');
    expect(requested).toEqual(['POST /login']);
    expect(job.logs.length).toBe(1);
    expect(job.logs[0]?.method).toBe('POST');
    expect(new URL(job.logs[0]?.url ?? '').pathname).toBe('/login');
  }, 10000);

  test('RateLimiter spaces request starts and aborts a pending wait', async () => {
    const limiter = new RateLimiter(50);
    expect(limiter.minIntervalMs).toBe(20);
    const stamps: number[] = [];
    for (let i = 0; i < 5; i += 1) {
      await limiter.wait();
      // Measure with the monotonic clock so a wall-clock step cannot make two
      // starts look simultaneous or reversed.
      stamps.push(performance.now());
    }
    for (let i = 1; i < stamps.length; i += 1) {
      expect(stamps[i] - stamps[i - 1]).toBeGreaterThanOrEqual(18);
    }
    expect(stamps[4] - stamps[0]).toBeGreaterThanOrEqual(76);

    const slow = new RateLimiter(0.1);
    await slow.wait();
    const controller = new AbortController();
    const pending = slow.wait(controller.signal);
    setTimeout(() => controller.abort(), 20);
    await expect(pending).rejects.toBeInstanceOf(StopError);

    const aborted = new AbortController();
    aborted.abort();
    await expect(new RateLimiter(1).wait(aborted.signal)).rejects.toBeInstanceOf(StopError);
  });

  test('shares one request budget and rate limit across modules and refuses resume when exhausted', async () => {
    const requested: string[] = [];
    const server = track(
      Bun.serve({
        hostname: '127.0.0.1',
        port: 0,
        fetch(req) {
          const url = new URL(req.url);
          requested.push(url.pathname);
          return new Response('ok', { status: 200 });
        },
      }),
    );

    const customModules: Record<string, Partial<CheckModule>> = {
      A2: {
        prasyarat: () => true,
        async run(ctx) {
          const first = await ctx.request({ path: '/a2/one', method: 'GET', label: 'A2 one', checkId: 'A2' });
          const second = await ctx.request({ path: '/a2/two', method: 'GET', label: 'A2 two', checkId: 'A2' });
          return {
            status: 'BERSIH',
            detail: `A2 completed ${first.response.status}/${second.response.status}`,
            evidence: [requestEvidence(first, 'A2 first'), requestEvidence(second, 'A2 second')],
          };
        },
      },
      A3: {
        prasyarat: () => true,
        async run(ctx) {
          await ctx.request({ path: '/a3/one', method: 'GET', label: 'A3 one', checkId: 'A3' });
          const overBudget = await ctx.request({ path: '/a3/two', method: 'GET', label: 'A3 two', checkId: 'A3' });
          return { status: 'BERSIH', detail: `A3 completed ${overBudget.response.status}`, evidence: [] };
        },
      },
    };

    const manager = new JobManager(CATALOG, { modules: stubModules(customModules) });
    const outputDir = tempOut();
    const job = await runJob(manager, {
      target: `http://127.0.0.1:${server.port}/`,
      outputDir,
      ratePerSecond: 5,
      allowRaise: true,
      maxRequests: 3,
    });

    expect(job.status).toBe('stopped');
    expect(job.stopReason).toBe('Request budget reached (3 requests)');
    expect(job.stats.requestsMade).toBe(3);
    expect(job.logs.length).toBe(3);
    expect(job.results.A2.status).toBe('BERSIH');
    expect(job.results.A3).toBeUndefined();
    expect(requested).toEqual(['/a2/one', '/a2/two', '/a3/one']);
    expect(job.logs.map((entry) => entry.checkId)).toEqual(['A2', 'A2', 'A3']);

    // The limiter is shared: spacing holds within A2 and across the A2/A3 boundary.
    for (let i = 1; i < job.logs.length; i += 1) {
      const gap = Date.parse(job.logs[i].time) - Date.parse(job.logs[i - 1].time);
      expect(gap).toBeGreaterThanOrEqual(140);
    }
    expect(Date.parse(job.logs[2].time) - Date.parse(job.logs[0].time)).toBeGreaterThanOrEqual(350);

    const coverage = buildCoverage(job, CATALOG);
    const a3 = coverage.find((row) => row.id === 'A3');
    expect(a3?.status).toBe('TIDAK BISA DIUJI');
    expect(a3?.alasan).toBe('Request budget reached (3 requests)');
    const a4 = coverage.find((row) => row.id === 'A4');
    expect(a4?.status).toBe('TIDAK BISA DIUJI');
    expect(a4?.alasan).toBe('Request budget reached (3 requests)');

    expect(() => manager.resume(job.id)).toThrow('Request budget is exhausted; create a new draft with a higher approved budget');
    expect(manager.getJob(job.id).status).toBe('stopped');
    expect(readAllJobText(job.jobDir as string)).toContain('Request budget reached (3 requests)');
  }, 15000);

  test('stop cancels the in-flight request, persists progress, and resume skips completed checks', async () => {
    const requested: string[] = [];
    const server = track(
      Bun.serve({
        hostname: '127.0.0.1',
        port: 0,
        async fetch(req) {
          const url = new URL(req.url);
          requested.push(url.pathname);
          if (url.pathname === '/slow') await Bun.sleep(300);
          return new Response('ok', { status: 200 });
        },
      }),
    );

    const customModules: Record<string, Partial<CheckModule>> = {
      A2: {
        prasyarat: () => true,
        async run(ctx) {
          const first = await ctx.request({ path: '/a2/one', method: 'GET', label: 'A2 one', checkId: 'A2' });
          const second = await ctx.request({ path: '/a2/two', method: 'GET', label: 'A2 two', checkId: 'A2' });
          return { status: 'BERSIH', detail: `A2 ${first.response.status}/${second.response.status}`, evidence: [] };
        },
      },
      A4: {
        prasyarat: () => true,
        async run(ctx) {
          const slow = await ctx.request({ path: '/slow', method: 'GET', label: 'A4 slow', checkId: 'A4' });
          return { status: 'BERSIH', detail: `A4 ${slow.response.status}`, evidence: [] };
        },
      },
    };

    const manager = new JobManager(CATALOG, { modules: stubModules(customModules) });
    const outputDir = tempOut();
    const draft = manager.createDraft(
      scopeInput({
        target: `http://127.0.0.1:${server.port}/`,
        outputDir,
        ratePerSecond: 10,
        allowRaise: true,
        maxRequests: 50,
      }) as never,
    );
    expect(draft.errors).toEqual([]);
    const jobId = draft.job!.id;
    manager.approve(jobId);
    await waitFor(
      () => manager.getJob(jobId).results.A2?.status === 'BERSIH' && requested.includes('/slow'),
      5000,
      5,
    );
    const a2RanAt = manager.getJob(jobId).results.A2.ranAt;
    expect(manager.getJob(jobId).results.A3.status).toBe('TIDAK BISA DIUJI');

    const stopped = await manager.stop(jobId);
    expect(stopped.status).toBe('stopped');
    expect(stopped.stopReason).toBe('Stopped by user');
    expect(stopped.finishedAt).toBeDefined();
    expect(manager.getJob(jobId).results.A2.status).toBe('BERSIH');
    expect(manager.getJob(jobId).results.A4).toBeUndefined();
    expect(manager.getJob(jobId).logs.some((entry) => entry.error === 'stopped')).toBe(true);
    expect(requested).toEqual(['/a2/one', '/a2/two', '/slow']);

    const stoppedText = readAllJobText(stopped.jobDir as string);
    expect(stoppedText).toContain('- Job status: stopped (Stopped by user)');
    expect(stoppedText).toContain('Stopped by user');
    expect(stoppedText).toContain('A4');

    const resumed = manager.resume(jobId);
    expect(resumed.status).toBe('running');
    const finished = await manager.waitForJob(jobId);
    expect(finished.status).toBe('completed');
    expect(Object.keys(finished.results).length).toBe(33);
    expect(finished.results.A2.ranAt).toBe(a2RanAt);
    expect(finished.results.A4.status).toBe('BERSIH');
    expect(finished.logs.length).toBe(4);
    expect(finished.stats.requestsMade).toBe(4);
    expect(requested).toEqual(['/a2/one', '/a2/two', '/slow', '/slow']);
    expect(requested.filter((pathname) => pathname === '/a2/one').length).toBe(1);

    const finishedText = readAllJobText(finished.jobDir as string);
    expect(finishedText).toContain('- Job status: completed');
    expect(finishedText).not.toContain('- Job status: stopped');
    expect(finishedText).toContain('- Job status: completed');
    expect(() => manager.resume(jobId)).toThrow(JobStateError);
  }, 15000);
});
