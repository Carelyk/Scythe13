import { describe, expect, test } from 'bun:test';
import fs from 'node:fs';
import path from 'node:path';
import {
  BrowserManager,
  buildHostResolverRules,
  isBrowserAvailable,
  type BrowserProvider,
  type BrowserTraffic,
} from '../src/browser';
import { ALL_MODULES } from '../src/checks/index';
import { K2, K3, domXssModule } from '../src/checks/browserChecks';
import { parseAllowedTarget } from '../src/guard';
import { JobManager, type JobBrowserProvider } from '../src/jobManager';
import { StopError } from '../src/rateLimiter';
import { expandRegistrations, type CheckModule, type ModuleRegistration } from '../src/registry';
import { buildPlan } from '../src/scope';
import type { Job, RequestLogEntry, ScopeRecord } from '../src/types';
import {
  CATALOG,
  TMP_BASE,
  TEST_PASSWORD,
  TEST_USERNAME,
  makeTempDir,
  mockAuditContext,
  readAllJobText,
  removeDir,
  runJob,
  scopeInput,
  waitFor,
} from './helpers';

function stubModules(overrides: Record<string, Partial<CheckModule>> = {}): ModuleRegistration[] {
  return expandRegistrations(ALL_MODULES).expanded.map((mod) => {
    const override = overrides[mod.id];
    return {
      ...mod,
      prasyarat: () => true,
      run: async () => ({ status: 'BERSIH' as const, detail: `${mod.id} stub`, evidence: [] }),
      ...(override ?? {}),
    };
  });
}

function tempOut(): string {
  return path.join(makeTempDir('pentest-app-browser-test-'), 'out');
}

describe('headless browser provider over CDP', () => {
  test('clears cookies and storage between checks and removes the profile on close', async () => {
    if (!isBrowserAvailable()) throw new Error('Brave executable is required for Stage 2 browser tests');
    const server = Bun.serve({
      hostname: '127.0.0.1',
      port: 0,
      fetch() {
        return new Response('<!doctype html><html><body><h1>state fixture</h1></body></html>', {
          headers: { 'Content-Type': 'text/html; charset=utf-8' },
        });
      },
    });
    const profileBaseDir = makeTempDir('pentest-browser-profile-base-');
    const allowed = parseAllowedTarget(`http://localhost:${server.port}/`);
    const controller = new AbortController();
    const manager = new BrowserManager({ allowed, environment: 'lab', signal: controller.signal, profileBaseDir });
    let profileDir: string | undefined;
    try {
      const first = await manager.withPage(async (page) => {
        await page.navigate(`${allowed.origin}/`);
        await page.evaluate(`localStorage.setItem('leftover', 'secret'); document.cookie = 'leftover_cookie=1; Path=/'; true`);
        const before = await page.evaluate<string>(`JSON.stringify({ ls: localStorage.length, cookie: document.cookie })`);
        await page.clearState(allowed.origin);
        const afterClear = await page.evaluate<string>(`JSON.stringify({ ls: localStorage.length, cookie: document.cookie })`);
        await page.evaluate(`localStorage.setItem('leftover', 'secret'); document.cookie = 'leftover_cookie=1; Path=/'; true`);
        return { before, afterClear };
      });
      expect(JSON.parse(first.before)).toMatchObject({ ls: 1 });
      expect(JSON.parse(first.before).cookie).toContain('leftover_cookie=1');
      expect(JSON.parse(first.afterClear)).toEqual({ ls: 0, cookie: '' });

      profileDir = manager.activeProfileDir();
      expect(profileDir).toBeDefined();
      expect(fs.existsSync(profileDir as string)).toBe(true);

      const second = await manager.withPage(async (page) => {
        await page.navigate(`${allowed.origin}/`);
        return page.evaluate<string>(`JSON.stringify({ ls: localStorage.length, cookie: document.cookie })`);
      });
      expect(JSON.parse(second)).toEqual({ ls: 0, cookie: '' });
    } finally {
      await manager.close();
      server.stop(true);
    }
    expect(manager.isRunning()).toBe(false);
    expect(profileDir && fs.existsSync(profileDir)).toBe(false);
    removeDir(profileBaseDir);
  }, 30000);

  test('blocks out-of-scope subresources and redirects before any network request', async () => {
    if (!isBrowserAvailable()) throw new Error('Brave executable is required for Stage 2 browser tests');
    let trapHits = 0;
    const trap = Bun.serve({
      hostname: '127.0.0.1',
      port: 0,
      fetch() {
        trapHits += 1;
        return new Response('trap response', { status: 200 });
      },
    });
    const trapOrigin = `http://localhost:${trap.port}`;
    let fenceOrigin = '';
    const fence = Bun.serve({
      hostname: '127.0.0.1',
      port: 0,
      fetch(request) {
        const pathname = new URL(request.url).pathname;
        if (pathname === '/redirect') {
          return new Response(null, { status: 302, headers: { Location: `${trapOrigin}/redirect-target` } });
        }
        if (pathname === '/redirect-in-scope') {
          return new Response(null, { status: 302, headers: { Location: `${fenceOrigin}/final` } });
        }
        if (pathname === '/final') {
          return new Response('<!doctype html><html><body><h1>final in scope</h1></body></html>', {
            headers: { 'Content-Type': 'text/html; charset=utf-8' },
          });
        }
        return new Response(
          `<!doctype html><html><body><img src="${trapOrigin}/pixel.png"><script src="${trapOrigin}/evil.js"></script><h1>fence</h1></body></html>`,
          { headers: { 'Content-Type': 'text/html; charset=utf-8' } },
        );
      },
    });
    fenceOrigin = `http://localhost:${fence.port}`;
    const profileBaseDir = makeTempDir('pentest-browser-fence-base-');
    const allowed = parseAllowedTarget(`${fenceOrigin}/`);
    const manager = new BrowserManager({
      allowed,
      environment: 'lab',
      signal: new AbortController().signal,
      profileBaseDir,
    });
    try {
      const blocked = await manager.withPage(async (page) => {
        await page.navigate(`${allowed.origin}/`);
        return page.blockedUrls();
      });
      expect(blocked.some((url) => url.startsWith(`${trapOrigin}/pixel.png`))).toBe(true);
      expect(blocked.some((url) => url.startsWith(`${trapOrigin}/evil.js`))).toBe(true);
      expect(trapHits).toBe(0);

      await expect(
        manager.withPage(async (page) => {
          await page.navigate(`${allowed.origin}/redirect`);
        }),
      ).rejects.toThrow(/Navigation failed|blocked|outside/i);
      expect(trapHits).toBe(0);

      const inScope = await manager.withPage(async (page) => {
        const nav = await page.navigate(`${allowed.origin}/redirect-in-scope`);
        return { finalUrl: nav.finalUrl, text: await page.evaluate<string>('document.querySelector("h1")?.textContent || ""') };
      });
      expect(inScope.finalUrl).toBe(`${allowed.origin}/final`);
      expect(inScope.text).toBe('final in scope');
      expect(trapHits).toBe(0);
    } finally {
      await manager.close();
      trap.stop(true);
      fence.stop(true);
      removeDir(profileBaseDir);
    }
  }, 30000);

  test('enforces navigation and evaluation timeouts', async () => {
    if (!isBrowserAvailable()) throw new Error('Brave executable is required for Stage 2 browser tests');
    const server = Bun.serve({
      hostname: '127.0.0.1',
      port: 0,
      fetch(request) {
        const pathname = new URL(request.url).pathname;
        if (pathname === '/hang') return new Promise<Response>(() => {});
        return new Response('<!doctype html><html><body><h1>fast</h1></body></html>', {
          headers: { 'Content-Type': 'text/html; charset=utf-8' },
        });
      },
    });
    const profileBaseDir = makeTempDir('pentest-browser-timeout-base-');
    const allowed = parseAllowedTarget(`http://localhost:${server.port}/`);
    const manager = new BrowserManager({
      allowed,
      environment: 'lab',
      signal: new AbortController().signal,
      profileBaseDir,
      navigationTimeoutMs: 600,
      evaluationTimeoutMs: 350,
    });
    try {
      const evaluation = await manager.withPage(async (page) => {
        await page.navigate(`${allowed.origin}/`);
        const started = Date.now();
        let message = '';
        try {
          await page.evaluate('new Promise(() => {})');
        } catch (error) {
          message = error instanceof Error ? error.message : String(error);
        }
        return { message, elapsed: Date.now() - started };
      });
      expect(evaluation.message).toContain('timed out after 350 ms');
      expect(evaluation.elapsed).toBeLessThan(4000);

      const started = Date.now();
      await expect(
        manager.withPage(async (page) => {
          await page.navigate(`${allowed.origin}/hang`);
        }),
      ).rejects.toThrow(/timed out/i);
      expect(Date.now() - started).toBeLessThan(5000);
    } finally {
      await manager.close();
      server.stop(true);
      removeDir(profileBaseDir);
    }
  }, 30000);
});

describe('browser prerequisite handling', () => {
  test('F5, K1, K2, and K3 return TIDAK BISA DIUJI when no browser is available', async () => {
    const unavailable: BrowserProvider = {
      available: () => false,
      async withPage() {
        throw new Error('Browser page must not be opened when the browser is unavailable');
      },
    };
    const ctx = mockAuditContext(async () => {
      throw new Error('HTTP request must not run for an unavailable browser');
    }, { browser: unavailable, allowed: parseAllowedTarget('http://localhost:8080/') });

    expect(domXssModule.prasyarat(ctx)).toBe(false);
    expect(domXssModule.prasyaratDetail?.(ctx)).toBe('Headless browser is not available');
    const dom = await domXssModule.run(ctx);
    expect(dom.status).toBe('TIDAK BISA DIUJI');
    expect(dom.reason).toBe('Headless browser');

    expect(K2.prasyarat(ctx)).toBe(false);
    const k2 = await K2.run(ctx);
    expect(k2.status).toBe('TIDAK BISA DIUJI');

    expect(K3.prasyarat(ctx)).toBe(false);
    const k3 = await K3.run(ctx);
    expect(k3.status).toBe('TIDAK BISA DIUJI');
  });

  test('K2 returns TIDAK BISA DIUJI when the page has no postMessage handler', async () => {
    if (!isBrowserAvailable()) throw new Error('Brave executable is required for Stage 2 browser tests');
    const server = Bun.serve({
      hostname: '127.0.0.1',
      port: 0,
      fetch() {
        return new Response('<!doctype html><html><body><h1>no message handler</h1></body></html>', {
          headers: { 'Content-Type': 'text/html; charset=utf-8' },
        });
      },
    });
    const profileBaseDir = makeTempDir('pentest-browser-k2-base-');
    const allowed = parseAllowedTarget(`http://localhost:${server.port}/`);
    const manager = new BrowserManager({
      allowed,
      environment: 'lab',
      signal: new AbortController().signal,
      profileBaseDir,
    });
    try {
      const ctx = mockAuditContext(async () => {
        throw new Error('HTTP request must not run');
      }, { allowed, browser: manager });
      expect(K2.prasyarat(ctx)).toBe(true);
      const result = await K2.run(ctx);
      expect(result.status).toBe('TIDAK BISA DIUJI');
      expect(result.reason).toBe('Ada handler postMessage');
      expect(result.detail).toContain('No postMessage handler');
    } finally {
      await manager.close();
      server.stop(true);
      removeDir(profileBaseDir);
    }
  }, 30000);

  test('K3 returns TIDAK BISA DIUJI without a test account and never opens a browser page', async () => {
    const unavailable = {
      available: () => true,
      withPage: async () => {
        throw new Error('K3 must not open the browser when account or login endpoint is missing');
      },
    };
    const allowed = parseAllowedTarget('http://localhost:8080/');
    const withoutAccount = mockAuditContext(async () => {
      throw new Error('HTTP request must not run');
    }, { allowed, browser: unavailable, account: undefined });
    expect(K3.prasyarat(withoutAccount)).toBe(false);
    const noAccount = await K3.run(withoutAccount);
    expect(noAccount.status).toBe('TIDAK BISA DIUJI');
    expect(noAccount.reason).toBe('Test account is not provided in SCOPE');

    const base = mockAuditContext(async () => {
      throw new Error('HTTP request must not run');
    }, { allowed, browser: unavailable });
    const withoutLoginEndpoint: typeof base = {
      ...base,
      job: {
        ...base.job,
        scope: { ...base.job.scope, loginEndpoint: '' },
      } as Job,
    };
    const noLogin = await K3.run(withoutLoginEndpoint);
    expect(noLogin.status).toBe('TIDAK BISA DIUJI');
    expect(noLogin.reason).toBe('Login endpoint is not declared in SCOPE');
  });

  test('plan marks F5, K1, K2, and K3 as TIDAK BISA DIUJI when no browser executable exists', () => {
    const previous = process.env.PENTEST_BROWSER_EXE;
    process.env.PENTEST_BROWSER_EXE = path.join(TMP_BASE, 'missing-brave-for-test.exe');
    try {
      const allowed = parseAllowedTarget('http://localhost:8080/');
      const scope = {
        loginEndpoint: '/api/login',
        allowLoginBurst: false,
        rateLimit: { requestsPerSecond: 2, maxRequests: 500, explicitRaise: false },
      } as unknown as ScopeRecord;
      const plan = buildPlan('http', allowed.rawUrl, allowed, scope, CATALOG, {
        account: { username: TEST_USERNAME, password: TEST_PASSWORD },
      });
      const byId = new Map(plan.checks.map((check) => [check.id, check]));
      for (const id of ['F5', 'K1', 'K2', 'K3']) {
        expect(byId.get(id)?.planned).toBe('TIDAK BISA DIUJI');
        expect(byId.get(id)?.plannedReason).toBe('Headless browser is not available');
      }
    } finally {
      if (previous === undefined) delete process.env.PENTEST_BROWSER_EXE;
      else process.env.PENTEST_BROWSER_EXE = previous;
    }
  });
});

describe('one browser instance per job and cleanup', () => {
  test('creates one provider per job, closes it before completion, and uses a fresh provider for the next job', async () => {
    const server = Bun.serve({
      hostname: '127.0.0.1',
      port: 0,
      fetch() {
        return new Response('ok', { status: 200 });
      },
    });
    const events: string[] = [];
    let created = 0;
    const factory = (): JobBrowserProvider => {
      created += 1;
      const id = created;
      events.push(`create-${id}`);
      let closed = false;
      return {
        available: () => true,
        async withPage() {
          throw new Error('stub modules do not use the browser');
        },
        async close() {
          if (closed) return;
          closed = true;
          events.push(`close-${id}`);
        },
      } as JobBrowserProvider;
    };
    try {
      const manager = new JobManager(CATALOG, { modules: stubModules(), browserFactory: factory });
      for (let run = 0; run < 2; run += 1) {
        const job = await runJob(manager, {
          target: `http://127.0.0.1:${server.port}/`,
          outputDir: tempOut(),
          ratePerSecond: 10,
          allowRaise: true,
          maxRequests: 100,
        });
        expect(job.status).toBe('completed');
      }
      expect(events).toEqual(['create-1', 'close-1', 'create-2', 'close-2']);
    } finally {
      server.stop(true);
    }
  }, 20000);

  test('closes the per-job browser provider when a running job is stopped', async () => {
    const server = Bun.serve({
      hostname: '127.0.0.1',
      port: 0,
      fetch() {
        return new Response('ok', { status: 200 });
      },
    });
    let started = false;
    let created = 0;
    let closed = 0;
    const factory = (): JobBrowserProvider => {
      created += 1;
      let isClosed = false;
      return {
        available: () => true,
        async withPage() {
          throw new Error('stub module waits on the job signal instead');
        },
        async close() {
          if (isClosed) return;
          isClosed = true;
          closed += 1;
        },
      } as JobBrowserProvider;
    };
    const modules = stubModules({
      A2: {
        prasyarat: () => true,
        async run(ctx) {
          started = true;
          await new Promise<never>((_resolve, reject) => {
            ctx.signal.addEventListener('abort', () => reject(new StopError()), { once: true });
            if (ctx.signal.aborted) reject(new StopError());
          });
          return { status: 'BERSIH', detail: 'unreachable', evidence: [] };
        },
      },
    });
    try {
      const manager = new JobManager(CATALOG, { modules, browserFactory: factory });
      const draft = manager.createDraft(
        scopeInput({
          target: `http://127.0.0.1:${server.port}/`,
          outputDir: tempOut(),
          ratePerSecond: 10,
          allowRaise: true,
          maxRequests: 100,
        }) as never,
      );
      expect(draft.errors).toEqual([]);
      const jobId = draft.job!.id;
      manager.approve(jobId);
      await waitFor(() => started, 5000, 5);
      const stopped = await manager.stop(jobId);
      expect(stopped.status).toBe('stopped');
      expect(stopped.stopReason).toBe('Stopped by user');
      expect(created).toBe(1);
      expect(closed).toBe(1);
      const onDisk = JSON.parse(fs.readFileSync(path.join(stopped.jobDir as string, 'job.json'), 'utf8'));
      expect(onDisk.status).toBe('stopped');
      expect(onDisk.finishedAt).toBeTruthy();
    } finally {
      server.stop(true);
    }
  }, 20000);
});

describe('browser traffic accounting and DNS/IP pinning', () => {
  const TINY_GIF = Buffer.from('R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==', 'base64');

  test('budget 5 with a page containing 8 subresources stops the job with exactly 5 log entries', async () => {
    if (!isBrowserAvailable()) throw new Error('Brave executable is required for browser accounting tests');
    const requested: string[] = [];
    const images = Array.from({ length: 8 }, (_, index) => `<img src="/sub-${index + 1}.gif">`).join('');
    const html = `<!doctype html><html><head><link rel="icon" href="data:,"></head><body>${images}</body></html>`;
    const server = Bun.serve({
      hostname: '127.0.0.1',
      port: 0,
      fetch(req) {
        const pathname = new URL(req.url).pathname;
        requested.push(pathname);
        if (pathname === '/') {
          return new Response(html, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
        }
        return new Response(TINY_GIF, { headers: { 'Content-Type': 'image/gif' } });
      },
    });
    try {
      const modules = stubModules({
        F5: {
          prasyarat: () => true,
          async run(ctx) {
            const allowed = ctx.allowed as NonNullable<typeof ctx.allowed>;
            await ctx.browser!.withPage(async (page) => {
              await page.navigate(`${allowed.origin}/`);
              return true;
            });
            return { status: 'BERSIH', detail: 'page loaded within budget', evidence: [] };
          },
        },
      });
      const manager = new JobManager(CATALOG, { modules });
      const job = await runJob(manager, {
        target: `http://localhost:${server.port}/`,
        outputDir: tempOut(),
        ratePerSecond: 5,
        allowRaise: true,
        maxRequests: 5,
        loginEndpoint: '/api/login',
      });

      expect(job.status).toBe('stopped');
      expect(job.stopReason).toBe('Request budget reached (5 requests)');
      expect(job.stats.requestsMade).toBe(5);
      expect(job.logs.length).toBe(5);
      expect(job.logs.every((entry) => entry.source === 'browser' && entry.kind === 'browser' && entry.checkId === 'F5')).toBe(true);
      expect(new URL(job.logs[0]?.url ?? '').pathname).toBe('/');
      const subresourcePaths = job.logs.slice(1).map((entry) => new URL(entry.url).pathname);
      expect(new Set(subresourcePaths).size).toBe(4);
      expect(subresourcePaths.every((pathname) => /^\/sub-\d+\.gif$/.test(pathname))).toBe(true);
      expect(requested.length).toBe(5);
      expect(requested[0]).toBe('/');
      expect(new Set(requested).size).toBe(5);
      for (let index = 1; index < job.logs.length; index += 1) {
        const gap = Date.parse(job.logs[index].time) - Date.parse(job.logs[index - 1].time);
        expect(gap).toBeGreaterThanOrEqual(150);
      }

      const logLines = fs
        .readFileSync(path.join(job.jobDir as string, 'request-log.jsonl'), 'utf8')
        .trim()
        .split(/\r?\n/)
        .map((line) => JSON.parse(line) as RequestLogEntry);
      expect(logLines.length).toBe(5);
      for (const line of logLines) {
        expect(line.source).toBe('browser');
        expect(line.kind).toBe('browser');
        expect(line.method).toBe('GET');
      }
      expect(readAllJobText(job.jobDir as string)).toContain('Request budget reached (5 requests)');
    } finally {
      server.stop(true);
    }
  }, 30000);

  test('uses the default 2 requests/second limit for browser traffic when ratePerSecond is omitted', async () => {
    if (!isBrowserAvailable()) throw new Error('Brave executable is required for browser accounting tests');
    const requested: string[] = [];
    const images = Array.from({ length: 6 }, (_, index) => `<img src="/default-${index + 1}.gif">`).join('');
    const html = `<!doctype html><html><head><link rel="icon" href="data:,"></head><body>${images}</body></html>`;
    const server = Bun.serve({
      hostname: '127.0.0.1',
      port: 0,
      fetch(req) {
        const pathname = new URL(req.url).pathname;
        requested.push(pathname);
        if (pathname === '/') {
          return new Response(html, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
        }
        return new Response(TINY_GIF, { headers: { 'Content-Type': 'image/gif' } });
      },
    });
    try {
      const modules = stubModules({
        F5: {
          prasyarat: () => true,
          async run(ctx) {
            const allowed = ctx.allowed as NonNullable<typeof ctx.allowed>;
            await ctx.browser!.withPage(async (page) => {
              await page.navigate(`${allowed.origin}/`);
              return true;
            });
            return { status: 'BERSIH', detail: 'page loaded within budget', evidence: [] };
          },
        },
      });
      const manager = new JobManager(CATALOG, { modules });
      const job = await runJob(manager, {
        target: `http://localhost:${server.port}/`,
        outputDir: tempOut(),
        ratePerSecond: undefined,
        allowRaise: false,
        maxRequests: 4,
        loginEndpoint: '/api/login',
      });

      expect(job.scope.rateLimit.requestsPerSecond).toBe(2);
      expect(job.scope.rateLimit.maxRequests).toBe(4);
      expect(job.status).toBe('stopped');
      expect(job.stopReason).toBe('Request budget reached (4 requests)');
      expect(job.logs.length).toBe(4);
      expect(job.logs.every((entry) => entry.source === 'browser' && entry.kind === 'browser')).toBe(true);
      expect(requested.length).toBe(4);
      for (let index = 1; index < job.logs.length; index += 1) {
        const gap = Date.parse(job.logs[index].time) - Date.parse(job.logs[index - 1].time);
        expect(gap).toBeGreaterThanOrEqual(350);
      }
      const logLines = fs
        .readFileSync(path.join(job.jobDir as string, 'request-log.jsonl'), 'utf8')
        .trim()
        .split(/\r?\n/)
        .map((line) => JSON.parse(line) as RequestLogEntry);
      expect(logLines.length).toBe(4);
      expect(logLines.every((line) => line.source === 'browser')).toBe(true);
    } finally {
      server.stop(true);
    }
  }, 30000);

  test('blocks and logs a 127.0.0.1 subresource and a private-IP redirect before any network connection', async () => {
    if (!isBrowserAvailable()) throw new Error('Brave executable is required for browser guard tests');
    let trapHits = 0;
    const trap = Bun.serve({
      hostname: '127.0.0.1',
      port: 0,
      fetch() {
        trapHits += 1;
        return new Response('TRAP-RESPONSE', { status: 200 });
      },
    });
    const trapOrigin = `http://127.0.0.1:${trap.port}`;
    let fenceOrigin = '';
    const fence = Bun.serve({
      hostname: '127.0.0.1',
      port: 0,
      fetch(req) {
        const pathname = new URL(req.url).pathname;
        if (pathname === '/to-private') {
          return new Response(null, { status: 302, headers: { Location: `${trapOrigin}/redirect-private` } });
        }
        if (pathname === '/page') {
          return new Response(
            `<!doctype html><html><head><link rel="icon" href="data:,"></head><body><img src="${trapOrigin}/subresource-private"><script src="${trapOrigin}/subresource-script"></script></body></html>`,
            { headers: { 'Content-Type': 'text/html; charset=utf-8' } },
          );
        }
        return new Response('fence', { status: 200 });
      },
    });
    fenceOrigin = `http://localhost:${fence.port}`;
    try {
      const modules = stubModules({
        F5: {
          prasyarat: () => true,
          async run(ctx) {
            return ctx.browser!.withPage(async (page) => {
              await page.navigate(`${fenceOrigin}/page`);
              let redirectBlocked = false;
              try {
                await page.navigate(`${fenceOrigin}/to-private`);
              } catch {
                redirectBlocked = true;
              }
              return { status: 'BERSIH' as const, detail: `redirectBlocked=${redirectBlocked}`, evidence: [] };
            });
          },
        },
      });
      const manager = new JobManager(CATALOG, { modules });
      const job = await runJob(manager, {
        target: `${fenceOrigin}/`,
        outputDir: tempOut(),
        ratePerSecond: 10,
        allowRaise: true,
        maxRequests: 20,
        loginEndpoint: '/api/login',
      });

      expect(job.status).toBe('completed');
      expect(job.results.F5?.status).toBe('BERSIH');
      expect(job.results.F5?.summary).toBe('redirectBlocked=true');
      // If the request guard were disabled, the loopback trap would record hits and this test would fail.
      expect(trapHits).toBe(0);
      const blocked = job.logs.filter((entry) => entry.source === 'browser' && typeof entry.error === 'string' && entry.error.startsWith('blocked:'));
      expect(blocked.some((entry) => entry.url.startsWith(`${trapOrigin}/subresource-private`))).toBe(true);
      expect(blocked.some((entry) => entry.url.startsWith(`${trapOrigin}/subresource-script`))).toBe(true);
      expect(blocked.some((entry) => entry.url.startsWith(`${trapOrigin}/redirect-private`))).toBe(true);
      expect(blocked.every((entry) => entry.method === 'GET' && entry.kind === 'browser')).toBe(true);
      const allowedLogs = job.logs.filter((entry) => entry.source === 'browser' && !entry.error?.startsWith('blocked:'));
      expect(job.stats.requestsMade).toBe(allowedLogs.length);
      expect(job.logs.length).toBeGreaterThan(allowedLogs.length);
      expect(readAllJobText(job.jobDir as string)).not.toContain('TRAP-RESPONSE');
    } finally {
      fence.stop(true);
      trap.stop(true);
    }
  }, 30000);

  test('resolves before launch, pins the browser to the validated IP, and preserves the Host header', async () => {
    if (!isBrowserAvailable()) throw new Error('Brave executable is required for browser pinning tests');
    const hostsSeen: string[] = [];
    const server = Bun.serve({
      hostname: '127.0.0.1',
      port: 0,
      fetch(req) {
        const pathname = new URL(req.url).pathname;
        hostsSeen.push(req.headers.get('host') || '');
        if (pathname === '/') {
          return new Response(
            '<!doctype html><html><head><link rel="icon" href="data:,"></head><body><img src="/sub.gif"></body></html>',
            { headers: { 'Content-Type': 'text/html; charset=utf-8' } },
          );
        }
        return new Response(TINY_GIF, { headers: { 'Content-Type': 'image/gif' } });
      },
    });
    // localhost is the only non-literal host that the shared guard allows to
    // resolve to loopback, so it proves pinning without weakening the guard.
    const hostname = 'localhost';
    const resolverCalls: string[] = [];
    const resolver = async (host: string) => {
      resolverCalls.push(host);
      return [{ address: '127.0.0.1', family: 4 }];
    };
    const logged: RequestLogEntry[] = [];
    const traffic: BrowserTraffic = {
      acquire: async () => undefined,
      start(request) {
        const entry: RequestLogEntry = {
          time: new Date().toISOString(),
          method: request.method,
          url: request.url,
          kind: 'browser',
          source: 'browser',
        };
        logged.push(entry);
        return {
          update(patch) {
            if (patch.status !== undefined) entry.status = patch.status;
            if (patch.ms !== undefined) entry.ms = patch.ms;
            if (patch.error !== undefined) entry.error = patch.error;
          },
          finish(patch) {
            if (patch?.status !== undefined) entry.status = patch.status;
            if (patch?.ms !== undefined) entry.ms = patch.ms;
            if (patch?.error !== undefined) entry.error = patch.error;
          },
        };
      },
    };
    const profileBaseDir = makeTempDir('pentest-browser-pin-base-');
    const allowed = parseAllowedTarget(`http://${hostname}:${server.port}/`);
    const manager = new BrowserManager({
      allowed,
      environment: 'staging',
      signal: new AbortController().signal,
      resolver,
      traffic,
      profileBaseDir,
    });
    try {
      expect(buildHostResolverRules(hostname, '127.0.0.1')).toBe(`MAP ${hostname} 127.0.0.1, MAP * ~NOTFOUND`);
      const result = await manager.withPage(async (page) => {
        const nav = await page.navigate(`http://${hostname}:${server.port}/`);
        const title = await page.evaluate<string>('document.readyState');
        return { nav, title };
      });
      expect(result.nav.finalUrl).toBe(`http://${hostname}:${server.port}/`);
      expect(result.title).toBe('complete');
      expect(resolverCalls).toEqual([hostname]);
      expect(hostsSeen.length).toBeGreaterThanOrEqual(2);
      expect(hostsSeen.every((host) => host === `${hostname}:${server.port}`)).toBe(true);
      expect(logged.length).toBeGreaterThanOrEqual(2);
      expect(logged.every((entry) => entry.source === 'browser' && entry.kind === 'browser')).toBe(true);
      expect(logged.some((entry) => entry.url.startsWith(`http://${hostname}:${server.port}/sub.gif`))).toBe(true);
    } finally {
      await manager.close();
      server.stop(true);
      removeDir(profileBaseDir);
    }
  }, 30000);

  test('rejects a public hostname that resolves to a private or loopback address before launching', async () => {
    if (!isBrowserAvailable()) throw new Error('Brave executable is required for browser guard tests');
    const profileBaseDir = makeTempDir('pentest-browser-reject-base-');
    const allowed = parseAllowedTarget('http://public.invalid/');
    const manager = new BrowserManager({
      allowed,
      environment: 'production',
      signal: new AbortController().signal,
      resolver: async () => [{ address: '127.0.0.1', family: 4 }],
      profileBaseDir,
    });
    try {
      await expect(
        manager.withPage(async () => {
          throw new Error('A page must never open when DNS pinning rejects the resolved address');
        }),
      ).rejects.toThrow(/Browser DNS pinning failed: Target resolved to a private, loopback, link-local, or special address/i);
      expect(manager.available()).toBe(false);
      expect(manager.unavailableReason()).toContain('Browser DNS pinning failed');
    } finally {
      await manager.close();
      removeDir(profileBaseDir);
    }
  }, 20000);

  test('sets F5, K1, K2, and K3 to TIDAK BISA DIUJI and writes the pinning reason into the report when DNS pinning fails', async () => {
    if (!isBrowserAvailable()) throw new Error('Brave executable is required for browser fail-closed tests');
    const server = Bun.serve({
      hostname: '127.0.0.1',
      port: 0,
      fetch() {
        return new Response('ok', { status: 200 });
      },
    });
    try {
      const expanded = new Map(expandRegistrations(ALL_MODULES).expanded.map((mod) => [mod.id, mod]));
      const browserIds = new Set(['F5', 'K1', 'K2', 'K3']);
      const modules: ModuleRegistration[] = Array.from(expanded.values()).map((mod) =>
        browserIds.has(mod.id)
          ? mod
          : {
              ...mod,
              prasyarat: () => true,
              run: async () => ({ status: 'BERSIH' as const, detail: 'stub BERSIH', evidence: [] }),
            },
      );
      const manager = new JobManager(CATALOG, {
        modules,
        resolver: async () => [{ address: '10.0.0.5', family: 4 }],
      });
      const job = await runJob(manager, {
        target: `http://localhost:${server.port}/`,
        outputDir: tempOut(),
        ratePerSecond: 10,
        allowRaise: true,
        maxRequests: 50,
        accountUsername: TEST_USERNAME,
        accountPassword: TEST_PASSWORD,
        loginEndpoint: '/api/login',
        allowLoginBurst: true,
      });

      expect(job.status).toBe('completed');
      for (const id of ['F5', 'K1', 'K2', 'K3']) {
        const result = job.results[id];
        expect(result?.status).toBe('TIDAK BISA DIUJI');
        expect(`${result?.reason ?? ''} ${result?.summary ?? ''}`).toContain('Browser DNS pinning failed');
      }
      expect(job.results.K3?.reason).toContain('localhost resolved to a non-loopback address');
      expect(buildCoverageRowReason(job, 'K1')).toContain('Browser DNS pinning failed');
      expect(job.stats.requestsMade).toBe(0);
      const report = fs.readFileSync(path.join(job.jobDir as string, 'report.md'), 'utf8');
      for (const id of ['F5', 'K1', 'K2', 'K3']) {
        const row = report.split(/\r?\n/).find((line) => line.startsWith(`| ${id} |`));
        expect(row).toBeDefined();
        expect(row).toContain('TIDAK BISA DIUJI');
        expect(row).toContain('Browser DNS pinning failed');
      }
    } finally {
      server.stop(true);
    }
  }, 30000);
});

function buildCoverageRowReason(job: Job, checkId: string): string {
  return job.results[checkId]?.reason ?? '';
}
