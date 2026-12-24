import { afterEach, describe, expect, test } from 'bun:test';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { createLabServer } from '../lab/server';
import { sha256Hex } from '../src/lifecycle';
import { J2_REASON } from '../src/scope';
import { createAppServer, type AppHandle } from '../src/server';
import { SIGNATURE_THREAT_MODEL, verifySignedObject } from '../src/signing';
import type { Job } from '../src/types';
import { APP_VERSION } from '../src/version';
import {
  CATALOG,
  STRONG_JWT,
  TEST_PASSWORD,
  TEST_USERNAME,
  apiHeaders,
  makeTempDir,
  readAllJobText,
  removeDir,
} from './helpers';

const tempDirs: string[] = [];
const servers: Array<{ stop: (force?: boolean) => void }> = [];

const AUTO_IDS = CATALOG.checks.filter((check) => check.otomasi === 'otomatis').map((check) => check.id);
const MANUAL_IDS = CATALOG.checks.filter((check) => check.otomasi === 'manual').map((check) => check.id);
const CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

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

function tempDir(): string {
  const dir = makeTempDir('api-test-');
  tempDirs.push(dir);
  return dir;
}

interface CallOptions {
  method?: string;
  body?: unknown;
  headers?: Record<string, string>;
  auth?: boolean;
  origin?: string | false;
}

async function call(handle: AppHandle, pathname: string, options: CallOptions = {}): Promise<Response> {
  const headers: Record<string, string> = { ...(options.headers || {}) };
  if (options.auth !== false) headers['X-App-Token'] = handle.token;
  const origin = options.origin === undefined ? handle.url : options.origin;
  if (origin !== false) headers.Origin = origin;
  let body: string | undefined;
  if (options.body !== undefined) {
    if (!headers['Content-Type'] && !headers['content-type']) headers['Content-Type'] = 'application/json';
    body = typeof options.body === 'string' ? options.body : JSON.stringify(options.body);
  }
  return fetch(`${handle.url}${pathname}`, { method: options.method || 'GET', headers, body });
}

function rawHostStatus(port: number, host: string, pathname = '/'): Promise<number | undefined> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: pathname, method: 'GET', headers: { Host: host } }, (res) => {
      res.resume();
      res.on('end', () => resolve(res.statusCode));
    });
    req.on('error', reject);
    req.end();
  });
}

function scopeFor(target: string, outputDir: string, extras: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    owner: 'API test owner with written authorization',
    target,
    exclusions: 'none',
    environment: 'lab',
    timeWindow: 'API test window',
    allowedTechniques: 'GET and OPTIONS only',
    ratePerSecond: 10,
    maxRequests: 500,
    allowRaise: true,
    outputDir,
    stopConditions: 'stop on error',
    localOwnershipDeclared: true,
    ...extras,
  };
}

async function pollJob(handle: AppHandle, jobId: string, timeoutMs = 20000): Promise<any> {
  const deadline = Date.now() + timeoutMs;
  let last: any;
  while (Date.now() < deadline) {
    const res = await call(handle, `/api/jobs/${jobId}`);
    expect(res.status).toBe(200);
    last = await res.json();
    if (last.job.status !== 'running') return last;
    await Bun.sleep(40);
  }
  throw new Error(`job ${jobId} did not finish within ${timeoutMs} ms (last status: ${last?.job?.status})`);
}

async function errorBody(res: Response): Promise<string> {
  const data = await res.json();
  return String(data.error || (Array.isArray(data.errors) ? data.errors.join('; ') : ''));
}

describe('local app UI, static assets, and security headers', () => {
  test('serves the v2 UI with injected token, strict CSP, and only fixed local assets', async () => {
    const handle = createAppServer({ port: 0, token: 'ui-test-token-123' });
    track(handle.server);
    expect(handle.port).toBeGreaterThan(0);

    const page = await fetch(`${handle.url}/`);
    expect(page.status).toBe(200);
    expect(page.headers.get('content-type')).toContain('text/html');
    expect(page.headers.get('content-security-policy')).toBe(CSP);
    expect(page.headers.get('x-frame-options')).toBe('DENY');
    expect(page.headers.get('x-content-type-options')).toBe('nosniff');
    expect(page.headers.get('referrer-policy')).toBe('no-referrer');
    expect(page.headers.get('cache-control')).toBe('no-store');
    const html = await page.text();
    expect(html).toContain('content="ui-test-token-123"');
    expect(html).not.toContain('__APP_TOKEN__');
    expect(html).toContain('76-check authorized audit');
    expect(html).toContain('Validate scope (Stage 0)');
    expect(html).toContain('Approve and start job');
    expect(html).toContain('Manual checks (42 cards + J2)');
    expect(html).toContain('Coverage (76 catalog rows)');
    expect(html).toContain('<html lang="en">');
    expect(html).toContain('rel="icon" href="/favicon.svg"');
    expect(html).toContain('src="/theme.js"');
    expect(html).toContain('src="/i18n.js"');
    expect(html).toContain('src="/app.js"');
    expect(html).toContain('src="/boot.js"');
    expect(html).toContain('href="/style.css"');
    expect(html).toContain('data-i18n="scope.ownerLabel"');
    expect(html).toContain('id="ownership-prepare-btn"');
    expect(html).toContain('id="landing-screen"');
    expect(html).toContain('id="landing-enter-btn"');
    expect(html).toContain('id="boot-screen"');
    expect(html).toContain('id="boot-checks"');
    expect(html).not.toContain('handsontable');
    expect(html).not.toContain('https://');

    const indexAgain = await fetch(`${handle.url}/index.html`);
    expect(indexAgain.status).toBe(200);
    expect(await indexAgain.text()).toContain('content="ui-test-token-123"');

    const script = await fetch(`${handle.url}/app.js`);
    expect(script.status).toBe(200);
    expect(script.headers.get('content-type')).toContain('javascript');
    expect(script.headers.get('content-security-policy')).toBe(CSP);
    expect(script.headers.get('cache-control')).toBe('no-store');
    const scriptBody = await script.text();
    expect(scriptBody).toContain('X-App-Token');
    expect(scriptBody).not.toContain('ui-test-token-123');
    expect(scriptBody).toContain('APP_I18N');
    expect(scriptBody).toContain('PentestTheme');

    const css = await fetch(`${handle.url}/style.css`);
    expect(css.status).toBe(200);
    expect(css.headers.get('content-type')).toContain('text/css');
    const cssBody = await css.text();
    expect(cssBody).toContain('@font-face');
    expect(cssBody).toContain('--primary: oklch(0.511 0.096 186.391)');
    expect(cssBody).toContain('--muted: oklch(0.96 0.003 325.6)');
    expect(cssBody).toContain('--radius: 0.625rem');
    expect(cssBody).not.toContain('http://');
    expect(cssBody).not.toContain('https://');

    const themeScript = await fetch(`${handle.url}/theme.js`);
    expect(themeScript.status).toBe(200);
    expect(themeScript.headers.get('content-type')).toContain('javascript');
    expect(await themeScript.text()).toContain('prefers-color-scheme: dark');

    const bootScript = await fetch(`${handle.url}/boot.js`);
    expect(bootScript.status).toBe(200);
    expect(bootScript.headers.get('content-type')).toContain('javascript');
    expect(bootScript.headers.get('content-security-policy')).toBe(CSP);
    const bootBody = await bootScript.text();
    expect(bootBody).toContain('sessionStorage');
    expect(bootBody).toContain('PentestBoot');
    expect(bootBody).toContain('/api/health');

    const i18nScript = await fetch(`${handle.url}/i18n.js`);
    expect(i18nScript.status).toBe(200);
    expect(i18nScript.headers.get('content-type')).toContain('javascript');
    const i18nBody = await i18nScript.text();
    expect(i18nBody).toContain('window.APP_I18N');
    expect(i18nBody).toContain("cookieName: 'app-language'");
    expect(i18nBody).toContain("defaultLanguage: 'en'");

    const faviconSvg = await fetch(`${handle.url}/favicon.svg`);
    expect(faviconSvg.status).toBe(200);
    expect(faviconSvg.headers.get('content-type')).toContain('image/svg+xml');
    expect(await faviconSvg.text()).toContain('<svg');

    const faviconIco = await fetch(`${handle.url}/favicon.ico`);
    expect(faviconIco.status).toBe(200);
    expect(faviconIco.headers.get('content-type')).toContain('icon');
    expect((await faviconIco.arrayBuffer()).byteLength).toBeGreaterThan(1000);

    // Old v1 assets and fonts are not served; only the fixed static map is.
    expect((await fetch(`${handle.url}/assets/handsontable-icon.svg`)).status).toBe(404);
    expect((await fetch(`${handle.url}/fonts/inter-latin-wght-normal.woff2`)).status).toBe(404);
    expect((await fetch(`${handle.url}/../package.json`)).status).toBe(404);
    const unknown = await fetch(`${handle.url}/nope`);
    expect(unknown.status).toBe(404);
    expect(await unknown.text()).toBe('Not Found\n');

    const staticPost = await fetch(`${handle.url}/`, { method: 'POST' });
    expect(staticPost.status).toBe(405);
    expect(staticPost.headers.get('content-type')).toContain('text/plain');
    expect(await staticPost.text()).toBe('Method Not Allowed\n');

    expect(await rawHostStatus(handle.port, 'evil.example')).toBe(403);
    expect(await rawHostStatus(handle.port, `127.0.0.1:${handle.port}`)).toBe(200);
    expect(await rawHostStatus(handle.port, `localhost:${handle.port}`)).toBe(200);
  });
});

describe('API auth, validation, and draft to artifact flow', () => {
  test('requires token, Origin, and JSON body; runs a hardened lab job through the API and exports redacted artifacts', async () => {
    const lab = createLabServer({ port: 0, vulnerable: false, tls: false });
    try {
      const handle = createAppServer({ port: 0, token: 'api-test-token-456' });
      track(handle.server);
      const outDir = path.join(tempDir(), 'out');
      const accountUsername = TEST_USERNAME;
      const accountPassword = TEST_PASSWORD;
      const validScope = scopeFor(lab.url, outDir, {
        accountUsername,
        accountPassword,
        loginEndpoint: '/api/login',
        allowLoginBurst: true,
        jwtToken: STRONG_JWT,
      });

      // Health and auth.
      expect((await call(handle, '/api/health', { auth: false })).status).toBe(401);
      expect((await call(handle, '/api/health', { auth: false, headers: { 'X-App-Token': 'wrong-token' } })).status).toBe(401);
      expect((await call(handle, '/api/health', { origin: 'https://evil.example' })).status).toBe(403);
      const healthRes = await call(handle, '/api/health', { origin: false });
      expect(healthRes.status).toBe(200);
      const health = await healthRes.json();
      expect(health.ok).toBe(true);
      expect(health.status).toBe('ok');
      expect(health.catalogVersion).toBe(CATALOG.versi);
      expect(health.totalChecks).toBe(76);
      expect(health.automaticChecks).toBe(33);
      expect(health.catalogSha256).toBe(handle.manager.catalogSha256);

      // Draft request validation.
      expect((await call(handle, '/api/jobs/draft', { method: 'POST', body: validScope, origin: false })).status).toBe(403);
      const badOrigin = await call(handle, '/api/jobs/draft', { method: 'POST', body: validScope, origin: 'https://evil.example' });
      expect(badOrigin.status).toBe(403);
      expect(await errorBody(badOrigin)).toBe('Forbidden: cross-origin request rejected');
      const noOrigin = await call(handle, '/api/jobs/draft', { method: 'POST', body: validScope, origin: false });
      expect(await errorBody(noOrigin)).toBe('Forbidden: Origin header must match the local app origin');
      expect((await call(handle, '/api/jobs/draft', { method: 'POST', body: validScope, auth: false })).status).toBe(401);
      expect((await call(handle, '/api/jobs/draft', { method: 'POST', body: validScope, headers: { 'Content-Type': 'text/plain' } })).status).toBe(415);
      expect((await call(handle, '/api/jobs/draft', { method: 'POST', body: '{not json' })).status).toBe(400);
      expect((await call(handle, '/api/jobs/draft', { method: 'POST', body: [] })).status).toBe(400);
      const invalidDraft = await call(handle, '/api/jobs/draft', { method: 'POST', body: { owner: 'x' } });
      expect(invalidDraft.status).toBe(400);
      const invalidDraftBody = await invalidDraft.json();
      expect(Array.isArray(invalidDraftBody.errors)).toBe(true);
      expect(invalidDraftBody.errors.length).toBeGreaterThan(0);

      const tooLarge = JSON.stringify({ ...validScope, padding: 'a'.repeat(70 * 1024) });
      expect((await call(handle, '/api/jobs/draft', { method: 'POST', body: tooLarge })).status).toBe(413);

      // Valid draft: plan only, no request, no output folder yet.
      const draftRes = await call(handle, '/api/jobs/draft', { method: 'POST', body: validScope });
      expect(draftRes.status).toBe(201);
      const draftText = await draftRes.text();
      expect(draftText).not.toContain(accountPassword);
      expect(draftText).not.toContain(accountUsername);
      expect(draftText).not.toContain(STRONG_JWT);
      const draftData = JSON.parse(draftText);
      const jobId: string = draftData.job.id;
      expect(jobId.startsWith('job-')).toBe(true);
      expect(draftData.errors).toEqual([]);
      expect(draftData.job.status).toBe('draft');
      expect(draftData.job.schemaVersion).toBe(2);
      expect(draftData.job.kind).toBe('http');
      expect(draftData.job.catalogSha256).toBe(handle.manager.catalogSha256);
      expect(draftData.job.pathsSha256).toHaveLength(64);
      expect(draftData.job.baselineSha256).toHaveLength(64);
      expect(draftData.job.scope.testAccountsProvided).toBe(true);
      expect(draftData.job.scope.jwtProvided).toBe(true);
      expect(draftData.job.scope.localOwnershipDeclared).toBe(true);
      expect(draftData.job.scope.ownership.method).toBe('local_declaration');
      expect(draftData.plan.checks.length).toBe(76);
      expect(draftData.plan.requiresApproval).toBe(true);
      expect(draftData.plan.estimatedMaxRequests).toBeGreaterThan(0);
      expect(fs.existsSync(outDir)).toBe(false);

      const pendingRes = await call(handle, `/api/jobs/${jobId}`);
      expect(pendingRes.status).toBe(200);
      const pending = await pendingRes.json();
      expect(pending.job.status).toBe('draft');
      expect(pending.coverage.length).toBe(76);
      expect(pending.coverage.filter((row: { otomasi: string }) => row.otomasi === 'otomatis').length).toBe(33);
      for (const row of pending.coverage) {
        if (row.id === 'J2') {
          expect(row.status).toBe('TIDAK BISA DIUJI');
          expect(row.source).toBe('tidak_bisa');
          expect(row.alasan).toBe(J2_REASON);
        } else {
          expect(row.status).toBe('Belum');
        }
        if (row.otomasi === 'otomatis') {
          expect(row.hasil).toBe('Belum dijalankan');
          expect(row.alasan).toBe('Menunggu giliran');
        } else if (row.otomasi === 'manual') {
          expect(row.hasil).toBe('-');
        }
      }
      expect(pending.coverage.filter((row: { status: string }) => row.status === 'Belum').length).toBe(75);
      expect(pending.findings).toEqual([]);
      expect(pending.canFillJ2).toBe(false);
      expect(pending.running).toBe(false);
      expect(pending.catalogVersion).toBe(CATALOG.versi);
      expect(pending.catalogSha256).toBe(handle.manager.catalogSha256);
      expect(pending.checks.length).toBe(76);
      for (const id of AUTO_IDS) expect(pending.guidance[id]).toBeDefined();
      expect(pending.categories.length).toBe(12);
      const draftCatA = pending.categories.find((row: { kategori: string }) => row.kategori === 'A');
      expect(draftCatA).toMatchObject({ total: 7, otomatis: 6, manual: 1, belum: 7, status: 'belum dikerjakan' });
      const draftCatJ = pending.categories.find((row: { kategori: string }) => row.kategori === 'J');
      expect(draftCatJ).toMatchObject({ total: 4, otomatis: 3, manual: 0, belum: 3, tidakBisa: 1, status: 'sebagian' });

      // Draft cannot record manual checks, lifecycles, retests, or artifacts.
      const draftManual = await call(handle, `/api/jobs/${jobId}/manual/E1`, {
        method: 'POST',
        body: { status: 'BERSIH', evidence: 'x' },
      });
      expect(draftManual.status).toBe(409);
      expect(await errorBody(draftManual)).toBe('Approve and start the job before recording manual checks');
      const draftArtifact = await call(handle, `/api/jobs/${jobId}/artifacts/job.json`);
      expect(draftArtifact.status).toBe(409);
      expect(await errorBody(draftArtifact)).toBe('Artifacts do not exist for a draft job');
      const draftPrompts = await call(handle, `/api/jobs/${jobId}/fix-prompts`);
      expect(draftPrompts.status).toBe(409);
      expect(await errorBody(draftPrompts)).toBe('Fix prompts do not exist for a draft job');
      const draftRetest = await call(handle, `/api/jobs/${jobId}/retest`, {
        method: 'POST',
        body: { findingId: 'A1-deadbeef', mode: 'manual', status: 'BERSIH', evidence: 'x' },
      });
      expect(draftRetest.status).toBe(409);
      expect(await errorBody(draftRetest)).toBe('Wait for the job to finish before running a retest');
      const draftFix = await call(handle, `/api/jobs/${jobId}/findings/A1-deadbeef/mark-fixed`, { method: 'POST' });
      expect(draftFix.status).toBe(409);
      expect(await errorBody(draftFix)).toBe('Wait for the job to finish before marking a finding fixed');

      // Approval is state-changing: Origin must match exactly.
      expect((await call(handle, `/api/jobs/${jobId}/approve`, { method: 'POST', origin: false })).status).toBe(403);
      expect((await call(handle, `/api/jobs/${jobId}/approve`, { method: 'POST', origin: 'https://evil.example' })).status).toBe(403);
      expect((await call(handle, `/api/jobs/${jobId}`, { method: 'GET' })).status).toBe(200);
      expect((await call(handle, `/api/jobs/${jobId}`).then((res) => res.json())).job.status).toBe('draft');
      expect(fs.existsSync(outDir)).toBe(false);

      const approveRes = await call(handle, `/api/jobs/${jobId}/approve`, { method: 'POST' });
      expect(approveRes.status).toBe(202);
      const approved = await approveRes.json();
      expect(['running', 'completed']).toContain(approved.job.status);

      const finished = await pollJob(handle, jobId, 20000);
      expect(finished.job.status).toBe('completed');
      expect(finished.job.error).toBeUndefined();
      expect(finished.running).toBe(false);
      expect(finished.job.results.J2).toBeUndefined();
      expect(Object.keys(finished.job.results).length).toBe(33);
      for (const id of AUTO_IDS) {
        if (id === 'J1') {
          expect(finished.job.results.J1.status).toBe('TIDAK BISA DIUJI');
          expect(finished.job.results.J1.reason).toBe('Target HTTPS');
        } else {
          expect(finished.job.results[id].status).toBe('BERSIH');
        }
      }
      expect(finished.job.results.D4.summary).toContain('JWT has a non-none alg');
      expect(finished.job.stats.requestsMade).toBe(finished.job.logs.length);
      expect(finished.job.stats.requestsMade).toBeGreaterThan(30);
      const methods = new Set(finished.job.logs.map((entry: { method: string }) => entry.method));
      expect(Array.from(methods).sort()).toEqual(['GET', 'OPTIONS', 'POST']);
      const posts = finished.job.logs.filter((entry: { method: string }) => entry.method === 'POST');
      expect(posts.length).toBeGreaterThan(0);
      for (const post of posts) {
        expect(new URL(post.url).pathname).toBe('/api/login');
        if (post.source === 'browser') {
          expect(post.checkId).toBe('K3');
          expect(post.kind).toBe('browser');
        } else {
          expect(['C1', 'C2']).toContain(post.checkId);
        }
      }
      expect(finished.coverage.filter((row: { status: string }) => row.status === 'BERSIH').length).toBe(32);
      expect(finished.coverage.filter((row: { status: string }) => row.status === 'TIDAK BISA DIUJI').length).toBe(2);
      expect(finished.coverage.filter((row: { status: string }) => row.status === 'Belum').length).toBe(42);
      expect(finished.coverage.find((row: { id: string }) => row.id === 'J2')).toMatchObject({
        status: 'TIDAK BISA DIUJI',
        source: 'tidak_bisa',
        alasan: J2_REASON,
      });
      expect(finished.findings).toEqual([]);
      expect(finished.canFillJ2).toBe(false);
      const finishedCatE = finished.categories.find((row: { kategori: string }) => row.kategori === 'E');
      expect(finishedCatE).toMatchObject({ total: 6, belum: 6, status: 'belum dikerjakan' });
      const finishedCatJ = finished.categories.find((row: { kategori: string }) => row.kategori === 'J');
      expect(finishedCatJ).toMatchObject({ total: 4, belum: 0, tidakBisa: 2, status: 'selesai' });
      const finishedCatA = finished.categories.find((row: { kategori: string }) => row.kategori === 'A');
      expect(finishedCatA).toMatchObject({ total: 7, belum: 1, bersih: 6, status: 'sebagian' });

      const finishedText = JSON.stringify(finished);
      for (const forbidden of [accountPassword, accountUsername, STRONG_JWT, 'synthetic-session-value']) {
        expect(finishedText).not.toContain(forbidden);
      }

      // Report, progress, findings, and fix prompts exports.
      expect((await call(handle, `/api/jobs/${jobId}/report`, { auth: false })).status).toBe(401);
      expect((await call(handle, `/api/jobs/${jobId}/report`, { origin: 'https://evil.example' })).status).toBe(403);
      const reportRes = await call(handle, `/api/jobs/${jobId}/report`);
      expect(reportRes.status).toBe(200);
      expect(reportRes.headers.get('content-type')).toBe('text/markdown; charset=utf-8');
      expect(reportRes.headers.get('content-disposition')).toBeNull();
      const reportText = await reportRes.text();
      expect(reportText.startsWith(`# Laporan Pentest - ${jobId}`)).toBe(true);
      expect(reportText).toContain('## Confirmed findings (open)');
      expect(reportText).toContain('## Verified findings');
      expect(reportText).toContain('## Belum terbukti');
      expect(reportText).toContain('## Limitations');
      expect(reportText).toContain('Result counts: 0 TEMUAN, 32 BERSIH, 2 TIDAK BISA DIUJI, 42 Belum');
      for (const forbidden of [accountPassword, accountUsername, STRONG_JWT, 'synthetic-session-value']) {
        expect(reportText).not.toContain(forbidden);
      }

      const reportDownload = await call(handle, `/api/jobs/${jobId}/report?download=1`);
      expect(reportDownload.status).toBe(200);
      expect(reportDownload.headers.get('content-disposition')).toBe('attachment; filename="report.md"');
      expect(await reportDownload.text()).toBe(reportText);

      for (const action of ['progress', 'findings']) {
        const res = await call(handle, `/api/jobs/${jobId}/${action}`);
        expect(res.status).toBe(200);
        expect(res.headers.get('content-type')).toBe('text/markdown; charset=utf-8');
        const body = await res.text();
        expect(body.startsWith(`# Findings and progress - ${jobId}`)).toBe(true);
        const download = await call(handle, `/api/jobs/${jobId}/${action}?download=1`);
        expect(download.headers.get('content-disposition')).toBe('attachment; filename="findings.md"');
      }

      const fixPromptsRes = await call(handle, `/api/jobs/${jobId}/fix-prompts`);
      expect(fixPromptsRes.status).toBe(200);
      const fixPrompts = await fixPromptsRes.json();
      expect(fixPrompts.jobId).toBe(jobId);
      expect(fixPrompts.prompts).toEqual({});
      expect(fixPrompts.combined).toContain('# Fix prompts');
      expect(fixPrompts.combined).toContain('No confirmed findings');

      // Artifacts: fixed downloads with the right types, redaction, signed manifest hashes, and standalone verifier.
      const jobDir = finished.job.jobDir as string;
      expect(path.dirname(jobDir)).toBe(path.resolve(outDir));
      const artifactTypes: Record<string, string> = {
        'job.json': 'application/json; charset=utf-8',
        'findings.md': 'text/markdown; charset=utf-8',
        'report.md': 'text/markdown; charset=utf-8',
        'request-log.jsonl': 'application/x-ndjson; charset=utf-8',
        'manifest.json': 'application/json; charset=utf-8',
        'fix-prompts.md': 'text/markdown; charset=utf-8',
        'SHA256SUMS': 'text/plain; charset=utf-8',
        'verify-manifest.mjs': 'text/javascript; charset=utf-8',
        'verification/public-key.pem': 'application/x-pem-file; charset=utf-8',
        'verification/key-id.txt': 'text/plain; charset=utf-8',
      };
      for (const [name, type] of Object.entries(artifactTypes)) {
        const res = await call(handle, `/api/jobs/${jobId}/artifacts/${name}`);
        expect(res.status).toBe(200);
        expect(res.headers.get('content-type')).toBe(type);
        expect(res.headers.get('content-disposition')).toBe(`attachment; filename="${name}"`);
      }
      expect(fs.readdirSync(jobDir).sort()).toEqual(
        [
          'SHA256SUMS',
          'catalog',
          'findings.md',
          'fix-prompts',
          'fix-prompts.md',
          'job.json',
          'manifest.json',
          'report.md',
          'request-log.jsonl',
          'verification',
          'verify-manifest.mjs',
        ].sort(),
      );

      const jobArtifact = JSON.parse(fs.readFileSync(path.join(jobDir, 'job.json'), 'utf8'));
      expect(jobArtifact.schemaVersion).toBe(2);
      expect(jobArtifact.id).toBe(jobId);
      expect(jobArtifact.status).toBe('completed');
      expect(jobArtifact.scope.testAccountsProvided).toBe(true);
      expect(jobArtifact.scope.jwtProvided).toBe(true);
      expect(jobArtifact.jobDir).toBe(jobDir);

      const logLines = fs
        .readFileSync(path.join(jobDir, 'request-log.jsonl'), 'utf8')
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line));
      expect(logLines.length).toBe(finished.job.logs.length);

      const manifest = JSON.parse(fs.readFileSync(path.join(jobDir, 'manifest.json'), 'utf8'));
      expect(manifest.manifestVersion).toBe(2);
      expect(manifest.appVersion).toBe(APP_VERSION);
      expect(manifest.appVersion).toBe('2.3.0');
      expect(manifest.jobId).toBe(jobId);
      expect(manifest.jobStatus).toBe('completed');
      expect(manifest.startedAt).toBeTruthy();
      expect(manifest.finishedAt).toBeTruthy();
      expect(manifest.checksRun.length).toBe(33);
      expect(manifest.checksRun.every((row: { status: string }) => row.status === 'BERSIH' || row.id === 'J1')).toBe(true);
      expect(manifest.tidakBisa.map((row: { id: string }) => row.id).sort()).toEqual(['J1', 'J2']);
      expect(manifest.tidakBisa.find((row: { id: string }) => row.id === 'J2')).toEqual({
        id: 'J2',
        otomasi: 'tidak_bisa',
        alasan: J2_REASON,
      });
      expect(manifest.manualPending.length).toBe(42);
      expect(manifest.signatureAlgorithm).toBe('ed25519');
      expect(manifest.signature).toMatch(/^[A-Za-z0-9_-]+$/);
      expect(manifest.note).toContain('Evidence manifest hashed over every bundle file');
      expect(manifest.note).toContain(SIGNATURE_THREAT_MODEL);
      expect(verifySignedObject(manifest).valid).toBe(true);
      expect(manifest.authorization).toMatchObject({
        owner: finished.job.scope.owner,
        target: finished.job.scope.target,
        environment: finished.job.scope.environment,
      });
      expect(manifest.authorization.approvedAt).toBe(finished.job.approvedAt);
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
      expect(manifest.hashes['report.md']).toBe(sha256Hex(fs.readFileSync(path.join(jobDir, 'report.md'))));
      expect(manifest.hashes['job.json']).toBe(sha256Hex(fs.readFileSync(path.join(jobDir, 'job.json'))));
      expect(manifest.hashes['request-log.jsonl']).toBe(sha256Hex(fs.readFileSync(path.join(jobDir, 'request-log.jsonl'))));
      expect(manifest.hashes['catalog/checks.json']).toBe(finished.job.catalogSha256);

      const allText = readAllJobText(jobDir);
      for (const forbidden of [accountPassword, accountUsername, STRONG_JWT, 'synthetic-session-value']) {
        expect(allText).not.toContain(forbidden);
      }

      const unknownArtifact = await call(handle, `/api/jobs/${jobId}/artifacts/ownership.json`);
      expect(unknownArtifact.status).toBe(409);
      expect(await errorBody(unknownArtifact)).toBe('Unknown artifact');

      // State errors and route errors.
      const secondApprove = await call(handle, `/api/jobs/${jobId}/approve`, { method: 'POST' });
      expect(secondApprove.status).toBe(409);
      expect(await errorBody(secondApprove)).toContain('Only a draft job can be approved');
      const resume = await call(handle, `/api/jobs/${jobId}/resume`, { method: 'POST' });
      expect(resume.status).toBe(409);
      expect(await errorBody(resume)).toContain('Only a stopped or failed job can be resumed');
      const stop = await call(handle, `/api/jobs/${jobId}/stop`, { method: 'POST' });
      expect(stop.status).toBe(200);
      expect((await stop.json()).job.status).toBe('completed');
      expect((await call(handle, '/api/jobs/job-does-not-exist')).status).toBe(404);
      const missingJob = await call(handle, '/api/jobs/job-does-not-exist');
      expect(await errorBody(missingJob)).toBe('Job not found');
      const unknownRoute = await call(handle, '/api/unknown');
      expect(unknownRoute.status).toBe(404);
      expect(await errorBody(unknownRoute)).toBe('API route not found');
      const wrongMethod = await call(handle, `/api/jobs/${jobId}`, { method: 'POST' });
      expect(wrongMethod.status).toBe(405);
      expect(await errorBody(wrongMethod)).toBe('Method not allowed for this route');
      expect((await call(handle, `/api/jobs/${jobId}/approve`, { method: 'GET' })).status).toBe(405);

      // Authorization headers are built from the token without printing it in URLs.
      const headers = apiHeaders(handle);
      expect(headers['X-App-Token']).toBe(handle.token);
      expect(headers.Origin).toBe(handle.url);
    } finally {
      lab.stop();
    }
  }, 40000);
});

describe('manual checks, J2 gating, lifecycle, and folder job artifacts', () => {
  test('records manual checks by user input only, redacts evidence, gates J2, runs two clean retests, and reopens on regression', async () => {
    const handle = createAppServer({ port: 0, token: 'manual-test-token-789' });
    track(handle.server);
    const root = tempDir();
    const targetDir = path.join(root, 'target-folder');
    fs.mkdirSync(targetDir, { recursive: true });
    fs.writeFileSync(path.join(targetDir, 'notes.txt'), 'harmless fixture text\n', 'utf8');
    const outDir = path.join(root, 'out');
    const accountUsername = 'api-account-user-secret';
    const accountPassword = 'API-ACCOUNT-PASSWORD-SECRET-999';
    const folderScope = scopeFor(targetDir, outDir, { accountUsername, accountPassword });

    // Draft and run a folder job quickly through the API.
    const draftRes = await call(handle, '/api/jobs/draft', { method: 'POST', body: folderScope });
    expect(draftRes.status).toBe(201);
    const draft = await draftRes.json();
    const jobId: string = draft.job.id;
    expect(draft.job.kind).toBe('folder');
    expect(fs.existsSync(outDir)).toBe(false);

    const draftPayload = await call(handle, `/api/jobs/${jobId}`).then((res) => res.json());
    expect(draftPayload.coverage.length).toBe(76);
    expect(draftPayload.coverage.filter((row: { otomasi: string; status: string }) => row.otomasi === 'otomatis' && row.status === 'TIDAK BISA DIUJI').length).toBe(33);
    expect(draftPayload.coverage.find((row: { id: string }) => row.id === 'J2').status).toBe('TIDAK BISA DIUJI');
    expect(draftPayload.categories.find((row: { kategori: string }) => row.kategori === 'E')).toMatchObject({
      total: 6,
      belum: 6,
      status: 'belum dikerjakan',
    });

    const approveRes = await call(handle, `/api/jobs/${jobId}/approve`, { method: 'POST' });
    expect(approveRes.status).toBe(202);
    const finished = await pollJob(handle, jobId, 15000);
    expect(finished.job.status).toBe('completed');
    expect(finished.job.kind).toBe('folder');
    expect(finished.job.folder.scannedFiles).toBeGreaterThanOrEqual(1);
    expect(finished.job.folder.candidates).toEqual([]);
    expect(finished.job.stats.requestsMade).toBe(0);
    expect(finished.job.logs).toEqual([]);
    expect(finished.coverage.filter((row: { status: string }) => row.status === 'TIDAK BISA DIUJI').length).toBe(34);
    expect(finished.coverage.filter((row: { status: string }) => row.status === 'Belum').length).toBe(42);
    expect(finished.findings).toEqual([]);

    // Manual validation errors.
    const unknownCheck = await call(handle, `/api/jobs/${jobId}/manual/Z9`, {
      method: 'POST',
      body: { status: 'BERSIH', evidence: 'x' },
    });
    expect(unknownCheck.status).toBe(409);
    expect(await errorBody(unknownCheck)).toBe('Unknown catalog check: Z9');
    const automaticCheck = await call(handle, `/api/jobs/${jobId}/manual/A2`, {
      method: 'POST',
      body: { status: 'TEMUAN', evidence: 'x' },
    });
    expect(automaticCheck.status).toBe(409);
    expect(await errorBody(automaticCheck)).toBe('Only manual catalog checks can be recorded manually');
    const badStatus = await call(handle, `/api/jobs/${jobId}/manual/E1`, {
      method: 'POST',
      body: { status: 'Maybe', evidence: 'x' },
    });
    expect(badStatus.status).toBe(409);
    expect(await errorBody(badStatus)).toBe('Manual status must be Belum, TEMUAN, BERSIH, or TIDAK BISA DIUJI');
    const missingEvidence = await call(handle, `/api/jobs/${jobId}/manual/E1`, {
      method: 'POST',
      body: { status: 'TEMUAN', evidence: '   ' },
    });
    expect(missingEvidence.status).toBe(409);
    expect(await errorBody(missingEvidence)).toBe('Evidence text is mandatory for TEMUAN and BERSIH manual checks');
    const j2Blocked = await call(handle, `/api/jobs/${jobId}/manual/J2`, {
      method: 'POST',
      body: { status: 'TEMUAN', evidence: 'bcrypt hashes visible', dumpedUsersTable: true },
    });
    expect(j2Blocked.status).toBe(409);
    expect(await errorBody(j2Blocked)).toBe(
      'J2 can only be filled when F1 or F2 is TEMUAN and the users-table dump was reached',
    );
    const manualBadJson = await call(handle, `/api/jobs/${jobId}/manual/E1`, {
      method: 'POST',
      body: '{bad json',
    });
    expect(manualBadJson.status).toBe(400);
    const manualBadType = await call(handle, `/api/jobs/${jobId}/manual/E1`, {
      method: 'POST',
      body: JSON.stringify({ status: 'BERSIH', evidence: 'x' }),
      headers: { 'Content-Type': 'text/plain' },
    });
    expect(manualBadType.status).toBe(415);

    // E1 BERSIH with evidence containing secrets and personal data: all redacted.
    const e1 = await call(handle, `/api/jobs/${jobId}/manual/E1`, {
      method: 'POST',
      body: {
        status: 'BERSIH',
        evidence: `Checked admin page; password ${accountPassword}, email person@example.invalid, NIK 3201010101010001.`,
      },
    });
    expect(e1.status).toBe(200);
    const e1Payload = await e1.json();
    expect(e1Payload.job.manual.E1.status).toBe('BERSIH');
    const e1Evidence: string = e1Payload.job.manual.E1.evidence;
    expect(e1Evidence).not.toContain(accountPassword);
    expect(e1Evidence).not.toContain('person@example.invalid');
    expect(e1Evidence).not.toContain('3201010101010001');
    expect(e1Evidence).toContain('[redacted]');
    expect(e1Evidence).toContain('[redacted-email]');
    expect(e1Evidence).toContain('[redacted-id]');
    expect(JSON.stringify(e1Payload)).not.toContain(accountPassword);
    expect(e1Payload.findings).toEqual([]);
    expect(e1Payload.coverage.find((row: { id: string }) => row.id === 'E1')).toMatchObject({
      status: 'BERSIH',
      source: 'manual',
    });

    // E2 TIDAK BISA DIUJI needs no evidence; notes become the reason.
    const e2 = await call(handle, `/api/jobs/${jobId}/manual/E2`, {
      method: 'POST',
      body: { status: 'TIDAK BISA DIUJI', notes: 'Needs a staging account not available in this window' },
    });
    expect(e2.status).toBe(200);
    const e2Payload = await e2.json();
    expect(e2Payload.job.manual.E2.status).toBe('TIDAK BISA DIUJI');
    expect(e2Payload.coverage.find((row: { id: string }) => row.id === 'E2')).toMatchObject({
      status: 'TIDAK BISA DIUJI',
      source: 'manual',
      alasan: 'Needs a staging account not available in this window',
    });

    // Belum clears a manual entry.
    const cleared = await call(handle, `/api/jobs/${jobId}/manual/E1`, {
      method: 'POST',
      body: { status: 'Belum' },
    });
    expect(cleared.status).toBe(200);
    const clearedPayload = await cleared.json();
    expect(clearedPayload.job.manual.E1).toBeUndefined();
    expect(clearedPayload.coverage.find((row: { id: string }) => row.id === 'E1').status).toBe('Belum');

    // F1 TEMUAN without confirming the users-table dump does not unlock J2.
    const f1Evidence = `UNION SELECT returned the users table with admin@example.invalid and password ${accountPassword}.`;
    const f1 = await call(handle, `/api/jobs/${jobId}/manual/F1`, {
      method: 'POST',
      body: { status: 'TEMUAN', evidence: f1Evidence, suggestedFix: 'Use parameterized queries instead of string concatenation.' },
    });
    expect(f1.status).toBe(200);
    const f1Payload = await f1.json();
    expect(f1Payload.job.manual.F1.status).toBe('TEMUAN');
    expect(f1Payload.job.manual.F1.dumpedUsersTable).toBeUndefined();
    expect(f1Payload.job.manual.F1.evidence).not.toContain(accountPassword);
    expect(f1Payload.job.manual.F1.evidence).not.toContain('admin@example.invalid');
    expect(f1Payload.job.manual.F1.suggestedFix).toBe('Use parameterized queries instead of string concatenation.');
    expect(f1Payload.canFillJ2).toBe(false);
    expect(f1Payload.findings.length).toBe(1);
    const f1Finding = f1Payload.findings[0];
    expect(f1Finding.id).toMatch(/^F1-[0-9a-f]{8}$/);
    expect(f1Finding.source).toBe('manual');
    expect(f1Finding.checkId).toBe('F1');
    expect(f1Finding.lifecycleStatus).toBe('DITEMUKAN');
    expect(f1Finding.severityLevel).toBeNull();
    expect(f1Finding.severityText).toBe('severity ditentukan saat triage');
    expect(f1Finding.fix).toBe('Use parameterized queries instead of string concatenation.');
    expect(f1Finding.evidenceText).not.toContain(accountPassword);
    expect(f1Finding.evidenceText).not.toContain('admin@example.invalid');

    const j2StillBlocked = await call(handle, `/api/jobs/${jobId}/manual/J2`, {
      method: 'POST',
      body: { status: 'TEMUAN', evidence: 'hashes visible', dumpedUsersTable: true },
    });
    expect(j2StillBlocked.status).toBe(409);
    expect(await errorBody(j2StillBlocked)).toBe(
      'J2 can only be filled when F1 or F2 is TEMUAN and the users-table dump was reached',
    );

    // Confirm the dump on F1: stable ID, J2 unlocked and fillable.
    const f1Confirmed = await call(handle, `/api/jobs/${jobId}/manual/F1`, {
      method: 'POST',
      body: {
        status: 'TEMUAN',
        evidence: f1Evidence,
        suggestedFix: 'Use parameterized queries instead of string concatenation.',
        dumpedUsersTable: true,
      },
    });
    expect(f1Confirmed.status).toBe(200);
    const f1ConfirmedPayload = await f1Confirmed.json();
    expect(f1ConfirmedPayload.job.manual.F1.dumpedUsersTable).toBe(true);
    expect(f1ConfirmedPayload.canFillJ2).toBe(true);
    expect(f1ConfirmedPayload.findings.length).toBe(1);
    expect(f1ConfirmedPayload.findings[0].id).toBe(f1Finding.id);

    const j2 = await call(handle, `/api/jobs/${jobId}/manual/J2`, {
      method: 'POST',
      body: {
        status: 'TEMUAN',
        evidence: 'Users table dump shows bcrypt hashes $2b$10$synthetichash for every account.',
        notes: 'Hash format review pending triage',
        dumpedUsersTable: true,
      },
    });
    expect(j2.status).toBe(200);
    const j2Payload = await j2.json();
    expect(j2Payload.canFillJ2).toBe(true);
    expect(j2Payload.job.manual.J2.status).toBe('TEMUAN');
    expect(j2Payload.job.manual.J2.dumpedUsersTable).toBe(true);
    expect(j2Payload.coverage.find((row: { id: string }) => row.id === 'J2')).toMatchObject({
      status: 'TEMUAN',
      source: 'manual',
      alasan: J2_REASON,
    });
    expect(j2Payload.findings.length).toBe(1);

    // Finding lifecycle: fix mark, two clean retests to TERVERIFIKASI, then reopen on regression.
    const findingId: string = f1Finding.id;
    const earlyRetest = await call(handle, `/api/jobs/${jobId}/retest`, {
      method: 'POST',
      body: { findingId, mode: 'manual', status: 'BERSIH', evidence: 'too early' },
    });
    expect(earlyRetest.status).toBe(409);
    expect(await errorBody(earlyRetest)).toBe('Mark the finding fixed before running a retest');

    const missingFinding = await call(handle, `/api/jobs/${jobId}/findings/A1-deadbeef/mark-fixed`, { method: 'POST' });
    expect(missingFinding.status).toBe(409);
    expect(await errorBody(missingFinding)).toBe('Finding not found in the lifecycle store');

    const fixedRes = await call(handle, `/api/jobs/${jobId}/findings/${findingId}/mark-fixed`, { method: 'POST' });
    expect(fixedRes.status).toBe(200);
    const fixedPayload = await fixedRes.json();
    const fixedF1 = fixedPayload.findings.find((item: { id: string }) => item.id === findingId);
    expect(fixedF1.lifecycleStatus).toBe('DIPERBAIKI');
    expect(fixedF1.fixMarkedAt).toBeTruthy();

    const retest1 = await call(handle, `/api/jobs/${jobId}/retest`, {
      method: 'POST',
      body: {
        findingId,
        mode: 'manual',
        status: 'BERSIH',
        evidence: 'Re-tested login form; parameterized query rejected the payload and the users table was not dumped.',
      },
    });
    expect(retest1.status).toBe(200);
    const retest1Payload = await retest1.json();
    expect(retest1Payload.findings.find((item: { id: string }) => item.id === findingId).lifecycleStatus).toBe('DIUJI_ULANG');
    expect(retest1Payload.job.retests.length).toBe(1);
    expect(retest1Payload.job.retests[0]).toMatchObject({
      findingId,
      checkId: 'F1',
      mode: 'manual',
      status: 'BERSIH',
    });

    const retest2 = await call(handle, `/api/jobs/${jobId}/retest`, {
      method: 'POST',
      body: {
        findingId,
        mode: 'manual',
        status: 'BERSIH',
        evidence: 'Second clean retest confirmed the same parameterized query on a fresh login attempt.',
      },
    });
    expect(retest2.status).toBe(200);
    const retest2Payload = await retest2.json();
    const verifiedF1 = retest2Payload.findings.find((item: { id: string }) => item.id === findingId);
    expect(verifiedF1.lifecycleStatus).toBe('TERVERIFIKASI');
    expect(verifiedF1.verifiedAt).toBeTruthy();
    expect(retest2Payload.job.retests.length).toBe(2);

    const retestAfterVerified = await call(handle, `/api/jobs/${jobId}/retest`, {
      method: 'POST',
      body: { findingId, mode: 'manual', status: 'BERSIH', evidence: 'not allowed' },
    });
    expect(retestAfterVerified.status).toBe(409);
    expect(await errorBody(retestAfterVerified)).toBe('Retest is not available from lifecycle status TERVERIFIKASI');

    // Second finding: TIDAK BISA DIUJI retest leaves status unchanged, TEMUAN reopens.
    const e3 = await call(handle, `/api/jobs/${jobId}/manual/E3`, {
      method: 'POST',
      body: { status: 'TEMUAN', evidence: 'Backup file downloadable at /backup.zip containing a database dump.' },
    });
    expect(e3.status).toBe(200);
    const e3Payload = await e3.json();
    expect(e3Payload.findings.length).toBe(2);
    const e3Finding = e3Payload.findings.find((item: { checkId: string }) => item.checkId === 'E3');
    expect(e3Finding.id).toMatch(/^E3-[0-9a-f]{8}$/);
    const e3Id: string = e3Finding.id;

    const e3Fixed = await call(handle, `/api/jobs/${jobId}/findings/${e3Id}/mark-fixed`, { method: 'POST' });
    expect(e3Fixed.status).toBe(200);
    expect((await e3Fixed.json()).findings.find((item: { id: string }) => item.id === e3Id).lifecycleStatus).toBe('DIPERBAIKI');

    const e3Inconclusive = await call(handle, `/api/jobs/${jobId}/retest`, {
      method: 'POST',
      body: { findingId: e3Id, mode: 'manual', status: 'TIDAK BISA DIUJI', notes: 'Backup path blocked by network policy' },
    });
    expect(e3Inconclusive.status).toBe(200);
    const e3InconclusivePayload = await e3Inconclusive.json();
    expect(e3InconclusivePayload.findings.find((item: { id: string }) => item.id === e3Id).lifecycleStatus).toBe('DIPERBAIKI');
    expect(e3InconclusivePayload.job.retests.length).toBe(3);
    expect(e3InconclusivePayload.job.retests[2].status).toBe('TIDAK BISA DIUJI');

    const e3Reopen = await call(handle, `/api/jobs/${jobId}/retest`, {
      method: 'POST',
      body: { findingId: e3Id, mode: 'manual', status: 'TEMUAN', evidence: 'Backup is still downloadable after the attempted fix.' },
    });
    expect(e3Reopen.status).toBe(200);
    const e3ReopenPayload = await e3Reopen.json();
    expect(e3ReopenPayload.findings.find((item: { id: string }) => item.id === e3Id).lifecycleStatus).toBe('DIBUKA_LAGI');
    expect(e3ReopenPayload.job.retests.length).toBe(4);
    expect(e3ReopenPayload.job.retests[3].status).toBe('TEMUAN');

    const reopenRetest = await call(handle, `/api/jobs/${jobId}/retest`, {
      method: 'POST',
      body: { findingId: e3Id, mode: 'manual', status: 'BERSIH', evidence: 'needs a new fix first' },
    });
    expect(reopenRetest.status).toBe(409);
    expect(await errorBody(reopenRetest)).toBe('Mark the finding fixed before running a retest');

    expect((await call(handle, `/api/jobs/${jobId}/findings/${e3Id}/mark-fixed`, { method: 'POST' })).status).toBe(200);

    const badMode = await call(handle, `/api/jobs/${jobId}/retest`, {
      method: 'POST',
      body: { findingId: e3Id, mode: 'robot', status: 'BERSIH', evidence: 'x' },
    });
    expect(badMode.status).toBe(409);
    expect(await errorBody(badMode)).toBe('Retest mode must be auto or manual');
    const badRetestStatus = await call(handle, `/api/jobs/${jobId}/retest`, {
      method: 'POST',
      body: { findingId: e3Id, mode: 'manual', status: 'MAYBE', evidence: 'x' },
    });
    expect(badRetestStatus.status).toBe(409);
    expect(await errorBody(badRetestStatus)).toBe('Manual retest status must be BERSIH, TEMUAN, or TIDAK BISA DIUJI');
    const missingRetestEvidence = await call(handle, `/api/jobs/${jobId}/retest`, {
      method: 'POST',
      body: { findingId: e3Id, mode: 'manual', status: 'BERSIH', evidence: '  ' },
    });
    expect(missingRetestEvidence.status).toBe(409);
    expect(await errorBody(missingRetestEvidence)).toBe('Evidence text is mandatory for a clean or reopening manual retest');
    const autoRetestManualCheck = await call(handle, `/api/jobs/${jobId}/retest`, {
      method: 'POST',
      body: { findingId: e3Id, mode: 'auto' },
    });
    expect(autoRetestManualCheck.status).toBe(409);
    expect(await errorBody(autoRetestManualCheck)).toBe(
      'Automatic retest is not available for check E3; use a manual retest with evidence',
    );

    // Final payload checks: states, fix prompts, report, manifest.
    const finalPayload = await call(handle, `/api/jobs/${jobId}`).then((res) => res.json());
    expect(finalPayload.job.retests.length).toBe(4);
    expect(finalPayload.findings.find((item: { id: string }) => item.id === findingId).lifecycleStatus).toBe('TERVERIFIKASI');
    expect(finalPayload.findings.find((item: { id: string }) => item.id === e3Id).lifecycleStatus).toBe('DIPERBAIKI');
    expect(finalPayload.coverage.filter((row: { status: string }) => row.status === 'TEMUAN').length).toBe(3);
    expect(finalPayload.coverage.filter((row: { status: string }) => row.status === 'TIDAK BISA DIUJI').length).toBe(34);
    expect(finalPayload.coverage.filter((row: { status: string }) => row.status === 'Belum').length).toBe(39);

    const promptsRes = await call(handle, `/api/jobs/${jobId}/fix-prompts`);
    expect(promptsRes.status).toBe(200);
    const prompts = await promptsRes.json();
    expect(prompts.jobId).toBe(jobId);
    expect(Object.keys(prompts.prompts).sort()).toEqual([e3Id, findingId].sort());
    expect(prompts.combined.startsWith('# Fix prompts - combined')).toBe(true);
    expect(prompts.combined).toContain(`# Fix prompt - ${findingId}`);
    expect(prompts.combined).toContain(`# Fix prompt - ${e3Id}`);
    expect(prompts.combined).toContain('Use parameterized queries instead of string concatenation.');
    expect(prompts.combined).toContain('Lifecycle status: TERVERIFIKASI');
    for (const forbidden of [accountPassword, accountUsername, 'admin@example.invalid', 'person@example.invalid', '3201010101010001']) {
      expect(JSON.stringify(prompts)).not.toContain(forbidden);
    }

    const jobDir = finalPayload.job.jobDir as string;
    expect(fs.existsSync(path.join(jobDir, 'fix-prompts', `${findingId}.md`))).toBe(true);
    expect(fs.existsSync(path.join(jobDir, 'fix-prompts', `${e3Id}.md`))).toBe(true);
    const promptArtifact = await call(handle, `/api/jobs/${jobId}/artifacts/fix-prompts.md`);
    expect(promptArtifact.status).toBe(200);
    expect(promptArtifact.headers.get('content-type')).toBe('text/markdown; charset=utf-8');
    expect(promptArtifact.headers.get('content-disposition')).toBe('attachment; filename="fix-prompts.md"');

    const reportRes = await call(handle, `/api/jobs/${jobId}/report?download=1`);
    expect(reportRes.status).toBe(200);
    expect(reportRes.headers.get('content-disposition')).toBe('attachment; filename="report.md"');
    const reportText = await reportRes.text();
    expect(reportText.startsWith(`# Laporan Pentest - ${jobId}`)).toBe(true);
    expect(reportText).toContain('## Confirmed findings (open)');
    expect(reportText).toContain(e3Id);
    expect(reportText).toContain('## Verified findings');
    expect(reportText).toContain(findingId);
    expect(reportText).toContain('## Belum terbukti');
    expect(reportText).toContain('Result counts: 3 TEMUAN, 0 BERSIH, 34 TIDAK BISA DIUJI, 39 Belum');

    const manifest = JSON.parse(fs.readFileSync(path.join(jobDir, 'manifest.json'), 'utf8'));
    expect(manifest.jobStatus).toBe('completed');
    expect(manifest.checksRun).toEqual([]);
    expect(manifest.tidakBisa.length).toBe(34);
    expect(manifest.tidakBisa.some((row: { id: string }) => row.id === 'J2')).toBe(false);
    expect(manifest.tidakBisa.find((row: { id: string }) => row.id === 'E2')).toEqual({
      id: 'E2',
      otomasi: 'manual',
      alasan: 'Needs a staging account not available in this window',
    });
    expect(manifest.tidakBisa.some((row: { id: string }) => row.id === 'A2')).toBe(true);
    expect(manifest.manualPending).toContain('A1');
    expect(manifest.manualPending.length).toBe(39);
    expect(manifest.manualPending).toContain('E1');
    expect(manifest.manualPending).not.toContain('F1');
    expect(manifest.manualPending).not.toContain('E2');
    expect(manifest.manualPending).not.toContain('E3');
    expect(manifest.signature).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(manifest.signatureAlgorithm).toBe('ed25519');
    expect(manifest.note).toContain('Evidence manifest hashed over every bundle file');
    expect(verifySignedObject(manifest).valid).toBe(true);
    for (const promptName of [`${findingId}.md`, `${e3Id}.md`]) {
      expect(manifest.hashes[`fix-prompts/${promptName}`]).toBe(
        sha256Hex(fs.readFileSync(path.join(jobDir, 'fix-prompts', promptName))),
      );
    }

    const allText = readAllJobText(jobDir);
    for (const forbidden of [
      accountPassword,
      accountUsername,
      'admin@example.invalid',
      'person@example.invalid',
      '3201010101010001',
    ]) {
      expect(allText).not.toContain(forbidden);
    }
  }, 30000);
});

describe('ownership API and route errors', () => {
  test('prepares challenges without storing them, validates verify/lookup inputs, and reports lookup misses', async () => {
    const handle = createAppServer({ port: 0, token: 'ownership-test-token-321' });
    track(handle.server);
    const outDir = tempDir();

    expect((await call(handle, '/api/ownership/lookup?domain=example.com&outputDir=' + encodeURIComponent(outDir), { auth: false })).status).toBe(401);
    expect((await call(handle, '/api/ownership/lookup?domain=example.com&outputDir=' + encodeURIComponent(outDir), { origin: 'https://evil.example' })).status).toBe(403);
    expect((await call(handle, '/api/ownership/prepare', { method: 'POST', body: { domain: 'example.com', method: 'dns_txt' }, origin: false })).status).toBe(403);

    const prepDns = await call(handle, '/api/ownership/prepare', {
      method: 'POST',
      body: { domain: 'Example.COM.', method: 'dns_txt' },
    });
    expect(prepDns.status).toBe(200);
    const dns = await prepDns.json();
    expect(dns.domain).toBe('example.com');
    expect(dns.method).toBe('dns_txt');
    expect(dns.token).toMatch(/^[A-Za-z0-9_-]{32}$/);
    expect(dns.instructions).toContain('_orca-verify.example.com');
    expect(dns.instructions).toContain(dns.token);
    expect(fs.existsSync(path.join(outDir, 'ownership.json'))).toBe(false);

    const prepWellKnown = await call(handle, '/api/ownership/prepare', {
      method: 'POST',
      body: { domain: 'app.example.com', method: 'well_known' },
    });
    expect(prepWellKnown.status).toBe(200);
    const wellKnown = await prepWellKnown.json();
    expect(wellKnown.method).toBe('well_known');
    expect(wellKnown.instructions).toBe(`Publish the token as https://app.example.com/.well-known/${wellKnown.token}.txt with the token as the exact body (max 1 KB).`);
    expect(wellKnown.token).not.toBe(dns.token);

    const prepBadMethod = await call(handle, '/api/ownership/prepare', {
      method: 'POST',
      body: { domain: 'example.com', method: 'email' },
    });
    expect(prepBadMethod.status).toBe(400);
    expect(await errorBody(prepBadMethod)).toBe('Ownership method must be dns_txt or well_known');

    const prepIp = await call(handle, '/api/ownership/prepare', {
      method: 'POST',
      body: { domain: '127.0.0.1', method: 'dns_txt' },
    });
    expect(prepIp.status).toBe(400);
    expect(await errorBody(prepIp)).toContain('not an IP address');

    const prepBadJson = await call(handle, '/api/ownership/prepare', { method: 'POST', body: '{bad' });
    expect(prepBadJson.status).toBe(400);
    expect(await errorBody(prepBadJson)).toBe('Request body is not valid JSON');

    const missingOutput = await call(handle, '/api/ownership/verify', {
      method: 'POST',
      body: { domain: 'example.com', method: 'dns_txt', token: 'a'.repeat(32) },
    });
    expect(missingOutput.status).toBe(400);
    expect(await errorBody(missingOutput)).toBe('outputDir is required');

    const relativeOutput = await call(handle, '/api/ownership/verify', {
      method: 'POST',
      body: { outputDir: 'relative/out', domain: 'example.com', method: 'dns_txt', token: 'a'.repeat(32) },
    });
    expect(relativeOutput.status).toBe(400);
    expect(await errorBody(relativeOutput)).toBe('Output folder must be an absolute path before ownership verification');

    const invalidToken = await call(handle, '/api/ownership/verify', {
      method: 'POST',
      body: { outputDir: outDir, domain: 'example.com', method: 'dns_txt', token: 'short' },
    });
    expect(invalidToken.status).toBe(400);
    expect(await errorBody(invalidToken)).toBe('Ownership token is invalid');

    const invalidDomain = await call(handle, '/api/ownership/verify', {
      method: 'POST',
      body: { outputDir: outDir, domain: 'bad domain', method: 'dns_txt', token: 'a'.repeat(32) },
    });
    expect(invalidDomain.status).toBe(400);
    expect(await errorBody(invalidDomain)).toBe('Domain is invalid');

    const verifyWrongType = await call(handle, '/api/ownership/verify', {
      method: 'POST',
      body: '{}',
      headers: { 'Content-Type': 'text/plain' },
    });
    expect(verifyWrongType.status).toBe(415);

    const lookupInvalid = await call(handle, '/api/ownership/lookup?domain=127.0.0.1&outputDir=' + encodeURIComponent(outDir));
    expect(lookupInvalid.status).toBe(400);
    expect(await errorBody(lookupInvalid)).toContain('not an IP address');

    const lookupMissingDomain = await call(handle, '/api/ownership/lookup?outputDir=' + encodeURIComponent(outDir));
    expect(lookupMissingDomain.status).toBe(400);
    expect(await errorBody(lookupMissingDomain)).toBe('Domain is invalid');

    const lookupMiss = await call(handle, '/api/ownership/lookup?domain=example.com&outputDir=' + encodeURIComponent(outDir));
    expect(lookupMiss.status).toBe(200);
    expect(await lookupMiss.json()).toEqual({ ownership: null });
    expect(fs.existsSync(path.join(outDir, 'ownership.json'))).toBe(false);

    const missingJobRetest = await call(handle, '/api/jobs/job-missing/retest', {
      method: 'POST',
      body: { findingId: 'A1-deadbeef', mode: 'manual', status: 'BERSIH', evidence: 'x' },
    });
    expect(missingJobRetest.status).toBe(404);
    expect(await errorBody(missingJobRetest)).toBe('Job not found');

    const retestWrongType = await call(handle, '/api/jobs/job-missing/retest', {
      method: 'POST',
      body: '{}',
      headers: { 'Content-Type': 'text/plain' },
    });
    expect(retestWrongType.status).toBe(415);
  });
});
