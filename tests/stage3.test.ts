import { afterEach, describe, expect, test } from 'bun:test';
import fs from 'node:fs';
import path from 'node:path';
import { createAppServer, type AppHandle } from '../src/server';
import {
  STRONG_JWT,
  TEST_PASSWORD,
  TEST_USERNAME,
  apiHeaders,
  makeTempDir,
  removeDir,
} from './helpers';

const tempDirs: string[] = [];
const servers: Array<{ stop: (force?: boolean) => void }> = [];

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

function tempDir(prefix = 'stage3-test-'): string {
  const dir = makeTempDir(prefix);
  tempDirs.push(dir);
  return dir;
}

async function call(handle: AppHandle, pathname: string, options: { method?: string; body?: unknown } = {}): Promise<Response> {
  const headers = apiHeaders(handle);
  let body: string | undefined;
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(options.body);
  }
  return fetch(`${handle.url}${pathname}`, { method: options.method || 'GET', headers, body });
}

function scopeFor(target: string, outputDir: string, extras: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    owner: 'Stage 3 test owner with written authorization',
    target,
    exclusions: 'none',
    environment: 'lab',
    timeWindow: 'Stage 3 test window',
    allowedTechniques: 'GET and OPTIONS only, read-only folder audit',
    ratePerSecond: 2,
    maxRequests: 50,
    allowRaise: false,
    outputDir,
    stopConditions: 'stop on error',
    localOwnershipDeclared: true,
    ...extras,
  };
}

function readTree(root: string): string {
  let out = '';
  const walk = (dir: string): void => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else out += `\n--- ${path.relative(root, full)} ---\n${fs.readFileSync(full, 'utf8')}`;
    }
  };
  if (fs.existsSync(root)) walk(root);
  return out;
}

async function waitTerminal(handle: AppHandle, jobId: string): Promise<any> {
  const deadline = Date.now() + 20000;
  while (Date.now() < deadline) {
    const res = await call(handle, `/api/jobs/${jobId}`);
    const payload = await res.json();
    if (payload.job.status !== 'running' && payload.job.status !== 'draft') return payload;
    await Bun.sleep(25);
  }
  throw new Error('job did not reach a terminal state in time');
}

describe('Stage 3 sealed test accounts', () => {
  test('seals once, clears and never echoes credentials, shows only akun uji #N, and leaves zero password matches in the output folder', async () => {
    const target = tempDir('stage3-target-');
    const outDir = tempDir('stage3-out-');
    const nested = path.join(target, 'src');
    fs.mkdirSync(nested, { recursive: true });
    fs.writeFileSync(path.join(nested, 'app.ts'), 'export const token = process.env.TOKEN;\n', 'utf8');

    const handle = createAppServer({ port: 0, token: 'stage3-token-abc' });
    servers.push(handle.server);

    // Seal endpoint accepts the account once and returns only id and label.
    const sealRes = await call(handle, '/api/accounts/seal', {
      method: 'POST',
      body: { username: TEST_USERNAME, password: TEST_PASSWORD },
    });
    expect(sealRes.status).toBe(201);
    const sealText = await sealRes.text();
    expect(sealText).not.toContain(TEST_USERNAME);
    expect(sealText).not.toContain(TEST_PASSWORD);
    const sealed = JSON.parse(sealText);
    expect(sealed.accountId).toMatch(/^acct-[0-9a-f]{16}$/);
    expect(sealed.label).toBe('akun uji #1');
    expect(sealed.reuseConfirmationRequired).toBe(false);

    // Draft uses the sealed id, never plaintext fields.
    const draftRes = await call(handle, '/api/jobs/draft', {
      method: 'POST',
      body: scopeFor(target, outDir, {
        accountId: sealed.accountId,
        loginEndpoint: '/api/login',
        jwtToken: STRONG_JWT,
      }),
    });
    expect(draftRes.status).toBe(201);
    const draftText = await draftRes.text();
    expect(draftText).not.toContain(TEST_USERNAME);
    expect(draftText).not.toContain(TEST_PASSWORD);
    expect(draftText).not.toContain(STRONG_JWT);
    const draft = JSON.parse(draftText);
    const jobId: string = draft.job.id;
    expect(draft.job.scope.testAccountsProvided).toBe(true);
    expect(draft.job.scope.testAccountLabel).toBe('akun uji #1');
    expect(draft.job.scope.allowLoginBurst).toBe(false);
    // C1/C2 remain gated by the explicit toggle.
    const planC1 = draft.plan.checks.find((check: { id: string }) => check.id === 'C1');
    expect(planC1.planned).toBe('TIDAK BISA DIUJI');

    // One account per job: raw fields and accountId together are rejected.
    const combined = await call(handle, '/api/jobs/draft', {
      method: 'POST',
      body: scopeFor(target, outDir, {
        accountId: sealed.accountId,
        accountUsername: TEST_USERNAME,
        accountPassword: TEST_PASSWORD,
        reuseAccountConfirmed: true,
      }),
    });
    expect(combined.status).toBe(400);
    expect((await combined.json()).errors).toContain('only one test account is allowed per job');

    // Capture the ciphertext buffers so we can prove they are zeroed on delete.
    const vault = handle.manager as unknown as {
      sealedAccounts: Map<string, { ciphertext: Buffer; iv: Buffer; tag: Buffer }>;
    };
    const sealedBuffers = vault.sealedAccounts.get(sealed.accountId);
    expect(sealedBuffers).toBeDefined();
    expect(sealedBuffers?.ciphertext.length ?? 0).toBeGreaterThan(0);

    // Run the first job to completion. The default is delete at job end, so
    // the account ciphertext must be gone after this job completes.
    const approve = await call(handle, `/api/jobs/${jobId}/approve`, { method: 'POST' });
    expect(approve.status).toBe(202);
    const finished = await waitTerminal(handle, jobId);
    expect(finished.job.status).toBe('completed');
    expect(finished.job.scope.testAccountLabel).toBe('akun uji #1');
    expect(JSON.stringify(finished)).not.toContain(TEST_PASSWORD);
    expect(JSON.stringify(finished)).not.toContain(TEST_USERNAME);
    expect(JSON.stringify(finished)).not.toContain(STRONG_JWT);
    expect(finished.job.reportPath).toBeDefined();

    // Active job credential binding is dropped at job end.
    expect(handle.manager.hasJobCredentials(jobId)).toBe(false);

    // Default delete: the sealed account no longer exists after job end and
    // its ciphertext, IV, and auth tag buffers were zeroed before removal.
    expect(vault.sealedAccounts.has(sealed.accountId)).toBe(false);
    for (const buffer of [sealedBuffers!.ciphertext, sealedBuffers!.iv, sealedBuffers!.tag]) {
      expect(buffer.every((byte) => byte === 0)).toBe(true);
    }
    const deletedMeta = await call(handle, `/api/accounts/${sealed.accountId}`);
    expect(deletedMeta.status).toBe(404);
    const reuseAfterDelete = await call(handle, '/api/jobs/draft', {
      method: 'POST',
      body: scopeFor(target, outDir, { accountId: sealed.accountId, reuseAccountConfirmed: true }),
    });
    expect(reuseAfterDelete.status).toBe(400);
    expect((await reuseAfterDelete.json()).errors.join(' ')).toContain('unknown or expired test account');
    const reseal = await call(handle, '/api/accounts/seal', {
      method: 'POST',
      body: { username: TEST_USERNAME, password: TEST_PASSWORD },
    });
    expect(reseal.status).toBe(201);
    const resealed = await reseal.json();
    expect(resealed.accountId).not.toBe(sealed.accountId);
    expect(resealed.label).toBe('akun uji #2');
    expect(resealed.reuseConfirmationRequired).toBe(false);

    // Mandatory check: search the entire output folder for the password string.
    expect(fs.existsSync(outDir)).toBe(true);
    const allOutput = readTree(outDir);
    expect(allOutput).toContain('akun uji #1');
    expect(allOutput).not.toContain(TEST_PASSWORD);
    expect(allOutput).not.toContain(TEST_USERNAME);
    expect(allOutput).not.toContain(STRONG_JWT);
    const passwordOccurrences = allOutput.split(TEST_PASSWORD).length - 1;
    expect(passwordOccurrences).toBe(0);

    // Report names only the label, never the raw account.
    const reportRes = await call(handle, `/api/jobs/${jobId}/report`);
    const reportText = await reportRes.text();
    expect(reportText).toContain('akun uji #1');
    expect(reportText).not.toContain(TEST_PASSWORD);
    expect(reportText).not.toContain(TEST_USERNAME);
  });

  test('keeps the sealed account across jobs only with explicit opt-in and deletes it at the next default job end', async () => {
    const target = tempDir('stage3-target-retain-');
    const outDir = tempDir('stage3-out-retain-');
    const nested = path.join(target, 'src');
    fs.mkdirSync(nested, { recursive: true });
    fs.writeFileSync(path.join(nested, 'app.ts'), 'export const token = process.env.TOKEN;\n', 'utf8');

    const handle = createAppServer({ port: 0, token: 'stage3-token-retain' });
    servers.push(handle.server);

    const sealRes = await call(handle, '/api/accounts/seal', {
      method: 'POST',
      body: { username: TEST_USERNAME, password: TEST_PASSWORD },
    });
    expect(sealRes.status).toBe(201);
    const sealed = await sealRes.json();
    expect(sealed.label).toBe('akun uji #1');
    expect(sealed.reuseConfirmationRequired).toBe(false);

    // First job explicitly opts in to retain the ciphertext after job end.
    const retainDraft = await call(handle, '/api/jobs/draft', {
      method: 'POST',
      body: scopeFor(target, outDir, {
        accountId: sealed.accountId,
        retainAccountAfterJob: true,
        retainAccountConfirmed: true,
        retainTtlSeconds: 3600,
        loginEndpoint: '/api/login',
      }),
    });
    expect(retainDraft.status).toBe(201);
    const retainJob = await retainDraft.json();
    expect(retainJob.job.scope.testAccountLabel).toBe('akun uji #1');
    const approve1 = await call(handle, `/api/jobs/${retainJob.job.id}/approve`, { method: 'POST' });
    expect(approve1.status).toBe(202);
    const finished1 = await waitTerminal(handle, retainJob.job.id);
    expect(finished1.job.status).toBe('completed');
    expect(handle.manager.hasJobCredentials(retainJob.job.id)).toBe(false);

    // The opt-in kept the account, and reusing it still needs confirmation.
    const retainedMeta = await call(handle, `/api/accounts/${sealed.accountId}`);
    expect(retainedMeta.status).toBe(200);
    const retainedInfo = await retainedMeta.json();
    expect(retainedInfo.reuseConfirmationRequired).toBe(true);

    const reuseBlocked = await call(handle, '/api/jobs/draft', {
      method: 'POST',
      body: scopeFor(target, outDir, { accountId: sealed.accountId }),
    });
    expect(reuseBlocked.status).toBe(400);
    expect((await reuseBlocked.json()).errors.join(' ')).toContain('reuse requires explicit confirmation');

    const reseal = await call(handle, '/api/accounts/seal', {
      method: 'POST',
      body: { username: TEST_USERNAME, password: TEST_PASSWORD },
    });
    expect(reseal.status).toBe(201);
    const resealed = await reseal.json();
    expect(resealed.accountId).toBe(sealed.accountId);
    expect(resealed.label).toBe('akun uji #1');
    expect(resealed.reuseConfirmationRequired).toBe(true);

    // Second job confirms reuse but does not opt in again, so its end deletes.
    const reuseDraft = await call(handle, '/api/jobs/draft', {
      method: 'POST',
      body: scopeFor(target, outDir, { accountId: sealed.accountId, reuseAccountConfirmed: true }),
    });
    expect(reuseDraft.status).toBe(201);
    const reuseJob = await reuseDraft.json();
    expect(reuseJob.job.scope.testAccountLabel).toBe('akun uji #1');
    const approve2 = await call(handle, `/api/jobs/${reuseJob.job.id}/approve`, { method: 'POST' });
    expect(approve2.status).toBe(202);
    const finished2 = await waitTerminal(handle, reuseJob.job.id);
    expect(finished2.job.status).toBe('completed');
    expect(handle.manager.hasJobCredentials(reuseJob.job.id)).toBe(false);

    const deletedMeta = await call(handle, `/api/accounts/${sealed.accountId}`);
    expect(deletedMeta.status).toBe(404);
    const reuseAfterDelete = await call(handle, '/api/jobs/draft', {
      method: 'POST',
      body: scopeFor(target, outDir, { accountId: sealed.accountId, reuseAccountConfirmed: true }),
    });
    expect(reuseAfterDelete.status).toBe(400);
    expect((await reuseAfterDelete.json()).errors.join(' ')).toContain('unknown or expired test account');

    const reportText = await (await call(handle, `/api/jobs/${reuseJob.job.id}/report`)).text();
    expect(reportText).toContain('akun uji #1');
    expect(reportText).not.toContain(TEST_PASSWORD);
    expect(reportText).not.toContain(TEST_USERNAME);
  });

  test('forget wipes the sealed account and raw draft input is sealed immediately', async () => {
    const target = tempDir('stage3-target2-');
    const outDir = tempDir('stage3-out2-');

    const handle = createAppServer({ port: 0, token: 'stage3-token-def' });
    servers.push(handle.server);

    // Backward compatible raw draft input is sealed at draft time and never echoed.
    const rawDraft = await call(handle, '/api/jobs/draft', {
      method: 'POST',
      body: scopeFor(target, outDir, {
        accountUsername: TEST_USERNAME,
        accountPassword: TEST_PASSWORD,
      }),
    });
    expect(rawDraft.status).toBe(201);
    const rawText = await rawDraft.text();
    expect(rawText).not.toContain(TEST_PASSWORD);
    expect(rawText).not.toContain(TEST_USERNAME);
    expect(JSON.parse(rawText).job.scope.testAccountLabel).toBe('akun uji #1');

    const sealRes = await call(handle, '/api/accounts/seal', {
      method: 'POST',
      body: { username: TEST_USERNAME, password: TEST_PASSWORD },
    });
    const sealed = await sealRes.json();
    expect(sealed.reuseConfirmationRequired).toBe(true);

    const forget = await call(handle, `/api/accounts/${sealed.accountId}/forget`, { method: 'POST' });
    expect(forget.status).toBe(200);
    expect((await forget.json()).forgotten).toBe(true);
    const forgottenAgain = await call(handle, `/api/accounts/${sealed.accountId}/forget`, { method: 'POST' });
    expect(forgottenAgain.status).toBe(404);

    const afterForget = await call(handle, '/api/jobs/draft', {
      method: 'POST',
      body: scopeFor(target, outDir, { accountId: sealed.accountId, reuseAccountConfirmed: true }),
    });
    expect(afterForget.status).toBe(400);
    expect((await afterForget.json()).errors.join(' ')).toContain('unknown or expired test account');

    // Missing credential half is rejected at seal time.
    const incomplete = await call(handle, '/api/accounts/seal', {
      method: 'POST',
      body: { username: TEST_USERNAME },
    });
    expect(incomplete.status).toBe(400);
    expect((await incomplete.json()).error).toContain('both username and password');

    // UI clears the account fields immediately and never renders raw values again.
    const script = await (await fetch(`${handle.url}/app.js`)).text();
    expect(script).toContain('clearAccountInputs');
    expect(script).toContain('/api/accounts/seal');
    expect(script).toContain('ensureAccountSealed');
    const html = await (await fetch(`${handle.url}/`)).text();
    expect(html).toContain('id="sealed-account-label"');
    expect(html).toContain('name="reuseAccountConfirmed"');
  });

  test('account metadata route never exposes credentials and reflects the reuse state', async () => {
    const target = tempDir('stage3-target3-');
    const outDir = tempDir('stage3-out3-');
    const handle = createAppServer({ port: 0, token: 'stage3-token-ghi' });
    servers.push(handle.server);

    const sealRes = await call(handle, '/api/accounts/seal', {
      method: 'POST',
      body: { username: TEST_USERNAME, password: TEST_PASSWORD },
    });
    expect(sealRes.status).toBe(201);
    const sealed = await sealRes.json();

    const metaRes = await call(handle, `/api/accounts/${sealed.accountId}`);
    expect(metaRes.status).toBe(200);
    const metaText = await metaRes.text();
    expect(metaText).not.toContain(TEST_USERNAME);
    expect(metaText).not.toContain(TEST_PASSWORD);
    const meta = JSON.parse(metaText);
    expect(meta.accountId).toBe(sealed.accountId);
    expect(meta.label).toBe(sealed.label);
    expect(meta.reuseConfirmationRequired).toBe(false);

    const unauth = await fetch(`${handle.url}/api/accounts/${sealed.accountId}`);
    expect(unauth.status).toBe(401);

    const draftRes = await call(handle, '/api/jobs/draft', {
      method: 'POST',
      body: scopeFor(target, outDir, { accountId: sealed.accountId }),
    });
    expect(draftRes.status).toBe(201);

    const afterBind = await call(handle, `/api/accounts/${sealed.accountId}`);
    expect(afterBind.status).toBe(200);
    expect((await afterBind.json()).reuseConfirmationRequired).toBe(true);

    const missing = await call(handle, '/api/accounts/acct-0000000000000000');
    expect(missing.status).toBe(404);

    const forget = await call(handle, `/api/accounts/${sealed.accountId}/forget`, { method: 'POST' });
    expect(forget.status).toBe(200);
    const afterForget = await call(handle, `/api/accounts/${sealed.accountId}`);
    expect(afterForget.status).toBe(404);
  });
});
