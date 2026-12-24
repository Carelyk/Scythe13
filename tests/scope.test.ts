import { afterEach, describe, expect, test } from 'bun:test';
import fs from 'node:fs';
import path from 'node:path';
import { JobManager } from '../src/jobManager';
import {
  isLoopbackAddress,
  isNonPublicAddress,
  parseAllowedTarget,
  resolveTargetAddress,
  ScopeError,
} from '../src/guard';
import {
  DEFAULT_MAX_REQUESTS_PER_JOB,
  DEFAULT_MAX_REQUESTS_PER_SECOND,
  J2_REASON,
  normalizeRelativePath,
  validateScope,
} from '../src/scope';
import type { Job, OwnershipProof, ScopeInput } from '../src/types';
import { CATALOG, makeTempDir, removeDir, scopeInput, TEST_PASSWORD, TEST_USERNAME, WEAK_JWT } from './helpers';

const tempDirs: string[] = [];
const stops: Array<() => void> = [];

function tempDir(): string {
  const dir = makeTempDir('pentest-scope-');
  tempDirs.push(dir);
  return dir;
}

function validate(overrides: Record<string, unknown> = {}, options = {}) {
  return validateScope(scopeInput(overrides) as ScopeInput, CATALOG, options);
}

function errorText(errors: string[]): string {
  return errors.join(' | ');
}

function validProof(domain: string, overrides: Partial<OwnershipProof> = {}): OwnershipProof {
  return {
    domain,
    method: 'dns_txt',
    verifiedAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(),
    tokenHash: 'a'.repeat(64),
    tokenHashPrefix: 'aaaaaaaaaaaa',
    ...overrides,
  };
}

afterEach(() => {
  while (stops.length > 0) {
    try {
      stops.pop()?.();
    } catch {
      // Already stopped.
    }
  }
  while (tempDirs.length > 0) removeDir(tempDirs.pop());
});

describe('Stage 0 scope validation', () => {
  test('stops on missing required fields and reports every missing field', () => {
    const result = validateScope({}, CATALOG);
    expect(result.value).toBeUndefined();
    const text = errorText(result.errors);
    for (const phrase of [
      'owner / authorization basis is required',
      'exact target is required',
      'exclusions are required',
      'environment is required',
      'time window is required',
      'allowed techniques are required',
      'output folder is required',
      'stop conditions and contact are required',
    ]) {
      expect(text).toContain(phrase);
    }
  });

  test('valid local HTTP scope defaults to 2 req/s and 500 requests with explicit approval gate', () => {
    const result = validate({
      target: 'http://localhost:8443/',
      ratePerSecond: undefined,
      maxRequests: undefined,
      localOwnershipDeclared: true,
    });
    expect(result.errors).toEqual([]);
    const value = result.value!;
    expect(value.kind).toBe('http');
    expect(value.scope.rateLimit).toEqual({
      requestsPerSecond: DEFAULT_MAX_REQUESTS_PER_SECOND,
      maxRequests: DEFAULT_MAX_REQUESTS_PER_JOB,
      explicitRaise: false,
    });
    expect(value.plan.requiresApproval).toBe(true);
    expect(value.plan.checks.length).toBe(76);
    expect(value.scope.ownership).toMatchObject({ domain: 'localhost', method: 'local_declaration', expiresAt: null });
  });

  test('raising rate or budget requires allowRaise and respects hard caps 10/2000', () => {
    const base = { target: 'https://localhost:8443/' };
    expect(errorText(validate({ ...base, ratePerSecond: 3 }).errors)).toContain('requires explicit allowRaise');
    expect(errorText(validate({ ...base, maxRequests: 501 }).errors)).toContain('requires explicit allowRaise');
    expect(errorText(validate({ ...base, ratePerSecond: 3, allowRaise: true }).errors)).toEqual('');
    expect(errorText(validate({ ...base, maxRequests: 501, allowRaise: true }).errors)).toEqual('');
    expect(errorText(validate({ ...base, ratePerSecond: 11, allowRaise: true }).errors)).toContain('cannot exceed 10');
    expect(errorText(validate({ ...base, maxRequests: 2001, allowRaise: true }).errors)).toContain('cannot exceed 2000');
    expect(validate({ ...base, ratePerSecond: 10, maxRequests: 2000, allowRaise: true }).errors).toEqual([]);
    expect(errorText(validate({ ...base, ratePerSecond: 0 }).errors)).toContain('positive number');
    expect(errorText(validate({ ...base, maxRequests: 1.5 }).errors)).toContain('positive integer');
  });

  test('target must be an absolute http(s) URL or absolute folder path', () => {
    expect(errorText(validate({ target: 'relative/path' }).errors)).toContain('absolute http(s) URL or an absolute folder path');
    expect(errorText(validate({ target: 'ftp://localhost:21/' }).errors)).toContain('absolute http(s) URL or an absolute folder path');
    expect(errorText(validate({ target: 'http://user:pass@localhost:8080/' }).errors)).toContain('embedded credentials');
    expect(errorText(validate({ target: 'http://localhost:99999/' }).errors)).toContain('Target is not a valid URL');
    const folder = validate({ target: tempDir() });
    expect(folder.errors).toEqual([]);
    expect(folder.value!.kind).toBe('folder');
  });

  test('test account, login endpoint, burst toggle, and JWT inputs are validated', () => {
    expect(errorText(validate({ accountUsername: 'user@example.invalid' }).errors)).toContain('both username and password');
    expect(errorText(validate({ accountPassword: 'secret-pass' }).errors)).toContain('both username and password');
    expect(errorText(validate({ allowLoginBurst: true }).errors)).toContain('requires a login endpoint');
    expect(errorText(validate({ allowLoginBurst: true, loginEndpoint: '/api/login' }).errors)).toContain('requires a test account');
    for (const bad of ['api/login', '//evil.example/login', '/a/../b', '/login\\x', 'https://evil.example/login']) {
      expect(normalizeRelativePath(bad)).toBeNull();
    }
    expect(errorText(validate({ loginEndpoint: '//evil.example/login' }).errors)).toContain('login endpoint must be a relative path');
    const withAccount = validate({
      accountUsername: TEST_USERNAME,
      accountPassword: TEST_PASSWORD,
      loginEndpoint: '/api/login',
      allowLoginBurst: true,
    });
    expect(withAccount.errors).toEqual([]);
    expect(withAccount.value!.scope.testAccountsProvided).toBe(true);
    expect(withAccount.value!.scope.allowLoginBurst).toBe(true);
    const c1 = withAccount.value!.plan.checks.find((check) => check.id === 'C1')!;
    expect(c1.planned).toBe('dijalankan');

    const burstOff = validate({ accountUsername: TEST_USERNAME, accountPassword: TEST_PASSWORD, loginEndpoint: '/api/login' });
    expect(burstOff.errors).toEqual([]);
    const c1Off = burstOff.value!.plan.checks.find((check) => check.id === 'C1')!;
    expect(c1Off.planned).toBe('TIDAK BISA DIUJI');
    expect(c1Off.plannedReason).toContain('explicit login-burst approval is OFF');
    const c2Off = burstOff.value!.plan.checks.find((check) => check.id === 'C2')!;
    expect(c2Off.planned).toBe('dijalankan');

    const noAccount = validate({});
    expect(noAccount.value!.plan.checks.find((check) => check.id === 'C1')!.planned).toBe('TIDAK BISA DIUJI');
    expect(noAccount.value!.plan.checks.find((check) => check.id === 'C2')!.planned).toBe('TIDAK BISA DIUJI');

    expect(errorText(validate({ jwtToken: 'not-a-jwt' }).errors)).toContain('compact JWS token');
    const withJwt = validate({ target: 'https://localhost:8443/', jwtToken: WEAK_JWT });
    expect(withJwt.errors).toEqual([]);
    expect(withJwt.value!.scope.jwtProvided).toBe(true);
    expect(withJwt.value!.plan.checks.find((check) => check.id === 'D4')!.planned).toBe('dijalankan');
    const noJwt = validate({ target: 'https://localhost:8443/' });
    expect(noJwt.value!.plan.checks.find((check) => check.id === 'D4')!.planned).toBe('TIDAK BISA DIUJI');
  });

  test('raw evidence option is default off and allowed only in lab', () => {
    const off = validate({});
    expect(off.value!.scope.rawEvidence).toBe(false);
    expect(errorText(validate({ environment: 'staging', rawEvidence: true }).errors)).toContain('rawEvidence is allowed only for synthetic lab targets');
    expect(validate({ environment: 'lab', rawEvidence: true }).errors).toEqual([]);
  });

  test('local targets need explicit declaration; public targets need a matching non-expired proof', () => {
    expect(errorText(validate({ localOwnershipDeclared: false }).errors)).toContain('local target requires explicit local ownership declaration');
    const folder = validate({ target: tempDir(), localOwnershipDeclared: false });
    expect(folder.errors).toEqual([]);

    const base = { target: 'https://app.example.test/', localOwnershipDeclared: false };
    expect(errorText(validate(base).errors)).toContain('domain ownership verification is required for public target app.example.test');
    expect(errorText(validate(base, { ownership: validProof('app.example.test') }).errors)).toEqual('');
    const passed = validate(base, { ownership: validProof('app.example.test') });
    expect(passed.value!.scope.ownership?.domain).toBe('app.example.test');
    const expired = validProof('app.example.test', { expiresAt: new Date(Date.now() - 1000).toISOString() });
    expect(errorText(validate(base, { ownership: expired }).errors)).toContain('missing, expired, or for a different domain');
    expect(errorText(validate(base, { ownership: validProof('other.example.test') }).errors)).toContain('missing, expired, or for a different domain');
    expect(
      errorText(validate(base, { ownership: validProof('app.example.test', { method: 'local_declaration', expiresAt: null }) }).errors),
    ).toContain('missing, expired, or for a different domain');
  });

  test('plan marks J2 impossible, J1 HTTPS-only, and folder targets skip HTTP modules', () => {
    const http = validate({ target: 'http://localhost:8080/' }).value!;
    expect(http.plan.kind).toBe('http');
    expect(http.plan.target).toBe('http://localhost:8080/');
    expect(http.plan.checks.find((check) => check.id === 'J1')!).toMatchObject({ planned: 'TIDAK BISA DIUJI', plannedReason: 'Target HTTPS' });
    expect(http.plan.checks.find((check) => check.id === 'J2')!).toMatchObject({ planned: 'TIDAK BISA DIUJI', plannedReason: J2_REASON });
    expect(http.plan.checks.find((check) => check.id === 'A1')!.planned).toBe('manual');

    const https = validate({ target: 'https://localhost:8443/app/' }).value!;
    expect(https.plan.target).toBe('https://localhost:8443/app');
    expect(https.plan.checks.find((check) => check.id === 'J1')!.planned).toBe('dijalankan');

    const folder = validate({ target: tempDir() }).value!;
    expect(folder.plan.kind).toBe('folder');
    const a2 = folder.plan.checks.find((check) => check.id === 'A2')!;
    expect(a2.planned).toBe('TIDAK BISA DIUJI');
    expect(a2.plannedReason).toBe('target is a local folder; HTTP checks are not run');
    expect(folder.plan.checks.find((check) => check.id === 'F1')!.planned).toBe('manual');
    expect(folder.plan.checks.find((check) => check.id === 'J2')!.planned).toBe('TIDAK BISA DIUJI');
  });

  test('draft creation sends no traffic and reads no target folder', async () => {
    let resolverCalls = 0;
    let serverHits = 0;
    const server = Bun.serve({
      hostname: '127.0.0.1',
      port: 0,
      fetch: () => {
        serverHits += 1;
        return new Response('should not be reached');
      },
    });
    stops.push(() => server.stop(true));
    const outputDir = tempDir();
    const manager = new JobManager(CATALOG, {
      resolver: async () => {
        resolverCalls += 1;
        return [{ address: '127.0.0.1', family: 4 }];
      },
    });
    const draft = manager.createDraft(scopeInput({
      target: `http://localhost:${server.port}/`,
      outputDir,
    }) as ScopeInput);
    expect(draft.errors).toEqual([]);
    const job = draft.job as Job;
    expect(job.status).toBe('draft');
    expect(job.jobDir).toBeUndefined();
    expect(job.results).toEqual({});
    expect(job.logs).toEqual([]);
    expect(job.folder).toBeUndefined();
    expect(fs.readdirSync(outputDir)).toEqual([]);
    expect(serverHits).toBe(0);
    expect(resolverCalls).toBe(0);

    const missingFolder = path.join(outputDir, 'does-not-exist');
    const folderDraft = manager.createDraft(scopeInput({ target: missingFolder, outputDir }) as ScopeInput);
    expect(folderDraft.errors).toEqual([]);
    expect(folderDraft.job!.status).toBe('draft');
    expect(fs.readdirSync(outputDir)).toEqual([]);
  });
});

describe('SSRF guard classification', () => {
  test('flags loopback, private, link-local, metadata, and special-use addresses as non-public', () => {
    for (const address of [
      '127.0.0.1', '127.0.0.2', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254',
      '100.64.0.1', '0.0.0.0', '224.0.0.1', '192.0.2.1', '198.51.100.1', '203.0.113.1',
      '::1', '::', 'fc00::1', 'fd12:3456::1', 'fe80::1', '::ffff:127.0.0.1',
    ]) {
      expect(isNonPublicAddress(address)).toBe(true);
    }
    for (const address of ['8.8.8.8', '1.1.1.1', '93.184.216.34', '2606:4700:4700::1111']) {
      expect(isNonPublicAddress(address)).toBe(false);
    }
    expect(isLoopbackAddress('127.0.0.2')).toBe(true);
    expect(isLoopbackAddress('::1')).toBe(true);
    expect(isLoopbackAddress('::ffff:127.0.0.1')).toBe(true);
    expect(isLoopbackAddress('10.0.0.1')).toBe(false);
  });

  test('resolveTargetAddress pins a single validated address and rejects private resolutions', async () => {
    const local = parseAllowedTarget('http://localhost:8080/');
    const resolvedLocal = await resolveTargetAddress(local, async () => [
      { address: '::1', family: 6 },
      { address: '127.0.0.1', family: 4 },
    ]);
    expect(resolvedLocal).toEqual({ address: '127.0.0.1', family: 4 });
    await expect(resolveTargetAddress(local, async () => [])).rejects.toThrow('Local target did not resolve');
    await expect(resolveTargetAddress(local, async () => [{ address: '10.0.0.1', family: 4 }])).rejects.toThrow(
      'localhost resolved to a non-loopback address',
    );

    const publicAllowed = parseAllowedTarget('https://app.example.test/');
    await expect(resolveTargetAddress(publicAllowed, async () => [{ address: '127.0.0.1', family: 4 }])).rejects.toThrow(
      'Target resolved to a private, loopback, link-local, or special address',
    );
    await expect(resolveTargetAddress(publicAllowed, async () => [])).rejects.toThrow('Target hostname did not resolve');
    const resolvedPublic = await resolveTargetAddress(publicAllowed, async () => [{ address: '93.184.216.34', family: 4 }]);
    expect(resolvedPublic.address).toBe('93.184.216.34');

    const literalLoopback = parseAllowedTarget('http://127.0.0.1:8080/');
    expect((await resolveTargetAddress(literalLoopback)).address).toBe('127.0.0.1');
    const literalPrivate = parseAllowedTarget('http://192.168.1.10:8080/');
    await expect(resolveTargetAddress(literalPrivate)).rejects.toThrow(ScopeError);
    const literalPublic = parseAllowedTarget('http://93.184.216.34/');
    expect((await resolveTargetAddress(literalPublic)).address).toBe('93.184.216.34');
  });
});
