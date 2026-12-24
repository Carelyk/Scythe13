import { afterEach, describe, expect, test } from 'bun:test';
import fs from 'node:fs';
import path from 'node:path';
import {
  generateOwnershipToken,
  lookupOwnership,
  normalizeDomain,
  OWNERSHIP_STORE_FILE,
  OWNERSHIP_TTL_DAYS,
  OwnershipError,
  ownershipInstructions,
  sha256Hex,
  verifyOwnership,
} from '../src/ownership';
import { makeTempDir, removeDir } from './helpers';

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) removeDir(tempDirs.pop());
});

function tempDir(): string {
  const dir = makeTempDir('ownership-test-');
  tempDirs.push(dir);
  return dir;
}

const DAY_MS = 24 * 60 * 60 * 1000;

describe('domain normalization, tokens, and instructions', () => {
  test('normalizes domains and rejects IPs, malformed labels, and empty values', () => {
    expect(normalizeDomain('  Example.COM.  ')).toBe('example.com');
    expect(normalizeDomain('app.sub.example.co.id')).toBe('app.sub.example.co.id');

    expect(() => normalizeDomain('')).toThrow(OwnershipError);
    expect(() => normalizeDomain('bad domain')).toThrow('Domain is invalid');
    expect(() => normalizeDomain('localhost')).toThrow('Domain is invalid');
    expect(() => normalizeDomain('example')).toThrow('Domain is invalid');
    expect(() => normalizeDomain('exa_mple.com')).toThrow('Domain is invalid');
    expect(() => normalizeDomain(`${'a'.repeat(64)}.example.com`)).toThrow('Domain is invalid');
    expect(() => normalizeDomain('127.0.0.1')).toThrow('not an IP address');
    expect(() => normalizeDomain('::1')).toThrow('not an IP address');
  });

  test('generates unpredictable URL-safe tokens and exact publication instructions', () => {
    const first = generateOwnershipToken();
    const second = generateOwnershipToken();
    expect(first).toMatch(/^[A-Za-z0-9_-]{32}$/);
    expect(second).toMatch(/^[A-Za-z0-9_-]{32}$/);
    expect(first).not.toBe(second);

    expect(ownershipInstructions('example.com', 'dns_txt', first)).toBe(
      `Create a DNS TXT record at _orca-verify.example.com with the exact value: ${first}`,
    );
    expect(ownershipInstructions('example.com', 'well_known', first)).toBe(
      `Publish the token as https://example.com/.well-known/${first}.txt with the token as the exact body (max 1 KB).`,
    );
  });
});

describe('DNS TXT ownership verification', () => {
  test('verifies a matching TXT record, stores only the token hash, and expires after 30 days', async () => {
    const outputDir = tempDir();
    const token = generateOwnershipToken();
    let queriedName = '';

    const proof = await verifyOwnership({
      outputDir,
      domain: 'Example.COM.',
      method: 'dns_txt',
      token,
      deps: {
        resolveTxt: async (name: string) => {
          queriedName = name;
          return [['unrelated=1'], [token.slice(0, 10), token.slice(10)]];
        },
      },
    });

    expect(queriedName).toBe('_orca-verify.example.com');
    expect(proof.domain).toBe('example.com');
    expect(proof.method).toBe('dns_txt');
    expect(proof.tokenHash).toBe(sha256Hex(token));
    expect(proof.tokenHashPrefix).toBe(proof.tokenHash.slice(0, 12));
    expect(Number.isNaN(Date.parse(proof.verifiedAt))).toBe(false);
    expect(Date.parse(proof.expiresAt!) - Date.parse(proof.verifiedAt)).toBe(OWNERSHIP_TTL_DAYS * DAY_MS);
    expect(OWNERSHIP_TTL_DAYS).toBe(30);
    expect(JSON.stringify(proof)).not.toContain(token);

    const file = path.join(outputDir, OWNERSHIP_STORE_FILE);
    expect(fs.existsSync(file)).toBe(true);
    const raw = fs.readFileSync(file, 'utf8');
    expect(raw).not.toContain(token);
    const store = JSON.parse(raw);
    expect(Object.keys(store)).toEqual(['example.com']);
    expect(store['example.com']).toEqual({
      domain: 'example.com',
      method: 'dns_txt',
      verifiedAt: proof.verifiedAt,
      expiresAt: proof.expiresAt,
      tokenHash: proof.tokenHash,
    });
    expect(store['example.com'].token).toBeUndefined();

    expect(lookupOwnership(outputDir, 'EXAMPLE.COM.')).toEqual(proof);
    expect(lookupOwnership(outputDir, 'other.example.com')).toBeUndefined();
    expect(lookupOwnership(outputDir, '127.0.0.1')).toBeUndefined();
    expect(lookupOwnership(tempDir(), 'example.com')).toBeUndefined();
  });

  test('rejects a missing token and lookup failures without writing a record', async () => {
    const outputDir = tempDir();
    const token = generateOwnershipToken();
    await expect(
      verifyOwnership({
        outputDir,
        domain: 'example.com',
        method: 'dns_txt',
        token,
        deps: { resolveTxt: async () => [['some-other-value']] },
      }),
    ).rejects.toThrow('DNS TXT token was not found at _orca-verify.example.com');

    await expect(
      verifyOwnership({
        outputDir,
        domain: 'example.com',
        method: 'dns_txt',
        token,
        deps: {
          resolveTxt: async () => {
            throw new Error('ENOTFOUND');
          },
        },
      }),
    ).rejects.toThrow('DNS TXT lookup failed: ENOTFOUND');
    expect(fs.existsSync(path.join(outputDir, OWNERSHIP_STORE_FILE))).toBe(false);
  });
});

describe('well-known ownership verification', () => {
  test('verifies an HTTPS token file and stores only the hash', async () => {
    const outputDir = tempDir();
    const token = generateOwnershipToken();
    let requestedUrl = '';
    let requestedInit: { method?: string; redirect?: string; signal?: AbortSignal } | undefined;

    const proof = await verifyOwnership({
      outputDir,
      domain: 'example.com',
      method: 'well_known',
      token,
      deps: {
        fetchImpl: (async (input: unknown, init?: { method?: string; redirect?: string; signal?: AbortSignal }) => {
          requestedUrl = String(input);
          requestedInit = init;
          return new Response(`  ${token}\n`, { status: 200 });
        }) as unknown as typeof fetch,
      },
    });

    expect(requestedUrl).toBe(`https://example.com/.well-known/${token}.txt`);
    expect(requestedInit?.method).toBe('GET');
    expect(requestedInit?.redirect).toBe('manual');
    expect(requestedInit?.signal).toBeDefined();
    expect(proof.method).toBe('well_known');
    expect(proof.tokenHash).toBe(sha256Hex(token));
    expect(lookupOwnership(outputDir, 'example.com')).toEqual(proof);
    const raw = fs.readFileSync(path.join(outputDir, OWNERSHIP_STORE_FILE), 'utf8');
    expect(raw).not.toContain(token);
  });

  test('rejects non-200, wrong content, oversized files, and network errors', async () => {
    const outputDir = tempDir();
    const token = generateOwnershipToken();
    const run = (response: () => Promise<Response>) =>
      verifyOwnership({
        outputDir,
        domain: 'example.com',
        method: 'well_known',
        token,
        deps: { fetchImpl: (async () => response()) as unknown as typeof fetch },
      });

    await expect(run(async () => new Response('missing', { status: 404 }))).rejects.toThrow('Well-known file returned HTTP 404');
    await expect(run(async () => new Response('different content', { status: 200 }))).rejects.toThrow(
      'Well-known file content does not match the token',
    );
    await expect(run(async () => new Response('x'.repeat(1100), { status: 200 }))).rejects.toThrow('Well-known file exceeds 1 KB');
    await expect(
      run(async () => {
        throw new Error('network down');
      }),
    ).rejects.toThrow('Well-known file request failed: network down');
    expect(fs.existsSync(path.join(outputDir, OWNERSHIP_STORE_FILE))).toBe(false);
  });
});

describe('ownership validation, expiry, and store pruning', () => {
  test('rejects invalid output folders, domains, tokens, and methods before any network work', async () => {
    const outputDir = tempDir();
    const token = generateOwnershipToken();
    const resolveTxt = async () => [[token]];

    await expect(
      verifyOwnership({ outputDir: 'relative/out', domain: 'example.com', method: 'dns_txt', token, deps: { resolveTxt } }),
    ).rejects.toThrow('Output folder must be an absolute path before ownership verification');
    await expect(
      verifyOwnership({ outputDir: '', domain: 'example.com', method: 'dns_txt', token, deps: { resolveTxt } }),
    ).rejects.toThrow('Output folder must be an absolute path before ownership verification');
    await expect(
      verifyOwnership({ outputDir, domain: 'bad domain', method: 'dns_txt', token, deps: { resolveTxt } }),
    ).rejects.toThrow('Domain is invalid');
    await expect(
      verifyOwnership({ outputDir, domain: '127.0.0.1', method: 'dns_txt', token, deps: { resolveTxt } }),
    ).rejects.toThrow('not an IP address');
    await expect(
      verifyOwnership({ outputDir, domain: 'example.com', method: 'dns_txt', token: 'short', deps: { resolveTxt } }),
    ).rejects.toThrow('Ownership token is invalid');
    await expect(
      verifyOwnership({ outputDir, domain: 'example.com', method: 'dns_txt', token: `${'a'.repeat(20)}!`, deps: { resolveTxt } }),
    ).rejects.toThrow('Ownership token is invalid');
    await expect(
      verifyOwnership({
        outputDir,
        domain: 'example.com',
        method: 'email' as never,
        token,
        deps: { resolveTxt },
      }),
    ).rejects.toThrow('Ownership method must be dns_txt or well_known');
    expect(fs.existsSync(path.join(outputDir, OWNERSHIP_STORE_FILE))).toBe(false);
  });

  test('expired records are ignored on lookup and pruned when another proof is stored', async () => {
    const outputDir = tempDir();
    const tokenOne = generateOwnershipToken();
    const tokenTwo = generateOwnershipToken();
    const tokenThree = generateOwnershipToken();

    await verifyOwnership({
      outputDir,
      domain: 'example.com',
      method: 'dns_txt',
      token: tokenOne,
      deps: { resolveTxt: async () => [[tokenOne]] },
    });
    const proofTwo = await verifyOwnership({
      outputDir,
      domain: 'app.example.com',
      method: 'dns_txt',
      token: tokenTwo,
      deps: { resolveTxt: async () => [[tokenTwo]] },
    });
    expect(lookupOwnership(outputDir, 'app.example.com')).toEqual(proofTwo);

    const file = path.join(outputDir, OWNERSHIP_STORE_FILE);
    const store = JSON.parse(fs.readFileSync(file, 'utf8'));
    store['example.com'].expiresAt = new Date(Date.now() - 1000).toISOString();
    fs.writeFileSync(file, JSON.stringify(store), 'utf8');

    expect(lookupOwnership(outputDir, 'example.com')).toBeUndefined();
    expect(lookupOwnership(outputDir, 'app.example.com')).toEqual(proofTwo);

    await verifyOwnership({
      outputDir,
      domain: 'third.example.com',
      method: 'dns_txt',
      token: tokenThree,
      deps: { resolveTxt: async () => [[tokenThree]] },
    });
    const refreshed = JSON.parse(fs.readFileSync(file, 'utf8'));
    expect(Object.keys(refreshed).sort()).toEqual(['app.example.com', 'third.example.com']);
    for (const value of [tokenOne, tokenTwo, tokenThree]) {
      expect(fs.readFileSync(file, 'utf8')).not.toContain(value);
    }
  });
});
