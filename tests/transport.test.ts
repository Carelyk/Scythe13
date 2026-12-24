import { afterEach, describe, expect, test } from 'bun:test';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { modulesJ } from '../src/checks/catJ';
import { parseAllowedTarget, ScopeError, validateUrlAgainstTarget } from '../src/guard';
import { sendPinnedRequest } from '../src/httpClient';
import { mockAuditContext } from './helpers';

const CERT = path.resolve(import.meta.dir, '..', 'lab', 'certs', 'lab-cert.pem');
const KEY = path.resolve(import.meta.dir, '..', 'lab', 'certs', 'lab-key.pem');
const J1 = modulesJ.find((mod) => mod.id === 'J1')!;
const to02 = async () => [{ address: '127.0.0.2', family: 4 }];

interface Pair {
  port: number;
  hits: string[];
  stop: () => void;
}

const pairs: Pair[] = [];

function startPair(options: {
  tls?: boolean;
  tls02?: Record<string, unknown>;
  handler?: (req: Request, url: URL) => Response | Promise<Response>;
}): Pair {
  const hits: string[] = [];
  const record = (req: Request) => {
    const url = new URL(req.url);
    hits.push(`${req.method} ${url.pathname}`);
  };
  const fetch = (req: Request) => {
    record(req);
    const url = new URL(req.url);
    if (options.handler) return options.handler(req, url);
    if (url.pathname === '/') return new Response('HIT-127.0.0.2');
    return new Response('OK');
  };
  const tlsBase = options.tls ? { key: Bun.file(KEY), cert: Bun.file(CERT) } : {};
  const s1 = Bun.serve({
    hostname: '127.0.0.1',
    port: 0,
    ...(options.tls ? { tls: tlsBase } : {}),
    fetch: (req) => {
      record(req);
      if (options.handler) return options.handler(req, new URL(req.url));
      return new Response('HIT-127.0.0.1');
    },
  });
  const port = s1.port as number;
  const s2 = Bun.serve({
    hostname: '127.0.0.2',
    port,
    ...(options.tls ? { tls: { ...tlsBase, ...(options.tls02 ?? {}) } } : {}),
    fetch,
  });
  const pair: Pair = {
    port,
    hits,
    stop: () => {
      s1.stop(true);
      s2.stop(true);
    },
  };
  pairs.push(pair);
  return pair;
}

afterEach(() => {
  while (pairs.length > 0) pairs.pop()?.stop();
});

function rawHttpBody(options: http.RequestOptions, protocol: 'http' | 'https'): Promise<{ status: number; body: string }> {
  const client = protocol === 'https' ? https : http;
  return new Promise((resolve, reject) => {
    const req = client.request(options, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (chunk) => chunks.push(Buffer.from(chunk)));
      res.on('end', () => resolve({ status: res.statusCode || 0, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    req.end();
  });
}

describe('Bun custom lookup and pinned transport', () => {
  test('node:http honors a custom lookup forcing 127.0.0.2 and does not reach 127.0.0.1', async () => {
    const pair = startPair({});
    let lookups = 0;
    const lookup = ((hostname: string, options: unknown, callback?: Function) => {
      lookups += 1;
      const cb = typeof options === 'function' ? (options as Function) : callback!;
      const opts = typeof options === 'function' ? {} : (options as { all?: boolean });
      if (opts.all) return cb(null, [{ address: '127.0.0.2', family: 4 }]);
      return cb(null, '127.0.0.2', 4);
    }) as unknown as http.RequestOptions['lookup'];
    const result = await rawHttpBody({ hostname: 'localhost', port: pair.port, path: '/', agent: false, lookup }, 'http');
    expect(result.status).toBe(200);
    expect(result.body).toBe('HIT-127.0.0.2');
    expect(result.body).not.toContain('HIT-127.0.0.1');
    expect(lookups).toBeGreaterThan(0);
  });

  test('node:https honors a custom lookup forcing 127.0.0.2 and does not reach 127.0.0.1', async () => {
    const pair = startPair({ tls: true });
    const lookup = ((hostname: string, options: unknown, callback?: Function) => {
      const cb = typeof options === 'function' ? (options as Function) : callback!;
      const opts = typeof options === 'function' ? {} : (options as { all?: boolean });
      if (opts.all) return cb(null, [{ address: '127.0.0.2', family: 4 }]);
      return cb(null, '127.0.0.2', 4);
    }) as unknown as https.RequestOptions['lookup'];
    const result = await rawHttpBody(
      { hostname: 'localhost', port: pair.port, path: '/', agent: false, rejectUnauthorized: false, lookup },
      'https',
    );
    expect(result.status).toBe(200);
    expect(result.body).toBe('HIT-127.0.0.2');
    expect(result.body).not.toContain('HIT-127.0.0.1');
  });

  test('pinned HTTP transport connects to the resolver-selected 127.0.0.2, not 127.0.0.1', async () => {
    const pair = startPair({});
    const allowed = parseAllowedTarget(`http://localhost:${pair.port}/`);
    const forced = await sendPinnedRequest({
      allowed,
      url: allowed.rawUrl,
      method: 'GET',
      timeoutMs: 3000,
      maxBytes: 4096,
      resolver: to02,
    });
    expect(forced.status).toBe(200);
    expect(forced.body.toString('utf8')).toBe('HIT-127.0.0.2');
    const fallback = await sendPinnedRequest({
      allowed,
      url: allowed.rawUrl,
      method: 'GET',
      timeoutMs: 3000,
      maxBytes: 4096,
    });
    expect(fallback.body.toString('utf8')).toBe('HIT-127.0.0.1');
  });

  test('pinned HTTPS transport connects to the resolver-selected 127.0.0.2, not 127.0.0.1', async () => {
    const pair = startPair({ tls: true });
    const allowed = parseAllowedTarget(`https://localhost:${pair.port}/`);
    const forced = await sendPinnedRequest({
      allowed,
      url: allowed.rawUrl,
      method: 'GET',
      timeoutMs: 3000,
      maxBytes: 4096,
      resolver: to02,
    });
    expect(forced.status).toBe(200);
    expect(forced.body.toString('utf8')).toBe('HIT-127.0.0.2');
    const fallback = await sendPinnedRequest({
      allowed,
      url: allowed.rawUrl,
      method: 'GET',
      timeoutMs: 3000,
      maxBytes: 4096,
    });
    expect(fallback.body.toString('utf8')).toBe('HIT-127.0.0.1');
  });

  test('public hostnames resolving to loopback or private IPs are rejected before any connection', async () => {
    const pair = startPair({});
    const publicTarget = parseAllowedTarget(`http://lab.example.test:${pair.port}/`);
    for (const forcedAddress of ['127.0.0.1', '127.0.0.2', '10.0.0.5', '169.254.169.254', '::1', '::ffff:127.0.0.1']) {
      await expect(
        sendPinnedRequest({
          allowed: publicTarget,
          url: publicTarget.rawUrl,
          method: 'GET',
          timeoutMs: 3000,
          maxBytes: 4096,
          resolver: async () => [{ address: forcedAddress, family: forcedAddress.includes(':') ? 6 : 4 }],
        }),
      ).rejects.toThrow(ScopeError);
    }
    expect(pair.hits).toEqual([]);
  });

  test('localhost resolver entries must all be loopback', async () => {
    const pair = startPair({});
    const allowed = parseAllowedTarget(`http://localhost:${pair.port}/`);
    await expect(
      sendPinnedRequest({
        allowed,
        url: allowed.rawUrl,
        method: 'GET',
        timeoutMs: 3000,
        maxBytes: 4096,
        resolver: async () => [
          { address: '127.0.0.1', family: 4 },
          { address: '192.168.1.5', family: 4 },
        ],
      }),
    ).rejects.toThrow('localhost resolved to a non-loopback address');
    expect(pair.hits).toEqual([]);
  });

  test('J1 uses ctx.resolver: forced 127.0.0.2 handshakes with TLS 1.2 AES128-SHA, default reaches TLS 1.3', async () => {
    const pair = startPair({
      tls: true,
      tls02: { minVersion: 771, maxVersion: 771, ciphers: 'AES128-SHA' },
    });
    const allowed = parseAllowedTarget(`https://localhost:${pair.port}/`);
    const forced = await J1.run(
      mockAuditContext(async () => {
        throw new Error('J1 must not call ctx.request');
      }, { allowed, resolver: to02 }),
    );
    expect(forced.status).toBe('TEMUAN');
    const forcedNote = forced.evidence[0]?.response?.note ?? '';
    expect(forcedNote).toContain('protocol=TLSv1.2');
    expect(forcedNote).toContain('cipher=AES128-SHA');

    const fallback = await J1.run(
      mockAuditContext(async () => {
        throw new Error('J1 must not call ctx.request');
      }, { allowed }),
    );
    expect(fallback.status).toBe('BERSIH');
    const fallbackNote = fallback.evidence[0]?.response?.note ?? '';
    expect(fallbackNote).toContain('protocol=TLSv1.3');
    expect(fallbackNote).toContain('cipher=TLS_');
  });

  test('J1 reports real negotiated values for TLS 1.1, 1.2 ECDHE, and TLS 1.3', async () => {
    const tls11 = Bun.serve({
      hostname: '127.0.0.1',
      port: 0,
      tls: { key: Bun.file(KEY), cert: Bun.file(CERT), minVersion: 770, maxVersion: 770 },
      fetch: () => new Response('ok'),
    });
    const tls12 = Bun.serve({
      hostname: '127.0.0.1',
      port: 0,
      tls: { key: Bun.file(KEY), cert: Bun.file(CERT), minVersion: 771, maxVersion: 771 },
      fetch: () => new Response('ok'),
    });
    const hardened = Bun.serve({
      hostname: '127.0.0.1',
      port: 0,
      tls: { key: Bun.file(KEY), cert: Bun.file(CERT) },
      fetch: () => new Response('ok'),
    });
    try {
      const runJ1 = (port: number) => {
        const allowed = parseAllowedTarget(`https://localhost:${port}/`);
        return J1.run(
          mockAuditContext(async () => {
            throw new Error('J1 must not call ctx.request');
          }, { allowed }),
        );
      };
      const r11 = await runJ1(tls11.port as number);
      expect(r11.status).toBe('TEMUAN');
      expect(r11.evidence[0]?.response?.note ?? '').toContain('protocol=TLSv1.1');
      const r12 = await runJ1(tls12.port as number);
      expect(r12.status).toBe('BERSIH');
      const note12 = r12.evidence[0]?.response?.note ?? '';
      expect(note12).toContain('protocol=TLSv1.2');
      expect(note12).toContain('cipher=ECDHE');
      expect(note12).toContain('forwardSecrecy=yes');
      const r13 = await runJ1(hardened.port as number);
      expect(r13.status).toBe('BERSIH');
      const note13 = r13.evidence[0]?.response?.note ?? '';
      expect(note13).toContain('protocol=TLSv1.3');
      expect(note13).toContain('forwardSecrecy=yes');
    } finally {
      tls11.stop(true);
      tls12.stop(true);
      hardened.stop(true);
    }
  });

  test('J1 fails cleanly against a plaintext server behind an https URL', async () => {
    const plain = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: () => new Response('plain') });
    try {
      const allowed = parseAllowedTarget(`https://localhost:${plain.port}/`);
      const result = await J1.run(
        mockAuditContext(async () => {
          throw new Error('J1 must not call ctx.request');
        }, { allowed }),
      );
      expect(result.status).toBe('TIDAK BISA DIUJI');
      expect(result.detail).toContain('TLS handshake failed');
    } finally {
      plain.stop(true);
    }
  });
});

describe('redirect and URL boundaries', () => {
  test('same-origin redirect inside SCOPE is followed; out-of-scope redirect is observed and not followed', async () => {
    const pair = startPair({
      handler: (req, url) => {
        if (url.pathname === '/redir-inside') return new Response(null, { status: 302, headers: { Location: '/inside' } });
        if (url.pathname === '/inside') return new Response('INSIDE');
        if (url.pathname === '/redir-outside') {
          return new Response(null, { status: 302, headers: { Location: `http://127.0.0.1:${pairRef.port}/secret` } });
        }
        if (url.pathname === '/secret') return new Response('SECRET-SHOULD-NOT-BE-READ');
        return new Response('other');
      },
    });
    pairRef = pair;
    const allowed = parseAllowedTarget(`http://localhost:${pair.port}/`);
    const inside = await sendPinnedRequest({
      allowed,
      url: `${allowed.rawUrl}redir-inside`,
      method: 'GET',
      timeoutMs: 3000,
      maxBytes: 4096,
      follow: true,
    });
    expect(inside.status).toBe(200);
    expect(inside.body.toString('utf8')).toBe('INSIDE');
    expect(inside.redirects.length).toBe(1);
    expect(inside.redirects[0].allowed).toBe(true);

    const outside = await sendPinnedRequest({
      allowed,
      url: `${allowed.rawUrl}redir-outside`,
      method: 'GET',
      timeoutMs: 3000,
      maxBytes: 4096,
      follow: true,
    });
    expect(outside.status).toBe(302);
    expect(outside.redirects.length).toBe(1);
    expect(outside.redirects[0].allowed).toBe(false);
    expect(pair.hits.some((hit) => hit.includes('/secret'))).toBe(false);
  });

  test('URL validation rejects other host, port, scheme, base path escape, credentials, and encoded traversal', () => {
    const allowed = parseAllowedTarget('https://app.example.test:8443/base/');
    expect(allowed.rawUrl).toBe('https://app.example.test:8443/base');
    expect(validateUrlAgainstTarget(allowed, 'https://app.example.test:8443/base/next').pathname).toBe('/base/next');
    for (const candidate of [
      'https://other.example.test:8443/base/next',
      'http://app.example.test:8443/base/next',
      'https://app.example.test:9443/base/next',
      'https://app.example.test:8443/other',
      'https://app.example.test:8443/base/../admin',
      'https://app.example.test:8443/base/%2e%2e/admin',
      'https://user:pass@app.example.test:8443/base/next',
    ]) {
      expect(() => validateUrlAgainstTarget(allowed, candidate)).toThrow(ScopeError);
    }
  });
});

let pairRef: Pair = { port: 0, hits: [], stop: () => undefined };
