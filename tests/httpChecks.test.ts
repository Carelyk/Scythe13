import { describe, expect, test } from 'bun:test';
import type { AuditContext, AuditRequestResult, ObservedResponse } from '../src/auditContext';
import { modulesA } from '../src/checks/catA';
import { modulesC } from '../src/checks/catC';
import { modulesG } from '../src/checks/catG';
import { modulesJ } from '../src/checks/catJ';
import { modulesK } from '../src/checks/catK';
import { modulesL } from '../src/checks/catL';
import { parseAllowedTarget } from '../src/guard';
import { redactEvidenceDeep } from '../src/redact';
import type { CheckModule } from '../src/registry';
import type { DependencyBaseline } from '../src/types';
import { mockAuditContext, mockAuditResponse } from './helpers';

const LOCAL_ALLOWED = parseAllowedTarget('http://localhost:8080/');
const C1 = modulesC.find((mod) => mod.id === 'C1') as CheckModule;
const C2 = modulesC.find((mod) => mod.id === 'C2') as CheckModule;
const G1 = modulesG.find((mod) => mod.id === 'G1') as CheckModule;
const G2 = modulesG.find((mod) => mod.id === 'G2') as CheckModule;
const G5 = modulesG.find((mod) => mod.id === 'G5') as CheckModule;
const G6 = modulesG.find((mod) => mod.id === 'G6') as CheckModule;
const A3 = modulesA.find((mod) => mod.id === 'A3') as CheckModule;
const J3 = modulesJ.find((mod) => mod.id === 'J3') as CheckModule;
const J4 = modulesJ.find((mod) => mod.id === 'J4') as CheckModule;
const K4 = modulesK.find((mod) => mod.id === 'K4') as CheckModule;
const K5 = modulesK.find((mod) => mod.id === 'K5') as CheckModule;
const L5 = modulesL.find((mod) => mod.id === 'L5') as CheckModule;

function response(status: number, body = '', extra: { headers?: Record<string, string>; ms?: number } = {}, url = 'http://localhost:8080/api/login'): AuditRequestResult {
  return mockAuditResponse({ status, body, headers: extra.headers, ms: extra.ms }, url);
}

function observation(input: {
  url?: string;
  body: string;
  status?: number;
  method?: string;
  headers?: Record<string, string>;
}): ObservedResponse {
  return {
    url: input.url ?? 'http://localhost:8080/api/users',
    method: input.method ?? 'GET',
    status: input.status ?? 200,
    headerEntries: Object.entries(input.headers ?? { 'content-type': 'application/json' }).map(([key, value]) => [key.toLowerCase(), value]),
    bodyText: input.body,
    checkId: 'G6',
  };
}

describe('C1 login burst rate limit module', () => {
  test('prerequisite requires target, account, login endpoint, and explicit burst approval', () => {
    expect(C1.prasyarat(mockAuditContext(async () => response(401), { allowed: LOCAL_ALLOWED }))).toBe(true);
    expect(C1.prasyarat(mockAuditContext(async () => response(401), { allowed: LOCAL_ALLOWED, account: undefined }))).toBe(false);
    const noBurst = mockAuditContext(async () => response(401), { allowed: LOCAL_ALLOWED });
    noBurst.job.scope.allowLoginBurst = false;
    expect(C1.prasyarat(noBurst)).toBe(false);
    const noEndpoint = mockAuditContext(async () => response(401), { allowed: LOCAL_ALLOWED });
    noEndpoint.job.scope.loginEndpoint = '';
    expect(C1.prasyarat(noEndpoint)).toBe(false);
  });

  test('stops immediately at the first 429, Retry-After, or lockout message', async () => {
    const calls: Parameters<AuditContext['request']>[0][] = [];
    const limited = await C1.run(
      mockAuditContext(async (options) => {
        calls.push(options);
        return response(calls.length >= 3 ? 429 : 401, 'invalid credentials');
      }, { allowed: LOCAL_ALLOWED }),
    );
    expect(limited.status).toBe('BERSIH');
    expect(limited.detail).toContain('attempt 3');
    expect(calls.length).toBe(3);
    expect(calls.every((call) => call.method === 'POST' && call.loginAttempt === 'C1' && call.checkId === 'C1' && call.path === '/api/login')).toBe(true);

    let retryCalls = 0;
    const retryAfter = await C1.run(
      mockAuditContext(async () => {
        retryCalls += 1;
        return response(200, 'ok', { headers: { 'Retry-After': '30' } });
      }, { allowed: LOCAL_ALLOWED }),
    );
    expect(retryAfter.status).toBe('BERSIH');
    expect(retryCalls).toBe(1);

    let lockoutCalls = 0;
    const lockout = await C1.run(
      mockAuditContext(async () => {
        lockoutCalls += 1;
        return response(401, 'Account is locked after too many attempts');
      }, { allowed: LOCAL_ALLOWED }),
    );
    expect(lockout.status).toBe('BERSIH');
    expect(lockoutCalls).toBe(1);
  });

  test('two consecutive 5xx responses stop the burst as TIDAK BISA DIUJI', async () => {
    let calls = 0;
    const result = await C1.run(
      mockAuditContext(async () => {
        calls += 1;
        return response(503, 'service unavailable');
      }, { allowed: LOCAL_ALLOWED }),
    );
    expect(result.status).toBe('TIDAK BISA DIUJI');
    expect(result.detail).toContain('consecutive 5xx');
    expect(calls).toBe(2);
  });

  test('30 failed logins with no limiting produce TEMUAN with bounded attempts and no password storage', async () => {
    const calls: Parameters<AuditContext['request']>[0][] = [];
    const result = await C1.run(
      mockAuditContext(async (options) => {
        calls.push(options);
        return response(401, 'invalid credentials');
      }, { allowed: LOCAL_ALLOWED }),
    );
    expect(result.status).toBe('TEMUAN');
    expect(result.detail).toContain('30 consecutive failed logins');
    expect(calls.length).toBe(30);
    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain('Lab-Test-Password-1!');
    expect(serialized).not.toContain('WrongProbePass!1');
  });

  test('request errors return TIDAK BISA DIUJI without throwing', async () => {
    const result = await C1.run(
      mockAuditContext(async () => {
        throw new Error('network down');
      }, { allowed: LOCAL_ALLOWED }),
    );
    expect(result.status).toBe('TIDAK BISA DIUJI');
    expect(result.detail).toContain('network down');
  });
});

describe('C2 account enumeration module', () => {
  test('consistent response status/message/timing is BERSIH across 3 rounds', async () => {
    const calls: Parameters<AuditContext['request']>[0][] = [];
    const result = await C2.run(
      mockAuditContext(async (options) => {
        calls.push(options);
        return response(401, 'invalid credentials', { ms: 100 });
      }, { allowed: LOCAL_ALLOWED }),
    );
    expect(result.status).toBe('BERSIH');
    expect(calls.length).toBe(6);
    expect(calls.every((call) => call.method === 'POST' && call.loginAttempt === 'C2' && call.checkId === 'C2' && call.path === '/api/login')).toBe(true);
    const bodies = calls.map((call) => String(call.body));
    expect(bodies.some((body) => body.includes('pentest-nonexistent-'))).toBe(true);
    expect(bodies.some((body) => body.includes('lab-tester@example.invalid'))).toBe(true);
  });

  test('consistent status/message differences produce TEMUAN', async () => {
    const result = await C2.run(
      mockAuditContext(async (options) => {
        const unknown = String(options.body).includes('nonexistent');
        return response(unknown ? 404 : 401, unknown ? 'user not found' : 'wrong password', { ms: 50 });
      }, { allowed: LOCAL_ALLOWED }),
    );
    expect(result.status).toBe('TEMUAN');
    expect(result.detail).toContain('status code');
    expect(result.detail).toContain('error message');
    expect(result.detail).not.toContain('response time');
  });

  test('consistent timing difference above 200 ms produces TEMUAN', async () => {
    const result = await C2.run(
      mockAuditContext(async (options) => {
        const unknown = String(options.body).includes('nonexistent');
        return response(401, 'invalid credentials', { ms: unknown ? 320 : 20 });
      }, { allowed: LOCAL_ALLOWED }),
    );
    expect(result.status).toBe('TEMUAN');
    expect(result.detail).toContain('response time (>200 ms)');
  });

  test('request failure returns TIDAK BISA DIUJI', async () => {
    const result = await C2.run(
      mockAuditContext(async () => {
        throw new Error('timeout');
      }, { allowed: LOCAL_ALLOWED }),
    );
    expect(result.status).toBe('TIDAK BISA DIUJI');
    expect(result.detail).toContain('timeout');
  });
});

describe('G1 shared API rate limit module', () => {
  test('10 unthrottled GET /api requests produce TEMUAN', async () => {
    const calls: Parameters<AuditContext['request']>[0][] = [];
    const result = await G1.run(
      mockAuditContext(async (options) => {
        calls.push(options);
        return response(200, '{"status":"ok"}');
      }, { allowed: LOCAL_ALLOWED }),
    );
    expect(result.status).toBe('TEMUAN');
    expect(result.detail).toContain('10 rapid GET requests');
    expect(calls.length).toBe(10);
    expect(calls.every((call) => call.method === 'GET' && call.path === '/api' && call.checkId === 'G1' && call.follow === false)).toBe(true);
  });

  test('429 or Retry-After stops probing as BERSIH', async () => {
    let calls = 0;
    const throttled = await G1.run(
      mockAuditContext(async () => {
        calls += 1;
        return response(calls >= 4 ? 429 : 200, 'ok');
      }, { allowed: LOCAL_ALLOWED }),
    );
    expect(throttled.status).toBe('BERSIH');
    expect(throttled.detail).toContain('request 4');
    expect(calls).toBe(4);

    let retryCalls = 0;
    const retryAfter = await G1.run(
      mockAuditContext(async () => {
        retryCalls += 1;
        return response(200, 'ok', { headers: { 'retry-after': '10' } });
      }, { allowed: LOCAL_ALLOWED }),
    );
    expect(retryAfter.status).toBe('BERSIH');
    expect(retryCalls).toBe(1);
  });

  test('request failure returns TIDAK BISA DIUJI', async () => {
    let calls = 0;
    const result = await G1.run(
      mockAuditContext(async () => {
        calls += 1;
        if (calls === 3) throw new Error('connection reset');
        return response(200, 'ok');
      }, { allowed: LOCAL_ALLOWED }),
    );
    expect(result.status).toBe('TIDAK BISA DIUJI');
    expect(result.detail).toContain('request 3');
    expect(result.detail).toContain('connection reset');
  });
});

describe('G2 excessive data exposure module', () => {
  const cleanRequest = async () => response(401, '{"error":"auth"}', { headers: { 'content-type': 'application/json' } });

  test('sensitive JSON field names produce TEMUAN and values are omitted from evidence', async () => {
    const ctx = mockAuditContext(cleanRequest, {
      allowed: LOCAL_ALLOWED,
      paths: { api: ['/api/users'] },
    });
    ctx.observations.push(
      observation({
        body: JSON.stringify({ users: [{ password_hash: 'SUPER_SECRET_HASH_VALUE', api_key: 'RAW_KEY_VALUE' }] }),
      }),
    );
    const result = await G2.run(ctx);
    expect(result.status).toBe('TEMUAN');
    expect(result.detail).toContain('password_hash');
    expect(result.detail).toContain('api_key');
    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain('SUPER_SECRET_HASH_VALUE');
    expect(serialized).not.toContain('RAW_KEY_VALUE');
  });

  test('JSON without sensitive field names is BERSIH', async () => {
    const ctx = mockAuditContext(cleanRequest, {
      allowed: LOCAL_ALLOWED,
      paths: { api: ['/api/users'] },
    });
    ctx.observations.push(observation({ body: JSON.stringify({ users: [{ id: 1, name: 'synthetic' }] }) }));
    const result = await G2.run(ctx);
    expect(result.status).toBe('BERSIH');
  });

  test('no JSON observation returns TIDAK BISA DIUJI', async () => {
    const ctx = mockAuditContext(cleanRequest, {
      allowed: LOCAL_ALLOWED,
      paths: { api: ['/api/users'] },
    });
    const result = await G2.run(ctx);
    expect(result.status).toBe('TIDAK BISA DIUJI');
    expect(result.detail).toContain('No JSON response');
  });
});

describe('G5 and G6 API modules', () => {
  test('G5 returns TEMUAN only when introspection returns __schema', async () => {
    const calls: Parameters<AuditContext['request']>[0][] = [];
    const exposed = await G5.run(
      mockAuditContext(async (options) => {
        calls.push(options);
        return response(200, JSON.stringify({ data: { __schema: { types: [] } } }));
      }, { allowed: LOCAL_ALLOWED }),
    );
    expect(exposed.status).toBe('TEMUAN');
    expect(exposed.detail).toContain('__schema');
    expect(calls[0].method).toBe('GET');
    expect(calls[0].path.startsWith('/graphql?query=')).toBe(true);

    const disabled = await G5.run(
      mockAuditContext(async () => response(400, JSON.stringify({ errors: [{ message: 'introspection disabled' }] })), { allowed: LOCAL_ALLOWED }),
    );
    expect(disabled.status).toBe('BERSIH');

    const nonJson = await G5.run(
      mockAuditContext(async () => response(200, '<html>Not found</html>'), { allowed: LOCAL_ALLOWED }),
    );
    expect(nonJson.status).toBe('TIDAK BISA DIUJI');

    const failure = await G5.run(
      mockAuditContext(async () => {
        throw new Error('probe failed');
      }, { allowed: LOCAL_ALLOWED }),
    );
    expect(failure.status).toBe('TIDAK BISA DIUJI');
  });

  test('G6 detects readable unauthenticated API data and accepts rejected or login responses', async () => {
    const paths = { api: ['/api/users', '/api/public/users'] };
    let index = 0;
    const exposed = await G6.run(
      mockAuditContext(async () => {
        index += 1;
        return response(200, JSON.stringify({ data: [{ id: index }] }), { headers: { 'content-type': 'application/json' } });
      }, { allowed: LOCAL_ALLOWED, paths }),
    );
    expect(exposed.status).toBe('TEMUAN');
    expect(exposed.detail).toContain('/api/users');
    expect(exposed.evidence.length).toBe(2);

    const rejected = await G6.run(
      mockAuditContext(async () => response(401, JSON.stringify({ error: 'authentication required' }), { headers: { 'content-type': 'application/json' } }), {
        allowed: LOCAL_ALLOWED,
        paths,
      }),
    );
    expect(rejected.status).toBe('BERSIH');

    const loginPage = await G6.run(
      mockAuditContext(async () => response(200, '<html><body><form><input type="password" name="password"></form></body></html>'), {
        allowed: LOCAL_ALLOWED,
        paths,
      }),
    );
    expect(loginPage.status).toBe('BERSIH');

    const failure = await G6.run(
      mockAuditContext(async () => {
        throw new Error('api probe failed');
      }, { allowed: LOCAL_ALLOWED, paths }),
    );
    expect(failure.status).toBe('TIDAK BISA DIUJI');
  });
});

describe('A3 sensitive file module', () => {
  test('stores only status, size, and signature name, never response body content', async () => {
    const ctx = mockAuditContext(
      async (options) => {
        if (options.path === '/.git/HEAD') {
          return response(200, 'ref: refs/heads/main\n', {}, 'http://localhost:8080/.git/HEAD');
        }
        return response(200, 'API_KEY=SUPER_SECRET_ENV_VALUE\n', {}, 'http://localhost:8080/.env');
      },
      { allowed: LOCAL_ALLOWED, paths: { file_sensitif: ['/.git/HEAD', '/.env'] } },
    );
    const result = await A3.run(ctx);
    expect(result.status).toBe('TEMUAN');
    expect(result.detail).toContain('/.git/HEAD (git-ref)');
    expect(result.detail).toContain('/.env (env-assignment)');
    expect(result.evidence.length).toBe(2);
    for (const item of result.evidence) {
      expect(item.response?.bodyExcerpt).toBeUndefined();
      expect(item.response?.note).toContain('bytes=');
      expect(item.response?.signature).toBeDefined();
    }
    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain('refs/heads/main');
    expect(serialized).not.toContain('SUPER_SECRET_ENV_VALUE');
  });

  test('404-only sensitive paths are BERSIH and request failure is TIDAK BISA DIUJI', async () => {
    const clean = await A3.run(
      mockAuditContext(async () => response(404, 'Not Found'), {
        allowed: LOCAL_ALLOWED,
        paths: { file_sensitif: ['/.env'] },
      }),
    );
    expect(clean.status).toBe('BERSIH');

    const failed = await A3.run(
      mockAuditContext(async () => {
        throw new Error('probe failed');
      }, { allowed: LOCAL_ALLOWED, paths: { file_sensitif: ['/.env'] } }),
    );
    expect(failed.status).toBe('TIDAK BISA DIUJI');
  });
});

describe('J3 and J4 data-in-transit modules', () => {
  test('J3 detects sensitive patterns and masks every raw value in evidence', async () => {
    const ctx = mockAuditContext(async () => response(200, '{}'), { allowed: LOCAL_ALLOWED });
    ctx.observations.push(
      observation({
        body: JSON.stringify({
          nik: '3201010101010001',
          card: '4111 1111 1111 1111',
          email: 'synthetic.person@example.invalid',
          phone: '081234567890',
          location: '-6.2088, 106.8456',
        }),
      }),
    );
    const result = await J3.run(ctx);
    expect(result.status).toBe('TEMUAN');
    expect(result.detail).toContain('NIK');
    expect(result.detail).toContain('card number');
    expect(result.detail).toContain('email address');
    expect(result.detail).toContain('Indonesian phone number');
    expect(result.detail).toContain('coordinate pair');
    const serialized = JSON.stringify(result);
    for (const raw of ['3201010101010001', '4111 1111 1111 1111', 'synthetic.person@example.invalid', '081234567890', '-6.2088, 106.8456']) {
      expect(serialized).not.toContain(raw);
    }
  });

  test('J3 is BERSIH for clean observations and TIDAK BISA DIUJI when nothing was observed', async () => {
    const cleanCtx = mockAuditContext(async () => response(200, ''), { allowed: LOCAL_ALLOWED });
    cleanCtx.observations.push(observation({ body: 'No personal data in this synthetic response.' }));
    expect((await J3.run(cleanCtx)).status).toBe('BERSIH');

    const emptyCtx = mockAuditContext(async () => response(200, ''), { allowed: LOCAL_ALLOWED });
    expect((await J3.run(emptyCtx)).status).toBe('TIDAK BISA DIUJI');
  });

  test('J4 detects token query parameters and URLs in observations, and artifact redaction hides raw tokens', async () => {
    const logCtx = mockAuditContext(async () => response(200, ''), { allowed: LOCAL_ALLOWED });
    logCtx.job.logs.push({
      time: new Date().toISOString(),
      method: 'GET',
      url: 'http://localhost:8080/page?token=raw-token-ABC123',
      checkId: 'A2',
      kind: 'http',
    });
    const logged = await J4.run(logCtx);
    expect(logged.status).toBe('TEMUAN');
    expect(logged.detail).toContain('token parameter');
    const safe = JSON.stringify(redactEvidenceDeep(logged, []));
    expect(safe).not.toContain('raw-token-ABC123');

    const obsCtx = mockAuditContext(async () => response(200, ''), { allowed: LOCAL_ALLOWED });
    obsCtx.observations.push(observation({ body: '<a href="/reset?session=raw-session-XYZ">reset</a>' }));
    const observed = await J4.run(obsCtx);
    expect(observed.status).toBe('TEMUAN');
    expect(observed.detail).toContain('session parameter');
    expect(JSON.stringify(redactEvidenceDeep(observed, []))).not.toContain('raw-session-XYZ');
  });

  test('J4 is BERSIH with clean traffic and TIDAK BISA DIUJI with no observations', async () => {
    const cleanCtx = mockAuditContext(async () => response(200, ''), { allowed: LOCAL_ALLOWED });
    cleanCtx.job.logs.push({
      time: new Date().toISOString(),
      method: 'GET',
      url: 'http://localhost:8080/api/health?page=2',
      checkId: 'A2',
      kind: 'http',
    });
    cleanCtx.observations.push(observation({ body: 'plain response without links' }));
    expect((await J4.run(cleanCtx)).status).toBe('BERSIH');

    const emptyCtx = mockAuditContext(async () => response(200, ''), { allowed: LOCAL_ALLOWED });
    expect((await J4.run(emptyCtx)).status).toBe('TIDAK BISA DIUJI');
  });
});

describe('K4 and K5 client-side modules', () => {
  function bundleRequest(options: { html: string; bundle?: string; bundleStatus?: number; mapBody?: string }): (request: Parameters<AuditContext['request']>[0]) => Promise<AuditRequestResult> {
    return async (request) => {
      if (request.path === '/') return response(200, options.html, {}, 'http://localhost:8080/');
      if (request.path === '/app.js') return response(options.bundleStatus ?? 200, options.bundle ?? '', {}, 'http://localhost:8080/app.js');
      if (request.path === '/app.js.map') return response(options.mapBody ? 200 : 404, options.mapBody ?? 'Not Found', {}, 'http://localhost:8080/app.js.map');
      return response(404, 'Not Found', {}, `http://localhost:8080${request.path}`);
    };
  }

  const baseline: DependencyBaseline = { library: { jquery: '3.7.1' } };

  test('K4 compares detected library versions only with the local baseline', async () => {
    const outdated = await K4.run(
      mockAuditContext(bundleRequest({ html: '<script src="/app.js"></script>', bundle: '/*! jQuery v3.6.0 */' }), {
        allowed: LOCAL_ALLOWED,
        baseline,
      }),
    );
    expect(outdated.status).toBe('TEMUAN');
    expect(outdated.detail).toContain('jquery 3.6.0 < baseline 3.7.1');
    const note = outdated.evidence.map((item) => item.response?.note ?? '').join(' ');
    expect(note).toContain('library=jquery; detected=3.6.0; baseline=3.7.1; status=outdated');

    const current = await K4.run(
      mockAuditContext(bundleRequest({ html: '<script src="/app.js"></script>', bundle: '/*! jQuery v3.7.1 */' }), {
        allowed: LOCAL_ALLOWED,
        baseline,
      }),
    );
    expect(current.status).toBe('BERSIH');
  });

  test('K4 is TIDAK BISA DIUJI, never BERSIH, when markers or bundles are unavailable', async () => {
    const noMarker = await K4.run(
      mockAuditContext(bundleRequest({ html: '<script src="/app.js"></script>', bundle: "console.log('app');" }), {
        allowed: LOCAL_ALLOWED,
        baseline,
      }),
    );
    expect(noMarker.status).toBe('TIDAK BISA DIUJI');
    expect(noMarker.detail).toContain('not marked BERSIH');

    const noBundle = await K4.run(
      mockAuditContext(bundleRequest({ html: '<p>no scripts here</p>' }), { allowed: LOCAL_ALLOWED, baseline }),
    );
    expect(noBundle.status).toBe('TIDAK BISA DIUJI');

    const baseFailed = await K4.run(
      mockAuditContext(async () => {
        throw new Error('base unreachable');
      }, { allowed: LOCAL_ALLOWED, baseline }),
    );
    expect(baseFailed.status).toBe('TIDAK BISA DIUJI');
    expect(baseFailed.detail).toContain('base unreachable');
  });

  test('K5 inspects external script attributes without fetching them', async () => {
    const requests: string[] = [];
    const recordRequest = (html: string) => async (request: Parameters<AuditContext['request']>[0]) => {
      requests.push(request.path);
      return response(200, html, {}, 'http://localhost:8080/');
    };

    const unprotected = await K5.run(
      mockAuditContext(recordRequest('<script src="https://cdn.example.invalid/legacy.js"></script>'), { allowed: LOCAL_ALLOWED }),
    );
    expect(unprotected.status).toBe('TEMUAN');
    expect(unprotected.detail).toContain('missing integrity and crossorigin');
    expect(requests).toEqual(['/']);

    const partial = await K5.run(
      mockAuditContext(recordRequest('<script src="https://cdn.example.invalid/legacy.js" integrity="sha384-abc"></script>'), { allowed: LOCAL_ALLOWED }),
    );
    expect(partial.status).toBe('TEMUAN');
    expect(partial.detail).toContain('missing crossorigin');
    expect(partial.detail).not.toContain('missing integrity');

    const protectedScript = await K5.run(
      mockAuditContext(
        recordRequest('<script src="https://cdn.example.invalid/legacy.js" integrity="sha384-abc" crossorigin="anonymous"></script>'),
        { allowed: LOCAL_ALLOWED },
      ),
    );
    expect(protectedScript.status).toBe('BERSIH');

    const sameOriginOnly = await K5.run(
      mockAuditContext(recordRequest('<script src="/app.js"></script>'), { allowed: LOCAL_ALLOWED }),
    );
    expect(sameOriginOnly.status).toBe('BERSIH');
    expect(sameOriginOnly.detail).toContain('No external script tags');

    const failed = await K5.run(
      mockAuditContext(async () => {
        throw new Error('base failed');
      }, { allowed: LOCAL_ALLOWED }),
    );
    expect(failed.status).toBe('TIDAK BISA DIUJI');
  });
});

describe('L5 legacy endpoint module', () => {
  test('flags real content, accepts generic 404, and reports probe failures', async () => {
    const paths = { endpoint_lama: ['/old'] };
    const exposed = await L5.run(
      mockAuditContext(async () => response(200, '<html>Old dashboard</html>'), { allowed: LOCAL_ALLOWED, paths }),
    );
    expect(exposed.status).toBe('TEMUAN');
    expect(exposed.detail).toContain('/old');

    const clean = await L5.run(
      mockAuditContext(async () => response(404, 'Not Found'), { allowed: LOCAL_ALLOWED, paths }),
    );
    expect(clean.status).toBe('BERSIH');

    const genericOk = await L5.run(
      mockAuditContext(async () => response(200, 'Not Found'), { allowed: LOCAL_ALLOWED, paths }),
    );
    expect(genericOk.status).toBe('BERSIH');

    const failed = await L5.run(
      mockAuditContext(async () => {
        throw new Error('legacy probe failed');
      }, { allowed: LOCAL_ALLOWED, paths }),
    );
    expect(failed.status).toBe('TIDAK BISA DIUJI');
  });
});
