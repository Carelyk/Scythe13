import crypto from 'node:crypto';
import fs from 'node:fs';
import { loadCatalog } from './catalog';
import { buildCategorySummaries, buildCoverage, buildFindings, canFillJ2 } from './coverage';
import type { ResolveFn } from './guard';
import { AccountVaultError, JobManager, JobNotFoundError, JobStateError } from './jobManager';
import {
  generateOwnershipToken,
  lookupOwnership,
  normalizeDomain,
  OwnershipError,
  ownershipInstructions,
  verifyOwnership,
  type OwnershipMethod,
} from './ownership';
import { normalizeReportLang, renderMarkdown } from './report';
import { ScopeError } from './guard';
import { ScheduleError } from './schedule';
import { APP_VERSION } from './version';
import type { Catalog, Job, ScopeInput } from './types';

const PUBLIC_DIR = `${import.meta.dir}/../public`;
const MAX_API_BODY_BYTES = 64 * 1024;
export const DEFAULT_APP_PORT = 3002;

export interface AppOptions {
  port?: number;
  token?: string;
  catalog?: Catalog;
  resolver?: ResolveFn;
  /** Optional override for the persisted schedule registry file. */
  scheduleStoreFile?: string;
}

export interface AppHandle {
  server: ReturnType<typeof Bun.serve>;
  port: number;
  token: string;
  url: string;
  manager: JobManager;
}

function securityHeaders(contentType: string): Record<string, string> {
  return {
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy':
      "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

function textResponse(body: string, status: number, contentType: string): Response {
  return new Response(body, {
    status,
    headers: {
      'Content-Type': contentType,
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

function tokenMatches(provided: string | null, expected: string): boolean {
  if (!provided) return false;
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function allowedHost(req: Request, port: number): string | null {
  const host = (req.headers.get('host') || '').trim().toLowerCase();
  if (host === `127.0.0.1:${port}` || host === `localhost:${port}`) return host;
  return null;
}

async function readJsonBody(req: Request): Promise<{ value?: Record<string, unknown>; error?: string; status?: number }> {
  const contentType = (req.headers.get('content-type') || '').toLowerCase();
  if (!contentType.startsWith('application/json')) {
    return { error: 'Content-Type must be application/json', status: 415 };
  }
  const declared = Number(req.headers.get('content-length') || '0');
  if (Number.isFinite(declared) && declared > MAX_API_BODY_BYTES) {
    return { error: 'Request body is too large', status: 413 };
  }
  let raw: string;
  try {
    raw = await req.text();
  } catch {
    return { error: 'Could not read request body', status: 400 };
  }
  if (Buffer.byteLength(raw, 'utf8') > MAX_API_BODY_BYTES) {
    return { error: 'Request body is too large', status: 413 };
  }
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { error: 'Request body must be a JSON object', status: 400 };
    }
    return { value: parsed as Record<string, unknown> };
  } catch {
    return { error: 'Request body is not valid JSON', status: 400 };
  }
}

function publicJobPayload(manager: JobManager, job: Job) {
  const coverage = buildCoverage(job, manager.catalog);
  const findings = buildFindings(job, manager.catalog, manager.guidance);
  return {
    job,
    coverage,
    categories: buildCategorySummaries(coverage, manager.catalog),
    findings,
    canFillJ2: canFillJ2(job),
    running: manager.isRunning(job.id),
    catalogVersion: manager.catalog.versi,
    catalogSha256: manager.catalogSha256,
    checks: manager.catalog.checks,
    guidance: manager.guidance.checks,
  };
}

export function createAppServer(options: AppOptions = {}): AppHandle {
  const catalog = options.catalog ?? loadCatalog();
  const manager = new JobManager(catalog, {
    resolver: options.resolver,
    ...(options.scheduleStoreFile ? { scheduleStoreFile: options.scheduleStoreFile } : {}),
  });
  const token = options.token ?? crypto.randomBytes(32).toString('hex');
  const requestedPort = options.port ?? DEFAULT_APP_PORT;
  const publicFiles = new Map<string, { body: Buffer; type: string }>();
  for (const [route, file, type] of [
    ['/app.js', 'app.js', 'text/javascript; charset=utf-8'],
    ['/boot.js', 'boot.js', 'text/javascript; charset=utf-8'],
    ['/theme.js', 'theme.js', 'text/javascript; charset=utf-8'],
    ['/i18n.js', 'i18n.js', 'text/javascript; charset=utf-8'],
    ['/style.css', 'style.css', 'text/css; charset=utf-8'],
    ['/favicon.svg', 'favicon.svg', 'image/svg+xml'],
    ['/favicon.ico', 'favicon.ico', 'image/x-icon'],
  ] as const) {
    publicFiles.set(route, { body: fs.readFileSync(`${PUBLIC_DIR}/${file}`), type });
  }
  const indexTemplate = fs.readFileSync(`${PUBLIC_DIR}/index.html`, 'utf8');
  let port = requestedPort;

  const server = Bun.serve({
    hostname: '127.0.0.1',
    port: requestedPort,
    async fetch(req) {
      const host = allowedHost(req, port);
      if (!host) {
        return textResponse('Forbidden host\n', 403, 'text/plain; charset=utf-8');
      }
      const expectedOrigin = `http://${host}`;
      const url = new URL(req.url);
      const pathname = url.pathname;

      if (pathname.startsWith('/api/')) {
        const providedToken = req.headers.get('x-app-token');
        if (!tokenMatches(providedToken, token)) {
          return jsonResponse({ error: 'Unauthorized: missing or invalid local app token' }, 401);
        }
        const origin = req.headers.get('origin');
        if (origin !== null && origin !== expectedOrigin) {
          return jsonResponse({ error: 'Forbidden: cross-origin request rejected' }, 403);
        }
        if (req.method !== 'GET' && req.method !== 'HEAD' && origin !== expectedOrigin) {
          return jsonResponse({ error: 'Forbidden: Origin header must match the local app origin' }, 403);
        }

        try {
          if (req.method === 'GET' && pathname === '/api/health') {
            return jsonResponse({
              ok: true,
              status: 'ok',
              appVersion: APP_VERSION,
              signingKeyId: manager.signingKey?.keyId ?? null,
              signingReady: Boolean(manager.signingKey),
              trustedKeys: manager.trustedKeys(),
              catalogVersion: catalog.versi,
              totalChecks: catalog.checks.length,
              automaticChecks: Array.from(manager.registry.keys()).length,
              catalogSha256: manager.catalogSha256,
              scheduleLoadIssues: manager.getScheduleLoadIssues(),
            });
          }

          if (req.method === 'POST' && pathname === '/api/accounts/seal') {
            const parsed = await readJsonBody(req);
            if (parsed.error || !parsed.value) {
              return jsonResponse({ error: parsed.error || 'Invalid request body' }, parsed.status || 400);
            }
            const sealed = manager.sealAccount({
              username: parsed.value.username,
              password: parsed.value.password,
            });
            return jsonResponse(sealed, 201);
          }

          const accountInfoMatch = /^\/api\/accounts\/(acct-[0-9a-f]+)$/.exec(pathname);
          if (accountInfoMatch && req.method === 'GET') {
            const info = manager.getSealedAccountInfo(accountInfoMatch[1]);
            if (!info) return jsonResponse({ error: 'Sealed test account not found' }, 404);
            return jsonResponse(info);
          }

          const forgetAccountMatch = /^\/api\/accounts\/(acct-[0-9a-f]+)\/forget$/.exec(pathname);
          if (forgetAccountMatch && req.method === 'POST') {
            const forgotten = manager.forgetSealedAccount(forgetAccountMatch[1]);
            if (!forgotten) return jsonResponse({ error: 'Sealed test account not found' }, 404);
            return jsonResponse({ forgotten: true });
          }

          if (req.method === 'POST' && pathname === '/api/jobs/draft') {
            const parsed = await readJsonBody(req);
            if (parsed.error || !parsed.value) {
              return jsonResponse({ errors: [parsed.error || 'Invalid request body'] }, parsed.status || 400);
            }
            const draft = manager.createDraft(parsed.value as ScopeInput);
            if (draft.errors.length > 0 || !draft.job) {
              return jsonResponse({ errors: draft.errors }, 400);
            }
            await manager.enrichPreflight(draft.job);
            return jsonResponse({ job: draft.job, plan: draft.job.plan, errors: [] }, 201);
          }

          if (req.method === 'GET' && pathname === '/api/signing') {
            return jsonResponse({
              ready: Boolean(manager.signingKey),
              activeKeyId: manager.signingKey?.keyId ?? null,
              keys: manager.trustedKeys(),
            });
          }
          if (req.method === 'POST' && pathname === '/api/signing/create') {
            const key = manager.createSigningKey();
            return jsonResponse({ keyId: key.keyId, ready: true, keys: manager.trustedKeys() }, 201);
          }
          if (req.method === 'POST' && pathname === '/api/signing/rotate') {
            const key = manager.rotateSigningKey();
            return jsonResponse({ keyId: key.keyId, ready: true, keys: manager.trustedKeys() });
          }

          if (req.method === 'GET' && pathname === '/api/schedules') {
            return jsonResponse({ schedules: manager.listSchedules() });
          }

          if (req.method === 'POST' && pathname === '/api/schedules') {
            const parsed = await readJsonBody(req);
            if (parsed.error || !parsed.value) {
              return jsonResponse({ error: parsed.error || 'Invalid request body' }, parsed.status || 400);
            }
            const schedule = manager.createSchedule(parsed.value);
            return jsonResponse({ schedule }, 201);
          }

          if (req.method === 'POST' && pathname === '/api/schedules/tick') {
            const parsed = await readJsonBody(req);
            if (parsed.error || !parsed.value) {
              return jsonResponse({ error: parsed.error || 'Invalid request body' }, parsed.status || 400);
            }
            const rawNow = parsed.value.now;
            const now = typeof rawNow === 'string' && rawNow.trim() ? new Date(rawNow) : new Date();
            if (Number.isNaN(now.getTime())) return jsonResponse({ error: 'now must be a valid ISO date-time' }, 400);
            return jsonResponse(manager.tickSchedules(now));
          }

          const scheduleMatch = /^\/api\/schedules\/(sched-[a-z0-9-]+)$/.exec(pathname);
          if (scheduleMatch && req.method === 'GET') {
            return jsonResponse({ schedule: manager.getSchedule(scheduleMatch[1]) });
          }
          if (scheduleMatch && (req.method === 'PUT' || req.method === 'PATCH')) {
            const parsed = await readJsonBody(req);
            if (parsed.error || !parsed.value) {
              return jsonResponse({ error: parsed.error || 'Invalid request body' }, parsed.status || 400);
            }
            const schedule = manager.updateSchedule(scheduleMatch[1], parsed.value);
            return jsonResponse({ schedule });
          }
          if (scheduleMatch && req.method === 'DELETE') {
            return jsonResponse(manager.deleteSchedule(scheduleMatch[1]));
          }

          if (req.method === 'POST' && pathname === '/api/retention/purge') {
            return jsonResponse(manager.purgeExpiredAccounts());
          }

          if (req.method === 'POST' && pathname === '/api/ownership/prepare') {
            const parsed = await readJsonBody(req);
            if (parsed.error || !parsed.value) {
              return jsonResponse({ error: parsed.error || 'Invalid request body' }, parsed.status || 400);
            }
            const domain = normalizeDomain(String(parsed.value.domain || ''));
            const method = parsed.value.method === 'well_known' ? 'well_known' : parsed.value.method === 'dns_txt' ? 'dns_txt' : null;
            if (!method) return jsonResponse({ error: 'Ownership method must be dns_txt or well_known' }, 400);
            const challenge = generateOwnershipToken();
            return jsonResponse({ domain, method, token: challenge, instructions: ownershipInstructions(domain, method, challenge) });
          }

          if (req.method === 'POST' && pathname === '/api/ownership/verify') {
            const parsed = await readJsonBody(req);
            if (parsed.error || !parsed.value) {
              return jsonResponse({ error: parsed.error || 'Invalid request body' }, parsed.status || 400);
            }
            const value = parsed.value;
            const outputDir = typeof value.outputDir === 'string' ? value.outputDir.trim() : '';
            if (!outputDir) return jsonResponse({ error: 'outputDir is required' }, 400);
            const method: OwnershipMethod = value.method === 'well_known' ? 'well_known' : 'dns_txt';
            const proof = await verifyOwnership({
              outputDir,
              domain: String(value.domain || ''),
              method,
              token: String(value.token || ''),
            });
            return jsonResponse({ ownership: proof });
          }

          if (req.method === 'GET' && pathname === '/api/ownership/lookup') {
            const outputDir = url.searchParams.get('outputDir') || '';
            const domain = url.searchParams.get('domain') || '';
            try {
              normalizeDomain(domain);
            } catch (error) {
              return jsonResponse({ error: error instanceof Error ? error.message : 'Invalid domain' }, 400);
            }
            return jsonResponse({ ownership: lookupOwnership(outputDir, domain) ?? null });
          }

          // Saving a manual check: POST /api/jobs/<id>/manual/<checkId>
          const manualMatch = /^\/api\/jobs\/(job-[a-z0-9-]+)\/manual\/([A-Z]\d+)$/.exec(pathname);
          if (manualMatch && req.method === 'POST') {
            const parsed = await readJsonBody(req);
            if (parsed.error || !parsed.value) {
              return jsonResponse({ error: parsed.error || 'Invalid request body' }, parsed.status || 400);
            }
            manager.saveManual(manualMatch[1], manualMatch[2], parsed.value);
            return jsonResponse(publicJobPayload(manager, manager.getJob(manualMatch[1])));
          }

          // Mark a finding fixed: POST /api/jobs/<id>/findings/<findingId>/mark-fixed
          const fixedMatch = /^\/api\/jobs\/(job-[a-z0-9-]+)\/findings\/([A-Z]\d+-[0-9a-f]{8})\/mark-fixed$/.exec(pathname);
          if (fixedMatch && req.method === 'POST') {
            manager.markFindingFixed(fixedMatch[1], fixedMatch[2]);
            return jsonResponse(publicJobPayload(manager, manager.getJob(fixedMatch[1])));
          }

          // Purge one job's retained sealed account immediately.
          const jobPurgeMatch = /^\/api\/jobs\/(job-[a-z0-9-]+)\/retention\/purge$/.exec(pathname);
          if (jobPurgeMatch && req.method === 'POST') {
            return jsonResponse(manager.purgeJobRetention(jobPurgeMatch[1]));
          }

          // Verification package: all files needed to verify the bundle
          // without the app, the repository, or Bun.
          const packageMatch = /^\/api\/jobs\/(job-[a-z0-9-]+)\/verification-package$/.exec(pathname);
          if (packageMatch && req.method === 'GET') {
            const jobId = packageMatch[1];
            const files: Record<string, string> = {};
            for (const name of [
              'verification/README.md',
              'verification/public-key.pem',
              'verification/key-id.txt',
              'verify-manifest.mjs',
              'SHA256SUMS',
              'manifest.json',
            ]) {
              try {
                files[name] = manager.readArtifact(jobId, name).body.toString('utf8');
              } catch {
                // Public key and key id are absent for an unsigned bundle.
              }
            }
            return jsonResponse({ jobId, files });
          }

          // Artifact download: GET /api/jobs/<id>/artifacts/<file> (nested paths allowed)
          const artifactMatch = /^\/api\/jobs\/(job-[a-z0-9-]+)\/artifacts\/([A-Za-z0-9._/-]+)$/.exec(pathname);
          if (artifactMatch && req.method === 'GET') {
            const artifact = manager.readArtifact(artifactMatch[1], artifactMatch[2]);
            const type = artifact.fileName.endsWith('.md')
              ? 'text/markdown; charset=utf-8'
              : artifact.fileName.endsWith('.jsonl')
                ? 'application/x-ndjson; charset=utf-8'
                : artifact.fileName.endsWith('.mjs')
                  ? 'text/javascript; charset=utf-8'
                  : artifact.fileName.endsWith('.pem')
                    ? 'application/x-pem-file; charset=utf-8'
                    : artifact.fileName.endsWith('.txt') || artifact.fileName === 'SHA256SUMS'
                      ? 'text/plain; charset=utf-8'
                      : 'application/json; charset=utf-8';
            const downloadName = artifact.fileName;
            return new Response(artifact.body as unknown as BodyInit, {
              status: 200,
              headers: {
                'Content-Type': type,
                'Content-Disposition': `attachment; filename="${downloadName}"`,
                'Cache-Control': 'no-store',
                'X-Content-Type-Options': 'nosniff',
              },
            });
          }

          const match = /^\/api\/jobs\/(job-[a-z0-9-]+)(?:\/(approve|stop|resume|report|progress|findings|fix-prompts|retest|verify|sign))?$/.exec(pathname);
          if (!match) return jsonResponse({ error: 'API route not found' }, 404);
          const jobId = match[1];
          const action = match[2];

          if (!action && req.method === 'GET') {
            return jsonResponse(publicJobPayload(manager, manager.getJob(jobId)));
          }
          if (action === 'approve' && req.method === 'POST') {
            const job = manager.approve(jobId);
            return jsonResponse(publicJobPayload(manager, job), 202);
          }
          if (action === 'resume' && req.method === 'POST') {
            const job = manager.resume(jobId);
            return jsonResponse(publicJobPayload(manager, job), 202);
          }
          if (action === 'stop' && req.method === 'POST') {
            await manager.stop(jobId);
            return jsonResponse(publicJobPayload(manager, manager.getJob(jobId)));
          }
          if (action === 'retest' && req.method === 'POST') {
            const parsed = await readJsonBody(req);
            if (parsed.error || !parsed.value) {
              return jsonResponse({ error: parsed.error || 'Invalid request body' }, parsed.status || 400);
            }
            const job = await manager.retest(jobId, parsed.value);
            return jsonResponse(publicJobPayload(manager, job));
          }
          if (action === 'fix-prompts' && req.method === 'GET') {
            return jsonResponse({ jobId, ...manager.readFixPrompts(jobId) });
          }
          if (action === 'verify' && req.method === 'GET') {
            return jsonResponse(manager.verifyJobBundle(jobId));
          }
          if (action === 'sign' && req.method === 'POST') {
            return jsonResponse(manager.signJobBundle(jobId));
          }
          if ((action === 'report' || action === 'progress' || action === 'findings') && req.method === 'GET') {
            const job = manager.getJob(jobId);
            const mode = action === 'report' ? 'report' : 'progress';
            const lang = normalizeReportLang(url.searchParams.get('lang'));
            const markdown = renderMarkdown(job, catalog, mode, manager.guidance, lang);
            if (url.searchParams.get('download') === '1') {
              const name =
                action === 'report' ? (lang === 'en' ? 'report.en.md' : 'report.md') : 'findings.md';
              return new Response(markdown, {
                status: 200,
                headers: {
                  'Content-Type': 'text/markdown; charset=utf-8',
                  'Content-Disposition': `attachment; filename="${name}"`,
                  'Cache-Control': 'no-store',
                  'X-Content-Type-Options': 'nosniff',
                },
              });
            }
            return new Response(markdown, {
              status: 200,
              headers: {
                'Content-Type': 'text/markdown; charset=utf-8',
                'Cache-Control': 'no-store',
                'X-Content-Type-Options': 'nosniff',
              },
            });
          }
          return jsonResponse({ error: 'Method not allowed for this route' }, 405);
        } catch (error) {
          if (error instanceof JobNotFoundError) return jsonResponse({ error: error.message }, 404);
          if (error instanceof AccountVaultError) return jsonResponse({ error: error.message }, error.status);
          if (error instanceof ScheduleError) return jsonResponse({ error: error.message }, error.status);
          if (error instanceof JobStateError) {
            return jsonResponse({ error: error.message }, error.message === 'Artifact not found' ? 404 : 409);
          }
          if (error instanceof ScopeError || error instanceof OwnershipError) return jsonResponse({ error: error.message }, 400);
          return jsonResponse({ error: error instanceof Error ? error.message : 'Internal server error' }, 500);
        }
      }

      if (req.method !== 'GET' && req.method !== 'HEAD') {
        return textResponse('Method Not Allowed\n', 405, 'text/plain; charset=utf-8');
      }
      if (pathname === '/' || pathname === '/index.html') {
        const html = indexTemplate.replace(/__APP_TOKEN__/g, token);
        return new Response(req.method === 'HEAD' ? null : html, {
          status: 200,
          headers: securityHeaders('text/html; charset=utf-8'),
        });
      }
      const asset = publicFiles.get(pathname);
      if (asset) {
        return new Response(req.method === 'HEAD' ? null : (asset.body as unknown as BodyInit), {
          status: 200,
          headers: securityHeaders(asset.type),
        });
      }
      return textResponse('Not Found\n', 404, 'text/plain; charset=utf-8');
    },
  });

  port = server.port ?? requestedPort;
  return { server, port, token, url: `http://127.0.0.1:${port}`, manager };
}

if (import.meta.main) {
  const handle = createAppServer({ port: Number(process.env.PORT || DEFAULT_APP_PORT) });
  console.log(`pentest-app listening on ${handle.url}`);
  console.log('Open the URL above in a local browser. API token is injected into the page and is not printed.');
}
