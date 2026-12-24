import fs from 'node:fs';
import path from 'node:path';
import type {
  AuthorizationProof,
  Catalog,
  CatalogCheck,
  NotTestableItem,
  OwnershipProof,
  Plan,
  PlanCheck,
  PreflightItem,
  ScopeInput,
  ScopeRecord,
  TestAccountSecret,
} from './types';
import { isIP } from 'node:net';
import { isBrowserAvailable } from './browser';
import { isLoopbackAddress, parseAllowedTarget, ScopeError, type AllowedTarget } from './guard';

export const DEFAULT_MAX_REQUESTS_PER_SECOND = 2;
export const DEFAULT_MAX_REQUESTS_PER_JOB = 500;
export const HARD_MAX_REQUESTS_PER_SECOND = 10;
export const HARD_MAX_REQUESTS_PER_JOB = 2000;
export const REQUEST_TIMEOUT_MS = 5000;
export const MAX_RESPONSE_BYTES = 256 * 1024;
export const MAX_EXTRA_PATHS = 20;

export const J2_REASON = 'Password hashes are not visible from outside; only inspectable after F1 or F2 succeeds in dumping the users table.';
export const J2_NOTE = 'J2 can only be filled manually if F1 or F2 reaches a users-table dump, and its severity is decided at triage.';

export interface ValidatedScope {
  scope: ScopeRecord;
  kind: 'http' | 'folder';
  allowed?: AllowedTarget;
  plan: Plan;
}

export interface ScopeValidationResult {
  errors: string[];
  value?: ValidatedScope;
  secrets?: { account?: TestAccountSecret; jwtToken?: string };
}

export interface ScopeValidationOptions {
  ownership?: OwnershipProof;
  /** Present when the draft references an account already sealed in the session vault. */
  sealedAccount?: { id: string; label: string };
}

function text(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}

function numeric(value: unknown, fallback: number): number {
  if (value === undefined || value === null || value === '') return fallback;
  return Number(value);
}

function bool(value: unknown): boolean {
  return value === true || value === 'true' || value === 'on' || value === 1;
}

export function normalizeRelativePath(value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed.startsWith('/')) return null;
  if (/^\/\//.test(trimmed) || /[\\\0]/.test(trimmed) || trimmed.includes('://')) return null;
  let decoded: string;
  try {
    decoded = decodeURIComponent(trimmed);
  } catch {
    return null;
  }
  if (decoded.includes('..') || decoded.includes('\\') || decoded.includes('\0')) return null;
  return decoded;
}

function parseExtraPaths(value: unknown, errors: string[]): string[] {
  if (value === undefined || value === null || value === '') return [];
  const rawItems = typeof value === 'string' ? value.split(/[\n,]+/) : Array.isArray(value) ? value : null;
  if (!rawItems) {
    errors.push('extra paths must be a list of paths starting with /');
    return [];
  }
  const out: string[] = [];
  for (const item of rawItems) {
    if (typeof item !== 'string' || item.trim() === '') continue;
    const normalized = normalizeRelativePath(item);
    if (!normalized) {
      errors.push(`extra path is not allowed: ${item.trim().slice(0, 60)}`);
      continue;
    }
    if (!out.includes(normalized)) out.push(normalized);
  }
  if (out.length > MAX_EXTRA_PATHS) errors.push(`at most ${MAX_EXTRA_PATHS} extra paths are allowed`);
  return out.slice(0, MAX_EXTRA_PATHS);
}

function plannedState(check: CatalogCheck, context: {
  allowed?: AllowedTarget;
  kind: 'http' | 'folder';
  accountProvided: boolean;
  loginEndpoint: string;
  allowLoginBurst: boolean;
  jwtProvided: boolean;
  browserAvailable: boolean;
}): { planned: PlanCheck['planned']; reason: string } {
  if (check.otomasi === 'manual') return { planned: 'manual', reason: '' };
  if (check.otomasi === 'tidak_bisa') {
    return { planned: 'TIDAK BISA DIUJI', reason: check.id === 'J2' ? J2_REASON : check.prasyarat };
  }
  if (context.kind !== 'http') {
    return { planned: 'TIDAK BISA DIUJI', reason: 'target is a local folder; HTTP checks are not run' };
  }
  if (check.id === 'C1') {
    if (!context.accountProvided) return { planned: 'TIDAK BISA DIUJI', reason: check.prasyarat };
    if (!context.loginEndpoint) return { planned: 'TIDAK BISA DIUJI', reason: 'login endpoint is not declared in SCOPE' };
    if (!context.allowLoginBurst) return { planned: 'TIDAK BISA DIUJI', reason: 'explicit login-burst approval is OFF' };
  }
  if (check.id === 'C2') {
    if (!context.accountProvided) return { planned: 'TIDAK BISA DIUJI', reason: check.prasyarat };
    if (!context.loginEndpoint) return { planned: 'TIDAK BISA DIUJI', reason: 'login endpoint is not declared in SCOPE' };
  }
  if (check.id === 'D4' && !context.jwtProvided) return { planned: 'TIDAK BISA DIUJI', reason: check.prasyarat };
  if (check.id === 'J1' && context.allowed?.scheme !== 'https') return { planned: 'TIDAK BISA DIUJI', reason: check.prasyarat };
  if (['F5', 'K1', 'K2'].includes(check.id) && !context.browserAvailable) {
    return { planned: 'TIDAK BISA DIUJI', reason: 'Headless browser is not available' };
  }
  if (check.id === 'K3') {
    if (!context.accountProvided) return { planned: 'TIDAK BISA DIUJI', reason: check.prasyarat };
    if (!context.browserAvailable) return { planned: 'TIDAK BISA DIUJI', reason: 'Headless browser is not available' };
    if (!context.loginEndpoint) return { planned: 'TIDAK BISA DIUJI', reason: 'login endpoint is not declared in SCOPE' };
  }
  return { planned: 'dijalankan', reason: '' };
}

function outputFolderReadiness(outputDir: string): { ready: boolean; detail: string } {
  try {
    if (fs.existsSync(outputDir)) {
      if (!fs.statSync(outputDir).isDirectory()) return { ready: false, detail: `${outputDir} exists and is not a directory` };
      fs.accessSync(outputDir, fs.constants.W_OK);
      return { ready: true, detail: `${outputDir} exists and is writable` };
    }
    let parent = path.dirname(outputDir);
    while (!fs.existsSync(parent) && path.dirname(parent) !== parent) parent = path.dirname(parent);
    fs.accessSync(parent, fs.constants.W_OK);
    return { ready: true, detail: `${outputDir} does not exist yet; parent ${parent} is writable` };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return { ready: false, detail: `output folder is not writable: ${message}` };
  }
}

// Preflight readiness is computed from declared scope metadata and local
// environment checks only. It sends no traffic to the target and reads no
// target files. DNS resolution of public hosts happens at approval time.
function buildPreflight(context: {
  kind: 'http' | 'folder';
  allowed?: AllowedTarget;
  scope: ScopeRecord;
  catalog: Catalog;
  accountProvided: boolean;
  jwtProvided: boolean;
  browserAvailable: boolean;
}): PreflightItem[] {
  const { kind, allowed, scope, catalog, accountProvided, jwtProvided, browserAvailable } = context;
  const output = outputFolderReadiness(scope.outputDir);
  const ownershipReady = kind === 'folder' ? true : Boolean(scope.ownership);
  const ownershipDetail =
    kind === 'folder'
      ? 'Local folder target; network ownership proof is not required'
      : scope.ownership
        ? `${scope.ownership.method} recorded for ${scope.ownership.domain}`
        : 'No ownership proof recorded';
  const browserDetail = browserAvailable
    ? 'Headless browser is available'
    : 'Headless browser is not available; F5, K1, K2, and K3 are planned TIDAK BISA DIUJI';
  const autoCount = catalog.checks.filter((check) => check.otomasi === 'otomatis').length;
  const manualCount = catalog.checks.filter((check) => check.otomasi === 'manual').length;
  const literalTarget =
    kind === 'folder' ||
    Boolean(allowed && (isIP(allowed.hostname) !== 0 || allowed.hostname === 'localhost'));
  const pinningDetail =
    kind === 'folder'
      ? 'Local folder target; no DNS lookup or network pinning is needed'
      : literalTarget
        ? `Target host ${allowed?.hostname || scope.target} is an IP literal or localhost; no DNS resolution is needed and the connection is pinned to that address`
        : 'DNS resolution for the public hostname has not been checked yet; the draft endpoint resolves and pins the vetted address before the plan is shown';
  return [
    { id: 'scope', label: 'Scope fields complete', ready: true, detail: 'Owner, target, exclusions, environment, time window, techniques, and stop conditions are declared' },
    { id: 'authorization', label: 'Authorization / ownership proof', ready: ownershipReady, detail: ownershipDetail },
    { id: 'dns-pinning', label: 'DNS resolution and address pinning', ready: literalTarget, detail: pinningDetail },
    { id: 'output', label: 'Output folder writable', ready: output.ready, detail: output.detail },
    {
      id: 'account',
      label: 'Test account',
      ready: accountProvided,
      detail: accountProvided ? `Sealed as ${scope.testAccountLabel || 'akun uji #1'}` : 'No test account declared; C1, C2, and K3 are planned TIDAK BISA DIUJI',
    },
    {
      id: 'login',
      label: 'Login endpoint',
      ready: Boolean(scope.loginEndpoint),
      detail: scope.loginEndpoint ? `Declared as ${scope.loginEndpoint}` : 'Not declared; C1, C2, and K3 are planned TIDAK BISA DIUJI',
    },
    {
      id: 'jwt',
      label: 'User-supplied JWT',
      ready: jwtProvided,
      detail: jwtProvided ? 'Provided and kept in memory only; D4 is planned' : 'Not provided; D4 is planned TIDAK BISA DIUJI',
    },
    { id: 'browser', label: 'Headless browser', ready: browserAvailable, detail: browserDetail },
    {
      id: 'rate-limit',
      label: 'Rate limits',
      ready: true,
      detail: `${scope.rateLimit.requestsPerSecond} requests/second, max ${scope.rateLimit.maxRequests} requests; explicit raise=${scope.rateLimit.explicitRaise ? 'yes' : 'no'}`,
    },
    {
      id: 'catalog',
      label: 'Catalog and registry gate',
      ready: catalog.checks.length === 76 && autoCount === 33 && manualCount === 42,
      detail: `${catalog.checks.length} catalog checks (${autoCount} automatic, ${manualCount} manual, 1 not testable)`,
    },
  ];
}

export function buildAuthorizationProof(scope: ScopeRecord, catalog?: Catalog): AuthorizationProof {
  const authorizedBy = scope.authorizedBy || scope.owner;
  const stopConditions = scope.stopConditions;
  const notTestable = catalog ? buildNotTestableList(scope, catalog) : [];
  const lines: string[] = new Array<string>();
  lines.push('Authorization proof (owner declaration, not a third-party verified certificate)');
  lines.push(`Authorized by: ${authorizedBy}`);
  lines.push(`Scope owner / basis: ${scope.owner}`);
  lines.push(`Target: ${scope.target}`);
  lines.push(`Environment: ${scope.environment}`);
  lines.push(`Exclusions: ${scope.exclusions}`);
  lines.push(`Time window: ${scope.timeWindow}`);
  lines.push(`Allowed techniques: ${scope.allowedTechniques}`);
  lines.push(`Rate limits: ${scope.rateLimit.requestsPerSecond} req/s, max ${scope.rateLimit.maxRequests} requests`);
  lines.push(`Stop conditions: ${stopConditions}`);
  lines.push(`Status: declared_not_verified; thirdPartyVerified=false`);
  if (scope.ownership) {
    lines.push(`Ownership proof: ${scope.ownership.method} for ${scope.ownership.domain} (verified at ${scope.ownership.verifiedAt})`);
  } else {
    lines.push('Ownership proof: not recorded');
  }
  if (notTestable.length > 0) {
    lines.push(
      `Planned TIDAK BISA DIUJI (${notTestable.length}): ${notTestable.map((item) => `${item.id} (${item.reason})`).join('; ')}`,
    );
  }
  return {
    owner: scope.owner,
    authorizedBy,
    target: scope.target,
    environment: scope.environment,
    authorizationBasis: scope.owner,
    exclusions: scope.exclusions,
    timeWindow: scope.timeWindow,
    allowedTechniques: scope.allowedTechniques,
    stopConditions,
    rateLimit: { ...scope.rateLimit },
    ...(scope.ownership ? { ownership: scope.ownership } : {}),
    declaredAt: new Date().toISOString(),
    verificationStatus: 'declared_not_verified',
    thirdPartyVerified: false,
    statement:
      'The person named above declares authorization to test the exact target under the declared environment, exclusions, time window, allowed techniques, rate limits, and stop conditions. This is a recorded declaration, not a third-party verified certificate.',
  };
}

export function buildNotTestableList(scope: ScopeRecord | undefined, catalog: Catalog, checks?: PlanCheck[]): NotTestableItem[] {
  const planChecks = checks ?? buildPlanChecks(scope, catalog);
  return planChecks
    .filter((check) => check.planned === 'TIDAK BISA DIUJI')
    .map((check) => ({ id: check.id, titik_uji: check.titik_uji, reason: check.plannedReason || check.prasyarat }));
}

function buildPlanChecks(scope: ScopeRecord | undefined, catalog: Catalog): PlanCheck[] {
  const target = scope?.target || '';
  const kind: 'http' | 'folder' = /^https?:\/\//i.test(target) ? 'http' : 'folder';
  let allowed: AllowedTarget | undefined;
  if (kind === 'http') {
    try {
      allowed = parseAllowedTarget(target);
    } catch {
      allowed = undefined;
    }
  }
  const context = {
    allowed,
    kind,
    accountProvided: Boolean(scope?.testAccountsProvided),
    loginEndpoint: scope?.loginEndpoint ?? '',
    allowLoginBurst: Boolean(scope?.allowLoginBurst),
    jwtProvided: Boolean(scope?.jwtProvided),
    browserAvailable: isBrowserAvailable(),
  };
  return catalog.checks.map((check) => {
    const state = plannedState(check, context);
    return {
      id: check.id,
      kategori: check.kategori,
      titik_uji: check.titik_uji,
      otomasi: check.otomasi,
      metode: check.metode,
      prasyarat: check.prasyarat,
      planned: state.planned,
      plannedReason: state.reason,
    };
  });
}

export function buildPlan(
  kind: 'http' | 'folder',
  target: string,
  allowed: AllowedTarget | undefined,
  scope: ScopeRecord,
  catalog: Catalog,
  secrets?: { account?: TestAccountSecret; accountProvided?: boolean; jwtToken?: string },
): Plan {
  const browserAvailable = isBrowserAvailable();
  const context = {
    allowed,
    kind,
    accountProvided: Boolean(secrets?.accountProvided || secrets?.account),
    loginEndpoint: scope.loginEndpoint,
    allowLoginBurst: scope.allowLoginBurst,
    jwtProvided: Boolean(secrets?.jwtToken),
    browserAvailable,
  };
  const checks: PlanCheck[] = catalog.checks.map((check) => {
    const state = plannedState(check, context);
    return {
      id: check.id,
      kategori: check.kategori,
      titik_uji: check.titik_uji,
      otomasi: check.otomasi,
      metode: check.metode,
      prasyarat: check.prasyarat,
      planned: state.planned,
      plannedReason: state.reason,
    };
  });
  const estimatedMaxRequests = kind === 'http' && allowed ? 180 : 0;
  const notTestable: NotTestableItem[] = checks
    .filter((check) => check.planned === 'TIDAK BISA DIUJI')
    .map((check) => ({ id: check.id, titik_uji: check.titik_uji, reason: check.plannedReason || check.prasyarat }));
  const preflight = buildPreflight({
    kind,
    allowed,
    scope,
    catalog,
    accountProvided: context.accountProvided,
    jwtProvided: context.jwtProvided,
    browserAvailable,
  });
  if (notTestable.length > 0) {
    preflight.push({
      id: 'not-testable',
      label: 'Checks planned TIDAK BISA DIUJI',
      ready: false,
      detail: `${notTestable.length} check(s) will not run: ${notTestable.map((item) => `${item.id} (${item.reason})`).join('; ')}`,
    });
  }
  return {
    kind,
    target: kind === 'http' && allowed ? allowed.rawUrl : target,
    checks,
    notTestable,
    limits: {
      requestsPerSecond: scope.rateLimit.requestsPerSecond,
      maxRequests: scope.rateLimit.maxRequests,
      timeoutMs: REQUEST_TIMEOUT_MS,
      maxResponseBytes: MAX_RESPONSE_BYTES,
    },
    estimatedMaxRequests,
    preflight,
    requiresApproval: true,
  };
}

// Stage 0: validates the scope gate fields and builds a plan. It performs no
// network requests and reads no target files.
export function validateScope(input: ScopeInput, catalog: Catalog, options: ScopeValidationOptions = {}): ScopeValidationResult {
  const errors: string[] = [];

  const owner = text(input.owner);
  const target = text(input.target);
  const exclusions = text(input.exclusions);
  const environment = text(input.environment);
  const timeWindow = text(input.timeWindow);
  const allowedTechniques = text(input.allowedTechniques);
  const outputDir = text(input.outputDir);
  const stopConditions = text(input.stopConditions);

  if (!owner) errors.push('owner / authorization basis is required');
  if (!target) errors.push('exact target is required');
  if (!exclusions) errors.push('exclusions are required (write "none" if there are no exclusions)');
  if (!environment) errors.push('environment is required');
  else if (!['lab', 'staging', 'production'].includes(environment)) {
    errors.push('environment must be one of lab, staging, production');
  }
  if (!timeWindow) errors.push('time window is required');
  if (!allowedTechniques) errors.push('allowed techniques are required');
  if (!outputDir) errors.push('output folder is required');
  else if (!path.isAbsolute(outputDir)) errors.push('output folder must be an absolute path');
  if (!stopConditions) errors.push('stop conditions and contact are required');

  const requestsPerSecond = numeric(input.ratePerSecond, DEFAULT_MAX_REQUESTS_PER_SECOND);
  const maxRequests = numeric(input.maxRequests, DEFAULT_MAX_REQUESTS_PER_JOB);
  const explicitRaise = bool(input.allowRaise);

  if (!Number.isFinite(requestsPerSecond) || requestsPerSecond <= 0) {
    errors.push('rate limit must be a positive number of requests per second');
  } else if (requestsPerSecond > DEFAULT_MAX_REQUESTS_PER_SECOND) {
    if (!explicitRaise) errors.push('rate limit above the default 2 requests/second requires explicit allowRaise');
    else if (requestsPerSecond > HARD_MAX_REQUESTS_PER_SECOND) errors.push(`rate limit cannot exceed ${HARD_MAX_REQUESTS_PER_SECOND} requests/second`);
  }
  if (!Number.isFinite(maxRequests) || maxRequests <= 0 || !Number.isInteger(maxRequests)) {
    errors.push('max requests per job must be a positive integer');
  } else if (maxRequests > DEFAULT_MAX_REQUESTS_PER_JOB) {
    if (!explicitRaise) errors.push(`max requests per job above the default ${DEFAULT_MAX_REQUESTS_PER_JOB} requires explicit allowRaise`);
    else if (maxRequests > HARD_MAX_REQUESTS_PER_JOB) errors.push(`max requests per job cannot exceed ${HARD_MAX_REQUESTS_PER_JOB}`);
  }

  let kind: 'http' | 'folder' = 'folder';
  let allowed: AllowedTarget | undefined;
  if (target) {
    if (/^https?:\/\//i.test(target)) {
      kind = 'http';
      try {
        allowed = parseAllowedTarget(target);
      } catch (error) {
        errors.push(error instanceof ScopeError ? error.message : 'target URL is invalid');
      }
    } else if (path.isAbsolute(target)) {
      kind = 'folder';
    } else {
      errors.push('target must be an absolute http(s) URL or an absolute folder path');
    }
  }

  const extraPaths = parseExtraPaths(input.extraPaths, errors);

  const accountUsername = text(input.accountUsername);
  const accountPassword = typeof input.accountPassword === 'string' ? input.accountPassword : '';
  const accountId = text(input.accountId);
  let account: TestAccountSecret | undefined;
  let testAccountsProvided = false;
  let testAccountLabel: string | undefined;
  if (options.sealedAccount) {
    if (accountUsername || accountPassword) {
      errors.push('only one test account is allowed per job');
    } else {
      testAccountsProvided = true;
      testAccountLabel = options.sealedAccount.label;
    }
  } else if (accountId) {
    errors.push('unknown or expired test account; seal the test account first');
  } else {
    if ((accountUsername && !accountPassword) || (!accountUsername && accountPassword)) {
      errors.push('test account requires both username and password');
    }
    if (accountUsername && accountPassword) {
      account = { username: accountUsername, password: accountPassword };
      testAccountsProvided = true;
    }
  }

  const loginEndpointRaw = text(input.loginEndpoint);
  let loginEndpoint = '';
  if (loginEndpointRaw) {
    const normalized = normalizeRelativePath(loginEndpointRaw);
    if (!normalized) errors.push('login endpoint must be a relative path starting with /');
    else loginEndpoint = normalized;
  }
  const allowLoginBurst = bool(input.allowLoginBurst);
  if (allowLoginBurst) {
    if (!loginEndpoint) errors.push('allowLoginBurst requires a login endpoint in SCOPE');
    if (!testAccountsProvided) errors.push('allowLoginBurst requires a test account in SCOPE (never use personal credentials)');
  }

  const jwtRaw = typeof input.jwtToken === 'string' ? input.jwtToken.trim() : '';
  const jwtToken = jwtRaw.length > 0 ? jwtRaw : undefined;
  if (jwtToken && !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(jwtToken)) {
    errors.push('jwtToken must be a compact JWS token with three dot-separated segments');
  }

  const rawEvidence = bool(input.rawEvidence);
  if (rawEvidence && environment !== 'lab') {
    errors.push('rawEvidence is allowed only for synthetic lab targets');
  }

  // Account retention is explicit opt-in only: it requires a confirmation flag
  // and a bounded TTL. Without all three fields the default delete-at-job-end
  // behavior stays in force.
  const retainRequested = bool(input.retainAccountAfterJob);
  const retainConfirmed = bool(input.retainAccountConfirmed);
  let retainTtlSeconds: number | undefined;
  if (retainRequested) {
    if (!retainConfirmed) errors.push('retainAccountAfterJob requires explicit retainAccountConfirmed: true');
    const ttl = numeric(input.retainTtlSeconds, Number.NaN);
    if (!Number.isInteger(ttl) || ttl < 60 || ttl > 604800) {
      errors.push('retainTtlSeconds must be an integer between 60 and 604800 seconds when retainAccountAfterJob is enabled');
    } else {
      retainTtlSeconds = ttl;
    }
    if (!testAccountsProvided) errors.push('retainAccountAfterJob requires a declared test account');
  }
  const localOwnershipDeclared = bool(input.localOwnershipDeclared);
  let ownership: OwnershipProof | undefined;

  if (kind === 'http' && allowed) {
    const hostname = allowed.hostname;
    const isLocal = hostname === 'localhost' || isLoopbackAddress(hostname);
    if (isLocal) {
      if (!localOwnershipDeclared) {
        errors.push('local target requires explicit local ownership declaration (host and port) in SCOPE');
      } else {
        ownership = {
          domain: hostname,
          method: 'local_declaration',
          verifiedAt: new Date().toISOString(),
          expiresAt: null,
          tokenHash: null,
          tokenHashPrefix: undefined,
        };
      }
    } else if (options.ownership) {
      const proof = options.ownership;
      const validWindow = !proof.expiresAt || new Date(proof.expiresAt).getTime() > Date.now();
      if (proof.domain.toLowerCase() !== hostname.toLowerCase() || !validWindow || proof.method === 'local_declaration') {
        errors.push('domain ownership verification is missing, expired, or for a different domain');
      } else {
        ownership = proof;
      }
    } else {
      errors.push(`domain ownership verification is required for public target ${hostname}; verify DNS TXT or /.well-known before planning`);
    }
  }

  if (errors.length > 0) return { errors };

  const authorizedBy = text(input.authorizedBy) || owner;
  const scope: ScopeRecord = {
    owner,
    authorizedBy,
    target,
    exclusions,
    environment: environment as ScopeRecord['environment'],
    timeWindow,
    allowedTechniques,
    rateLimit: { requestsPerSecond, maxRequests, explicitRaise },
    loginEndpoint,
    allowLoginBurst,
    testAccountsProvided,
    ...(testAccountLabel ? { testAccountLabel } : {}),
    jwtProvided: Boolean(jwtToken),
    extraPaths,
    outputDir,
    stopConditions,
    rawEvidence,
    localOwnershipDeclared,
    ...(ownership ? { ownership } : {}),
    ...(retainRequested
      ? {
          retainAccountAfterJob: true,
          retainAccountConfirmed: retainConfirmed,
          ...(retainTtlSeconds !== undefined ? { retainTtlSeconds } : {}),
        }
      : {}),
  };

  const secrets = { account, jwtToken };
  const plan = buildPlan(kind, target, allowed, scope, catalog, { accountProvided: testAccountsProvided, jwtToken });
  return { errors: [], value: { scope, kind, allowed, plan }, secrets };
}

export function extractCredentials(input: ScopeInput): { username?: string; password?: string } {
  const username = text(input.accountUsername);
  const password = typeof input.accountPassword === 'string' ? input.accountPassword : '';
  if (!username && !password) return {};
  return { username: username || undefined, password: password || undefined };
}
