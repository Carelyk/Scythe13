import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type {
  AuditContext,
  AuditRequestOptions,
  AuditRequestResult,
  ObservedResponse,
} from './auditContext';
import { errorMessage, isControlError } from './auditContext';
import type {
  Catalog,
  CatalogPaths,
  CheckResult,
  DependencyBaseline,
  FolderAuditResult,
  GuidanceCatalog,
  Job,
  ManualEntry,
  ManualStatus,
  OwnershipProof,
  RequestLogEntry,
  RetentionRecord,
  RetestRecord,
  ScopeInput,
  ScheduleRecord,
  ScheduleRunRecord,
  TestAccountSecret,
} from './types';
import {
  computeNextRunAt,
  isWithinWindow,
  ScheduleError,
  validateScheduleTiming,
} from './schedule';
import { buildCoverage } from './coverage';
import {
  ensureJobDir,
  signJobBundleArtifacts,
  verifyJobArtifacts,
  writeJobArtifacts,
  type BundleVerification,
  type CatalogCopies,
} from './artifacts';
import { loadCatalogBundle, sha256Hex } from './catalog';
import {
  buildTargetUrl,
  isLoopbackAddress,
  parseAllowedTarget,
  resolveTargetAddress,
  ScopeError,
  validateUrlAgainstTarget,
  type AllowedTarget,
  type ResolveFn,
} from './guard';
import { getHeader, sendPinnedRequest, type PinnedResponse, type RedirectObservation } from './httpClient';
import { BudgetError, RateLimiter, StopError } from './rateLimiter';
import { buildAuthorizationProof, MAX_RESPONSE_BYTES, REQUEST_TIMEOUT_MS, validateScope } from './scope';
import { lookupOwnership } from './ownership';
import { classifyRenderedPage, classifyWafResponse, type WafObservation } from './waf';
import {
  createSigningKeyIfMissing,
  defaultStateDir,
  findTrustedKey,
  listTrustedKeys,
  loadSigningKey,
  openSigningKey,
  rotateSigningKey as rotateSigningKeyOnDisk,
  signObject,
  verifySignedObject,
  type SigningKey,
  type TrustedKey,
} from './signing';
import { ALL_MODULES } from './checks/index';
import {
  BrowserManager,
  type BrowserProvider,
  type BrowserTraffic,
  type BrowserTrafficHandle,
  type BrowserTrafficPatch,
} from './browser';
import { buildRegistry, type CheckModule, type ModuleRegistration, type ModuleResult } from './registry';
import { runFolderAudit } from './checks/folderAudit';
import { parseSetCookies, sanitizeHeaderEntries } from './checks/helpers';
import { buildFindings, canFillJ2 } from './coverage';
import {
  applyRetestOutcome,
  markFindingFixedRecord,
  readLifecycleStore,
  reconcileLifecycle,
  writeLifecycleStore,
} from './lifecycle';
import {
  redactEvidenceDeep,
  redactEvidenceText,
  redactFingerprintedText,
  sanitizeUrlForLog,
  type SecretFingerprint,
} from './redact';

export class JobNotFoundError extends Error {
  constructor() {
    super('Job not found');
    this.name = 'JobNotFoundError';
  }
}

export class JobStateError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'JobStateError';
  }
}

export class AccountVaultError extends Error {
  readonly status: number;
  constructor(message: string, status = 400) {
    super(message);
    this.name = 'AccountVaultError';
    this.status = status;
  }
}

export interface JobBrowserProvider extends BrowserProvider {
  close(): Promise<void>;
}

export interface BrowserFactoryOptions {
  allowed: AllowedTarget;
  environment: 'lab' | 'staging' | 'production';
  signal: AbortSignal;
  loginEndpoint?: string;
  resolver?: ResolveFn;
  traffic?: BrowserTraffic;
}

export type BrowserFactory = (options: BrowserFactoryOptions) => JobBrowserProvider;

export interface JobManagerOptions {
  paths?: CatalogPaths;
  baseline?: DependencyBaseline;
  guidance?: GuidanceCatalog;
  catalogSha256?: string;
  pathsSha256?: string;
  baselineSha256?: string;
  guidanceSha256?: string;
  modules?: ModuleRegistration[];
  resolver?: ResolveFn;
  /** Test seam; production defaults to one real CDP BrowserManager per job. */
  browserFactory?: BrowserFactory;
  /** Registry file used to reload persisted schedules at startup. */
  scheduleStoreFile?: string;
  /** User-writable state directory for the signing key and default schedule store. */
  stateDir?: string;
  /** Test seam: inject a specific signing key instead of loading/creating one. */
  signingKey?: SigningKey;
}

export interface DraftResult {
  errors: string[];
  job?: Job;
}

export interface SealedAccountInfo {
  accountId: string;
  label: string;
}

export interface RetestInput {
  findingId?: unknown;
  mode?: unknown;
  status?: unknown;
  evidence?: unknown;
  notes?: unknown;
}

interface SealedPayload {
  iv: Buffer;
  tag: Buffer;
  ciphertext: Buffer;
}

interface SealedAccountRecord extends SealedPayload {
  id: string;
  label: string;
  usernameFingerprint: string;
  credentialFingerprint: string;
  boundJobIds: string[];
  sealedAt: string;
  /** Set only when the job explicitly opted in to retention with a TTL. */
  retainUntil?: string;
}

interface JobCredentials {
  sealedAccountId?: string;
  accountLabel?: string;
  sealedJwt?: SealedPayload;
  /** True only when the draft explicitly opted in to keep the account after job end. */
  retainAccount?: boolean;
  /** One-way digests kept after default wipe so later manual evidence stays redacted. */
  secretFingerprints?: SecretFingerprint[];
}

interface JobRuntime {
  controller: AbortController;
  limiter: RateLimiter;
  allowed?: AllowedTarget;
  browser?: JobBrowserProvider;
  promise?: Promise<void>;
}

interface ContextRuntime {
  controller: AbortController;
  limiter: RateLimiter;
  allowed?: AllowedTarget;
  browser?: JobBrowserProvider;
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const MAX_REDIRECTS = 3;
const ARTIFACT_FILES = new Set([
  'job.json',
  'findings.md',
  'report.md',
  'request-log.jsonl',
  'manifest.json',
  'fix-prompts.md',
  'SHA256SUMS',
  'verify-manifest.mjs',
]);
const NESTED_ARTIFACT_PATTERNS = [
  /^fix-prompts\/[A-Z]\d+-[0-9a-f]{8}\.md$/,
  /^catalog\/(?:checks|paths|dependency-baseline|guidance)\.json$/,
  /^verification\/README\.md$/,
  /^verification\/public-key\.pem$/,
  /^verification\/key-id\.txt$/,
];

function isAllowedArtifact(fileName: string): boolean {
  if (ARTIFACT_FILES.has(fileName)) return true;
  if (fileName.includes('..') || fileName.includes('\\') || fileName.startsWith('/')) return false;
  return NESTED_ARTIFACT_PATTERNS.some((pattern) => pattern.test(fileName));
}
const MANUAL_STATUSES = new Set<ManualStatus>(['Belum', 'TEMUAN', 'BERSIH', 'TIDAK BISA DIUJI']);
const RETEST_STATUSES = new Set(['BERSIH', 'TEMUAN', 'TIDAK BISA DIUJI']);

function newJobId(): string {
  return `job-${Date.now().toString(36)}-${crypto.randomBytes(4).toString('hex')}`;
}

function defaultScheduleStoreFile(): string {
  const base =
    process.env.PENTEST_APP_STATE_DIR?.trim() ||
    path.join(process.env.LOCALAPPDATA || process.env.APPDATA || os.homedir(), 'pentest-app');
  return path.join(base, 'schedules.json');
}

function writeJsonAtomic(file: string, value: unknown): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temp = `${file}.tmp-${process.pid}-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
  fs.writeFileSync(temp, `${JSON.stringify(value, null, 2)}\n`, 'utf8');
  fs.renameSync(temp, file);
}

function newRetestId(): string {
  return `retest-${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`;
}

export const TEST_ACCOUNT_LABEL_PREFIX = 'akun uji #';

// Seals sensitive values with AES-256-GCM and a per-process random session key.
// The plaintext buffer is zeroed after encryption; only ciphertext is retained.
function sealValue(key: Buffer, value: unknown): SealedPayload {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const plain = Buffer.from(JSON.stringify(value), 'utf8');
  try {
    const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
    return { iv, tag: cipher.getAuthTag(), ciphertext };
  } finally {
    plain.fill(0);
  }
}

function openValue<T>(key: Buffer, payload: SealedPayload): T {
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, payload.iv);
  decipher.setAuthTag(payload.tag);
  const plain = Buffer.concat([decipher.update(payload.ciphertext), decipher.final()]);
  try {
    return JSON.parse(plain.toString('utf8')) as T;
  } finally {
    plain.fill(0);
  }
}

function clipText(value: unknown, max = 4000): string {
  return typeof value === 'string' ? value.trim().slice(0, max) : '';
}

function isRedirectResponse(response: PinnedResponse): boolean {
  return REDIRECT_STATUSES.has(response.status) && Boolean(getHeader(response.headerEntries, 'location'));
}

export class JobManager {
  readonly catalog: Catalog;
  readonly paths: CatalogPaths;
  readonly baseline: DependencyBaseline;
  readonly guidance: GuidanceCatalog;
  readonly guidanceSha256: string;
  readonly catalogSha256: string;
  readonly pathsSha256: string;
  readonly baselineSha256: string;
  readonly registry: Map<string, CheckModule>;

  private readonly jobs = new Map<string, Job>();
  private readonly runtimes = new Map<string, JobRuntime>();
  private readonly credentials = new Map<string, JobCredentials>();
  // Ciphertext-only references retained after job end so manual checks recorded
  // later can still be redacted. No plaintext credential is stored here.
  private readonly redactionRefs = new Map<string, JobCredentials>();
  private readonly sessionKey = crypto.randomBytes(32);
  private readonly sealedAccounts = new Map<string, SealedAccountRecord>();
  private readonly sealedAccountByUsername = new Map<string, string>();
  private accountSequence = 0;
  private readonly schedules = new Map<string, ScheduleRecord>();
  private readonly scheduleStoreFile: string;
  private readonly scheduleJwts = new Map<string, SealedPayload>();
  private readonly scheduleTimers = new Map<string, ReturnType<typeof setTimeout>>();
  private readonly scheduleLoadIssues: string[] = [];
  private schedulerInterval?: ReturnType<typeof setInterval>;
  private readonly resolver?: ResolveFn;
  private readonly browserFactory: BrowserFactory;
  /**
   * Active signing key. Null when the private key file was lost while a trust
   * store still exists: new jobs are written unsigned until a new key is
   * created explicitly. Old manifests stay verifiable with the trusted public
   * key recorded in the trust store.
   */
  signingKey: SigningKey | null;
  readonly stateDir: string;
  private readonly catalogCopies: CatalogCopies;
  private readonly retentionTimers = new Map<string, ReturnType<typeof setTimeout>>();

  constructor(catalog: Catalog, options: JobManagerOptions = {}) {
    const bundle = loadCatalogBundle();
    this.catalog = catalog;
    this.paths = options.paths ?? bundle.paths;
    this.baseline = options.baseline ?? bundle.baseline;
    this.guidance = options.guidance ?? bundle.guidance;
    this.catalogSha256 = options.catalogSha256 ?? bundle.catalogSha256;
    this.pathsSha256 = options.pathsSha256 ?? bundle.pathsSha256;
    this.baselineSha256 = options.baselineSha256 ?? bundle.baselineSha256;
    this.guidanceSha256 = options.guidanceSha256 ?? bundle.guidanceSha256;
    this.resolver = options.resolver;
    this.browserFactory =
      options.browserFactory ??
      ((browserOptions) =>
        new BrowserManager(browserOptions));
    // Startup gate: the registry must match catalog/checks.json exactly.
    this.registry = buildRegistry(this.catalog, options.modules ?? ALL_MODULES);
    this.stateDir = options.stateDir ?? defaultStateDir();
    this.signingKey = options.signingKey ?? openSigningKey(this.stateDir);
    this.catalogCopies = bundle.raw;
    this.scheduleStoreFile = options.scheduleStoreFile ?? path.join(this.stateDir, 'schedules.json');
    this.loadSchedulesFromDisk();
  }

  /** Explicitly creates a signing key when none is active (for example after key loss). */
  createSigningKey(): SigningKey {
    if (this.signingKey) return this.signingKey;
    const existing = loadSigningKey(this.stateDir);
    if (existing) {
      this.signingKey = existing;
      return existing;
    }
    const key = createSigningKeyIfMissing(this.stateDir);
    this.signingKey = key;
    return key;
  }

  /** Rotates to a new keyId; the old public key stays trusted for old bundles. */
  rotateSigningKey(): SigningKey {
    const key = rotateSigningKeyOnDisk(this.stateDir);
    this.signingKey = key;
    return key;
  }

  trustedKeys(): TrustedKey[] {
    return listTrustedKeys(this.stateDir);
  }

  private requireSigningKey(): SigningKey {
    if (!this.signingKey) {
      throw new ScheduleError(
        'Signing key is unavailable (private key missing); create a signing key before changing schedules',
        409,
      );
    }
    return this.signingKey;
  }

  private trustedPublicKeyFor(record: Record<string, unknown>): string | undefined {
    const keyId = typeof record.keyId === 'string' ? record.keyId : '';
    if (!keyId) return undefined;
    return findTrustedKey(this.stateDir, keyId)?.publicKeyPem;
  }

  private ownershipForDraft(input: ScopeInput): OwnershipProof | undefined {
    const outputDir = typeof input.outputDir === 'string' ? input.outputDir.trim() : '';
    const target = typeof input.target === 'string' ? input.target.trim() : '';
    if (!outputDir || !path.isAbsolute(outputDir) || !/^https?:\/\//i.test(target)) return undefined;
    let hostname: string;
    try {
      const url = new URL(target);
      hostname = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    } catch {
      return undefined;
    }
    if (!hostname || hostname === 'localhost' || isLoopbackAddress(hostname)) return undefined;
    return lookupOwnership(outputDir, hostname);
  }

  // Stage 3 account vault: the only copy of a test account in the process is
  // AES-256-GCM ciphertext under the random per-process session key. A sealed
  // record is created once per credential pair and is identified in every log
  // and artifact only by its non-secret label (for example "akun uji #1").
  private fingerprint(value: string): string {
    return crypto.createHmac('sha256', this.sessionKey).update(value, 'utf8').digest('hex');
  }

  private sealCredentials(username: string, password: string): { record: SealedAccountRecord; created: boolean } {
    const usernameFingerprint = this.fingerprint(username);
    const credentialFingerprint = this.fingerprint(`${username}\0${password}`);
    const existingId = this.sealedAccountByUsername.get(usernameFingerprint);
    if (existingId) {
      const existing = this.sealedAccounts.get(existingId);
      if (existing) {
        if (existing.credentialFingerprint !== credentialFingerprint) {
          throw new AccountVaultError(
            'a sealed test account already exists with this username and a different password; forget the sealed account before sealing again',
            409,
          );
        }
        return { record: existing, created: false };
      }
    }
    const id = `acct-${crypto.randomBytes(8).toString('hex')}`;
    const label = `${TEST_ACCOUNT_LABEL_PREFIX}${this.accountSequence + 1}`;
    this.accountSequence += 1;
    const payload = sealValue(this.sessionKey, { username, password });
    const record: SealedAccountRecord = {
      ...payload,
      id,
      label,
      usernameFingerprint,
      credentialFingerprint,
      boundJobIds: [],
      sealedAt: new Date().toISOString(),
    };
    this.sealedAccounts.set(id, record);
    this.sealedAccountByUsername.set(usernameFingerprint, id);
    return { record, created: true };
  }

  // Called by the UI immediately when the account is entered. The response
  // carries only the opaque account id, the non-secret label, and whether a
  // second job would need explicit reuse confirmation.
  sealAccount(input: { username?: unknown; password?: unknown }): SealedAccountInfo & { reuseConfirmationRequired: boolean } {
    const username = typeof input.username === 'string' ? input.username.trim() : '';
    const password = typeof input.password === 'string' ? input.password : '';
    if (!username || !password) {
      throw new AccountVaultError('test account requires both username and password', 400);
    }
    const { record } = this.sealCredentials(username, password);
    return {
      accountId: record.id,
      label: record.label,
      reuseConfirmationRequired: record.boundJobIds.length > 0,
    };
  }

  // Metadata only: lets the UI refresh whether reuse confirmation is needed
  // after a job binds the sealed account, without exposing any secret material.
  getSealedAccountInfo(accountId: string): (SealedAccountInfo & { reuseConfirmationRequired: boolean }) | undefined {
    const record = this.sealedAccounts.get(accountId);
    if (!record) return undefined;
    return {
      accountId: record.id,
      label: record.label,
      reuseConfirmationRequired: record.boundJobIds.length > 0,
    };
  }

  forgetSealedAccount(accountId: string): boolean {
    const record = this.sealedAccounts.get(accountId);
    if (!record) return false;
    record.ciphertext.fill(0);
    record.iv.fill(0);
    record.tag.fill(0);
    const timer = this.retentionTimers.get(accountId);
    if (timer) clearTimeout(timer);
    this.retentionTimers.delete(accountId);
    this.sealedAccounts.delete(accountId);
    this.sealedAccountByUsername.delete(record.usernameFingerprint);
    return true;
  }

  // Test/diagnostic hook: true once the job's credential binding has been
  // removed at job end (completed or failed).
  hasJobCredentials(jobId: string): boolean {
    return this.credentials.has(jobId);
  }

  private captureFingerprints(credentials: JobCredentials, record: SealedAccountRecord): void {
    try {
      const account = openValue<TestAccountSecret>(this.sessionKey, record);
      const values = [account.username, account.password].filter(
        (value): value is string => typeof value === 'string' && value.length >= 4,
      );
      const existing = credentials.secretFingerprints ?? [];
      const merged = new Map(existing.map((item) => [`${item.length}:${item.digest}`, item]));
      for (const value of values) {
        const fp = this.secretFingerprint(value);
        merged.set(`${fp.length}:${fp.digest}`, fp);
      }
      credentials.secretFingerprints = Array.from(merged.values());
    } catch {
      // A corrupted record cannot be fingerprinted; pattern redaction still applies.
    }
  }

  private releaseJobCredentials(jobId: string, job?: Job): void {
    const credentials = this.credentials.get(jobId);
    const now = new Date();
    if (credentials?.sealedAccountId) {
      const record = this.sealedAccounts.get(credentials.sealedAccountId);
      const ttl =
        typeof job?.retention?.ttlSeconds === 'number'
          ? job.retention.ttlSeconds
          : typeof job?.scope.retainTtlSeconds === 'number'
            ? job.scope.retainTtlSeconds
            : 0;
      if (credentials.retainAccount === true && record && ttl > 0) {
        // Explicit opt-in with confirmation and TTL: keep the sealed ciphertext
        // only until the bounded TTL expires, then purge it on the timer (or on
        // the next purgeExpiredAccounts call).
        const expiresAt = new Date(now.getTime() + ttl * 1000).toISOString();
        record.retainUntil = expiresAt;
        if (job?.retention) {
          job.retention.startedAt = now.toISOString();
          job.retention.expiresAt = expiresAt;
        }
        this.armRetentionTimer(record.id, ttl);
      } else {
        if (record) {
          this.captureFingerprints(credentials, record);
          this.forgetSealedAccount(credentials.sealedAccountId);
        }
        // Scrub the stale account reference from both the job binding and the
        // shared redaction reference; only the non-secret label and one-way
        // fingerprints remain.
        credentials.sealedAccountId = undefined;
        if (job?.retention) {
          job.retention.purgedAt = now.toISOString();
          job.retention.purgeReason = 'job_end_default';
        }
      }
    }
    this.credentials.delete(jobId);
  }

  private armRetentionTimer(accountId: string, ttlSeconds: number): void {
    const existing = this.retentionTimers.get(accountId);
    if (existing) clearTimeout(existing);
    const timer = setTimeout(() => {
      this.retentionTimers.delete(accountId);
      try {
        this.purgeExpiredAccounts();
      } catch {
        // A purge error must not crash the process; the next call retries.
      }
    }, Math.max(0, ttlSeconds * 1000));
    (timer as { unref?: () => void }).unref?.();
    this.retentionTimers.set(accountId, timer);
  }

  // Deletes sealed account ciphertext whose retention TTL has elapsed and
  // records the purge in the job's retention metadata. Also callable through
  // POST /api/retention/purge and lazily before account reads.
  purgeExpiredAccounts(now = new Date()): { purged: number; accounts: Array<{ accountId: string; label: string }> } {
    const purgedAccounts: Array<{ accountId: string; label: string }> = [];
    for (const [id, record] of Array.from(this.sealedAccounts.entries())) {
      if (!record.retainUntil) continue;
      if (new Date(record.retainUntil).getTime() > now.getTime()) continue;
      for (const credentials of this.redactionRefs.values()) {
        if (credentials.sealedAccountId === id) {
          this.captureFingerprints(credentials, record);
          credentials.sealedAccountId = undefined;
        }
      }
      for (const credentials of this.credentials.values()) {
        if (credentials.sealedAccountId === id) {
          this.captureFingerprints(credentials, record);
          credentials.sealedAccountId = undefined;
        }
      }
      const timer = this.retentionTimers.get(id);
      if (timer) clearTimeout(timer);
      this.retentionTimers.delete(id);
      const label = record.label;
      this.forgetSealedAccount(id);
      for (const job of this.jobs.values()) {
        if (job.retention?.accountLabel !== label || job.retention.purgedAt) continue;
        job.retention.purgedAt = now.toISOString();
        job.retention.purgeReason = 'ttl_expired';
        if (job.jobDir && job.status !== 'draft' && job.status !== 'running') {
          try {
            this.persistArtifacts(job);
          } catch {
            // Persisting the post-purge metadata is best effort.
          }
        }
      }
      purgedAccounts.push({ accountId: id, label });
    }
    return { purged: purgedAccounts.length, accounts: purgedAccounts };
  }

  // Deletes the sealed account ciphertext retained for one job immediately,
  // regardless of its remaining TTL, and records the purge in job metadata.
  purgeJobRetention(jobId: string, reason = 'manual_purge'): { purged: boolean; jobId: string } {
    const job = this.getJob(jobId);
    const label = job.retention?.accountLabel;
    if (!label) return { purged: false, jobId };
    let purged = false;
    for (const credentials of [this.credentials.get(jobId), this.redactionRefs.get(jobId)]) {
      if (!credentials?.sealedAccountId) continue;
      const record = this.sealedAccounts.get(credentials.sealedAccountId);
      if (!record) {
        credentials.sealedAccountId = undefined;
        continue;
      }
      this.captureFingerprints(credentials, record);
      const timer = this.retentionTimers.get(record.id);
      if (timer) clearTimeout(timer);
      this.retentionTimers.delete(record.id);
      this.forgetSealedAccount(record.id);
      credentials.sealedAccountId = undefined;
      purged = true;
    }
    if (job.retention) {
      if (!job.retention.purgedAt || purged) {
        job.retention.purgedAt = new Date().toISOString();
        job.retention.purgeReason = reason;
      }
      if (purged && job.jobDir && job.status !== 'draft' && job.status !== 'running') {
        try {
          this.persistArtifacts(job);
        } catch {
          // Persisting post-purge metadata is best effort.
        }
      }
    }
    return { purged, jobId };
  }

  private secretFingerprint(value: string): SecretFingerprint {
    return { length: value.length, digest: this.fingerprint(value) };
  }

  private redactEvidenceForJob(jobId: string, text: string): string {
    const secrets = this.secretsForJob(jobId);
    let out = redactEvidenceText(text, secrets);
    const credentials = this.credentials.get(jobId) ?? this.redactionRefs.get(jobId);
    const fingerprints = credentials?.secretFingerprints ?? [];
    if (fingerprints.length > 0) {
      out = redactFingerprintedText(out, fingerprints, (value) => this.fingerprint(value));
    }
    return out;
  }

  private secretsForJob(jobId: string): string[] {
    const credentials = this.credentials.get(jobId) ?? this.redactionRefs.get(jobId);
    if (!credentials) return [];
    const values: string[] = [];
    if (credentials.sealedAccountId) {
      const record = this.sealedAccounts.get(credentials.sealedAccountId);
      if (record) {
        try {
          const account = openValue<TestAccountSecret>(this.sessionKey, record);
          if (account.username) values.push(account.username);
          if (account.password) values.push(account.password);
        } catch {
          // A corrupted record cannot be used for redaction; never crash artifact writes.
        }
      }
    }
    if (credentials.sealedJwt) {
      try {
        const token = openValue<string>(this.sessionKey, credentials.sealedJwt);
        if (token) values.push(token);
      } catch {
        // Same as above: redaction falls back to pattern-based rules.
      }
    }
    return values;
  }

  // Stage 0 only: validates fields and produces a plan. No network requests and
  // no target file reads happen here. Only the app-owned ownership store in the
  // selected output folder may be consulted for a public domain proof.
  createDraft(input: ScopeInput): DraftResult {
    const rawUsername = typeof input.accountUsername === 'string' ? input.accountUsername.trim() : '';
    const rawPassword = typeof input.accountPassword === 'string' ? input.accountPassword : '';
    const accountId = typeof input.accountId === 'string' ? input.accountId.trim() : '';
    if (accountId && (rawUsername || rawPassword)) {
      return { errors: ['only one test account is allowed per job'] };
    }

    let sealed: SealedAccountInfo | undefined;
    let sealedRecord: SealedAccountRecord | undefined;
    if (accountId) {
      sealedRecord = this.sealedAccounts.get(accountId);
      if (!sealedRecord) {
        return { errors: ['unknown or expired test account; seal the test account first'] };
      }
      if (sealedRecord.boundJobIds.length > 0 && input.reuseAccountConfirmed !== true) {
        return { errors: ['test account reuse requires explicit confirmation (set reuseAccountConfirmed to true)'] };
      }
      sealed = { accountId: sealedRecord.id, label: sealedRecord.label };
    }

    const ownership = this.ownershipForDraft(input);
    const validation = validateScope(input, this.catalog, {
      ownership,
      ...(sealed ? { sealedAccount: { id: sealed.accountId, label: sealed.label } } : {}),
    });
    if (validation.errors.length > 0 || !validation.value) {
      return { errors: validation.errors.length > 0 ? validation.errors : ['Invalid scope'] };
    }
    const { scope, kind, plan } = validation.value;
    let accountRecord = sealedRecord;
    if (!sealed && validation.secrets?.account) {
      try {
        const result = this.sealCredentials(validation.secrets.account.username, validation.secrets.account.password);
        if (result.record.boundJobIds.length > 0 && input.reuseAccountConfirmed !== true) {
          return { errors: ['test account reuse requires explicit confirmation (set reuseAccountConfirmed to true)'] };
        }
        accountRecord = result.record;
        scope.testAccountLabel = accountRecord.label;
      } catch (error) {
        if (error instanceof AccountVaultError) return { errors: [error.message] };
        throw error;
      }
    }

    const now = new Date().toISOString();
    const job: Job = {
      schemaVersion: 2,
      id: newJobId(),
      catalogSha256: this.catalogSha256,
      pathsSha256: this.pathsSha256,
      baselineSha256: this.baselineSha256,
      createdAt: now,
      updatedAt: now,
      status: 'draft',
      kind,
      scope,
      plan,
      authorization: buildAuthorizationProof(scope, this.catalog),
      ...(accountRecord
        ? {
            retention: {
              retainAccountAfterJob: scope.retainAccountAfterJob === true,
              confirmed: scope.retainAccountConfirmed === true,
              ttlSeconds: typeof scope.retainTtlSeconds === 'number' ? scope.retainTtlSeconds : null,
              accountLabel: accountRecord.label,
            } satisfies RetentionRecord,
          }
        : {}),
      stats: { requestsMade: 0 },
      results: {},
      manual: {},
      cookieObservations: [],
      logs: [],
    };

    const credentials: JobCredentials = {};
    if (accountRecord) {
      credentials.sealedAccountId = accountRecord.id;
      credentials.accountLabel = accountRecord.label;
      credentials.retainAccount = scope.retainAccountAfterJob === true && scope.retainAccountConfirmed === true;
      if (!accountRecord.boundJobIds.includes(job.id)) accountRecord.boundJobIds.push(job.id);
      job.scope.testAccountLabel = accountRecord.label;
    }
    if (validation.secrets?.jwtToken) {
      credentials.sealedJwt = sealValue(this.sessionKey, validation.secrets.jwtToken);
    }
    if (credentials.sealedAccountId || credentials.sealedJwt) {
      this.credentials.set(job.id, credentials);
      this.redactionRefs.set(job.id, credentials);
    }
    this.jobs.set(job.id, job);
    return { errors: [], job };
  }

  // Resolves the target hostname for HTTP drafts and records the DNS pinning
  // readiness result in plan.preflight. A resolution failure marks the
  // dns-pinning item not ready so the operator sees it before approval. This
  // performs only a local DNS lookup (or injected test resolver), never target
  // traffic.
  async enrichPreflight(job: Job): Promise<Job> {
    const item = job.plan.preflight.find((entry) => entry.id === 'dns-pinning');
    let ready = true;
    let detail: string;
    if (job.kind !== 'http') {
      detail = 'Local folder target; no DNS lookup or network pinning is needed';
    } else {
      try {
        const allowed = parseAllowedTarget(job.scope.target);
        const resolved = await resolveTargetAddress(allowed, this.resolver);
        detail = `Resolved ${allowed.hostname} to ${resolved.address} (IPv${resolved.family}) and pinned the connection to this vetted address; redirects and requests to other hosts are rejected`;
      } catch (error) {
        ready = false;
        detail = `DNS pinning failed: ${errorMessage(error)}`;
      }
    }
    if (item) {
      item.ready = ready;
      item.detail = detail;
    } else {
      job.plan.preflight.push({ id: 'dns-pinning', label: 'DNS resolution and address pinning', ready, detail });
    }
    job.updatedAt = new Date().toISOString();
    return job;
  }

  // Stage 4 scheduling: once, daily, weekly, or monthly runs inside a declared
  // time window with a hard maximum duration. Every run is a normal job with
  // its own archive folder (<outputDir>/<jobId>); the schedule keeps a
  // comparable index across runs and the shared lifecycle store is reconciled
  // by each new job id, so a TERVERIFIKASI finding that recurs reopens.
  createSchedule(input: {
    name?: unknown;
    frequency?: unknown;
    scheduledAt?: unknown;
    timeOfDay?: unknown;
    weekday?: unknown;
    dayOfMonth?: unknown;
    windowStart?: unknown;
    windowEnd?: unknown;
    maxDurationSeconds?: unknown;
    scope?: unknown;
  }): ScheduleRecord {
    this.requireSigningKey();
    const timing = validateScheduleTiming(input);
    if (!input.scope || typeof input.scope !== 'object' || Array.isArray(input.scope)) {
      throw new ScheduleError('scope must be an object');
    }
    const scope = { ...(input.scope as Record<string, unknown>) };
    const outputDir = typeof scope.outputDir === 'string' ? scope.outputDir.trim() : '';
    if (!outputDir || !path.isAbsolute(outputDir)) {
      throw new ScheduleError('scope.outputDir must be an absolute path');
    }
    const rawUsername = typeof scope.accountUsername === 'string' ? scope.accountUsername.trim() : '';
    const rawPassword = typeof scope.accountPassword === 'string' ? scope.accountPassword : '';
    const accountIdRaw = typeof scope.accountId === 'string' ? scope.accountId.trim() : '';
    if (accountIdRaw && (rawUsername || rawPassword)) {
      throw new ScheduleError('only one test account is allowed per job');
    }
    let accountRecord: SealedAccountRecord | undefined;
    if (rawUsername || rawPassword) {
      if (!rawUsername || !rawPassword) throw new ScheduleError('test account requires both username and password');
      try {
        accountRecord = this.sealCredentials(rawUsername, rawPassword).record;
      } catch (error) {
        if (error instanceof AccountVaultError) throw new ScheduleError(error.message, error.status);
        throw error;
      }
      delete scope.accountUsername;
      delete scope.accountPassword;
      scope.accountId = accountRecord.id;
    } else if (accountIdRaw) {
      accountRecord = this.sealedAccounts.get(accountIdRaw);
      if (!accountRecord) throw new ScheduleError('unknown or expired test account; seal the test account first');
    }
    if (
      accountRecord &&
      accountRecord.boundJobIds.length > 0 &&
      scope.reuseAccountConfirmed !== true
    ) {
      throw new ScheduleError('schedule reusing a sealed test account requires explicit reuseAccountConfirmed: true');
    }
    // Recurring schedules do not silently retain the sealed account. Account
    // retention stays explicit opt-in via retainAccountAfterJob +
    // retainAccountConfirmed + retainTtlSeconds, validated by validateScope.
    const sealedAccount = accountRecord ? { id: accountRecord.id, label: accountRecord.label } : undefined;
    const validation = validateScope(scope as ScopeInput, this.catalog, {
      ownership: this.ownershipForDraft(scope as ScopeInput),
      ...(sealedAccount ? { sealedAccount } : {}),
    });
    if (validation.errors.length > 0) throw new ScheduleError(validation.errors.join('; '));
    if (scope.jwtToken !== undefined) {
      const jwt = typeof scope.jwtToken === 'string' ? scope.jwtToken : '';
      if (jwt) {
        const id = `sched-${Date.now().toString(36)}-${crypto.randomBytes(4).toString('hex')}`;
        this.scheduleJwts.set(id, sealValue(this.sessionKey, jwt));
        delete scope.jwtToken;
        return this.finishCreateSchedule(id, input, timing, scope, outputDir, true);
      }
      delete scope.jwtToken;
    }
    const id = `sched-${Date.now().toString(36)}-${crypto.randomBytes(4).toString('hex')}`;
    return this.finishCreateSchedule(id, input, timing, scope, outputDir);
  }

  private finishCreateSchedule(
    id: string,
    input: { name?: unknown },
    timing: ReturnType<typeof validateScheduleTiming>,
    scope: Record<string, unknown>,
    outputDir: string,
    jwtRequired = false,
  ): ScheduleRecord {
    const now = new Date();
    const name = typeof input.name === 'string' && input.name.trim() ? input.name.trim().slice(0, 120) : id;
    const indexDir = path.join(path.resolve(outputDir), '.schedules', id);
    fs.mkdirSync(indexDir, { recursive: true });
    const record: ScheduleRecord = {
      id,
      name,
      ...timing,
      scope: this.sanitizeScheduleScope(scope as ScopeInput),
      createdAt: now.toISOString(),
      updatedAt: now.toISOString(),
      runs: [],
      indexFile: path.join(indexDir, 'index.json'),
      ...(jwtRequired ? { jwtRequired: true } : {}),
    };
    record.nextRunAt = computeNextRunAt(record, now);
    this.schedules.set(id, record);
    this.writeScheduleIndex(record);
    this.writeScheduleRegistry();
    this.ensureSchedulerTimer();
    return record;
  }

  private sanitizeScheduleScope(scope: ScopeInput): ScopeInput {
    const clean: ScopeInput = { ...scope };
    delete clean.accountUsername;
    delete clean.accountPassword;
    delete clean.jwtToken;
    return clean;
  }

  private scheduleFileFor(schedule: ScheduleRecord): string {
    return path.join(path.dirname(schedule.indexFile), 'schedule.json');
  }

  private writeScheduleRegistry(): void {
    const entries = Array.from(this.schedules.values()).map((schedule) => ({
      id: schedule.id,
      file: this.scheduleFileFor(schedule),
    }));
    const payload = {
      schemaVersion: 2,
      note: 'Signed registry of persisted schedule files. No secrets are stored here. Registry and schedule files are verified on load.',
      entries,
    };
    writeJsonAtomic(this.scheduleStoreFile, signObject(payload, this.requireSigningKey()));
  }

  private restoreSchedule(file: string): ScheduleRecord | undefined {
    try {
      const stat = fs.statSync(file);
      if (!stat.isFile()) return undefined;
      const data = JSON.parse(fs.readFileSync(file, 'utf8')) as Record<string, unknown>;
      if (!data || typeof data !== 'object' || Array.isArray(data)) return undefined;
      const trustedKey = this.trustedPublicKeyFor(data);
      if (!trustedKey) {
        this.scheduleLoadIssues.push(`schedule file ${path.basename(file)} rejected: signed by an untrusted key`);
        return undefined;
      }
      const verified = verifySignedObject(data, trustedKey);
      if (!verified.valid) {
        this.scheduleLoadIssues.push(
          `schedule file ${path.basename(file)} rejected: ${verified.reason || 'invalid signature'}`,
        );
        return undefined;
      }
      const id = typeof data.id === 'string' ? data.id : '';
      if (!/^sched-[a-z0-9-]+$/.test(id)) return undefined;
      const rawScope = data.scope;
      if (!rawScope || typeof rawScope !== 'object' || Array.isArray(rawScope)) return undefined;
      const scope = this.sanitizeScheduleScope(rawScope as ScopeInput);
      const outputDir = typeof scope.outputDir === 'string' ? scope.outputDir.trim() : '';
      if (!outputDir || !path.isAbsolute(outputDir)) return undefined;
      const timing = validateScheduleTiming(data);
      const createdAt = typeof data.createdAt === 'string' && data.createdAt ? data.createdAt : new Date().toISOString();
      const updatedAt = typeof data.updatedAt === 'string' && data.updatedAt ? data.updatedAt : createdAt;
      const runs = Array.isArray(data.runs)
        ? data.runs.filter(
            (run): run is ScheduleRunRecord =>
              Boolean(run) &&
              typeof run === 'object' &&
              !Array.isArray(run) &&
              typeof (run as { id?: unknown }).id === 'string' &&
              typeof (run as { scheduledFor?: unknown }).scheduledFor === 'string' &&
              typeof (run as { status?: unknown }).status === 'string',
          )
        : [];
      const rawNext = typeof data.nextRunAt === 'string' ? data.nextRunAt : '';
      const nextRunAt = rawNext && !Number.isNaN(new Date(rawNext).getTime()) ? rawNext : undefined;
      const lastJobId = typeof data.lastJobId === 'string' && data.lastJobId ? data.lastJobId : undefined;
      const name = typeof data.name === 'string' && data.name.trim() ? data.name.trim().slice(0, 120) : id;
      return {
        id,
        name,
        ...timing,
        scope,
        ...(nextRunAt ? { nextRunAt } : {}),
        createdAt,
        updatedAt,
        ...(lastJobId ? { lastJobId } : {}),
        runs,
        indexFile: path.join(path.dirname(file), 'index.json'),
        ...(data.jwtRequired === true ? { jwtRequired: true } : {}),
      };
    } catch {
      return undefined;
    }
  }

  private loadSchedulesFromDisk(): void {
    let raw: string;
    try {
      raw = fs.readFileSync(this.scheduleStoreFile, 'utf8');
    } catch {
      return;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return;
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return;
    const registry = parsed as Record<string, unknown>;
    const trustedKey = this.trustedPublicKeyFor(registry);
    if (!trustedKey) {
      this.scheduleLoadIssues.push('schedule registry rejected: signed by an untrusted key');
      return;
    }
    const verified = verifySignedObject(registry, trustedKey);
    if (!verified.valid) {
      this.scheduleLoadIssues.push(
        `schedule registry rejected: ${verified.reason || 'invalid signature'}`,
      );
      return;
    }
    const entries = registry.entries;
    if (!Array.isArray(entries)) return;
    for (const entry of entries) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
      const expectedId = (entry as { id?: unknown }).id;
      const file = (entry as { file?: unknown }).file;
      if (typeof expectedId !== 'string' || !/^sched-[a-z0-9-]+$/.test(expectedId)) continue;
      if (typeof file !== 'string' || !file.trim() || !path.isAbsolute(file)) continue;
      const schedule = this.restoreSchedule(file);
      if (!schedule) continue;
      if (schedule.id !== expectedId) {
        this.scheduleLoadIssues.push(
          `schedule file ${path.basename(file)} rejected: id does not match registry entry`,
        );
        continue;
      }
      if (!this.schedules.has(schedule.id)) this.schedules.set(schedule.id, schedule);
    }
    if (this.schedules.size > 0) this.ensureSchedulerTimer();
  }

  /** Signatures or ids rejected while loading persisted schedules from disk. */
  getScheduleLoadIssues(): string[] {
    return [...this.scheduleLoadIssues];
  }

  listSchedules(): ScheduleRecord[] {
    return Array.from(this.schedules.values()).sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  }

  getSchedule(id: string): ScheduleRecord {
    const schedule = this.schedules.get(id);
    if (!schedule) throw new ScheduleError('Schedule not found', 404);
    return schedule;
  }

  private ensureSchedulerTimer(): void {
    if (this.schedulerInterval) return;
    this.schedulerInterval = setInterval(() => {
      try {
        this.tickSchedules(new Date());
      } catch {
        // A tick error must not crash the app; the next tick retries.
      }
    }, 15000);
    (this.schedulerInterval as { unref?: () => void }).unref?.();
  }

  private writeScheduleIndex(schedule: ScheduleRecord): void {
    const index = {
      schemaVersion: 2,
      scheduleId: schedule.id,
      name: schedule.name,
      frequency: schedule.frequency,
      windowStart: schedule.windowStart,
      windowEnd: schedule.windowEnd,
      maxDurationSeconds: schedule.maxDurationSeconds,
      nextRunAt: schedule.nextRunAt ?? null,
      updatedAt: schedule.updatedAt,
      note: 'Signed comparable run index. Each run archive is its own job folder under the output directory.',
      runs: schedule.runs,
    };
    writeJsonAtomic(schedule.indexFile, signObject(index, this.requireSigningKey()));
    const persisted = {
      schemaVersion: 2,
      note: 'Signed persisted schedule metadata for restart recovery. No raw credentials or JWT plaintext are stored.',
      id: schedule.id,
      name: schedule.name,
      frequency: schedule.frequency,
      ...(schedule.scheduledAt ? { scheduledAt: schedule.scheduledAt } : {}),
      ...(schedule.timeOfDay ? { timeOfDay: schedule.timeOfDay } : {}),
      ...(schedule.weekday !== undefined ? { weekday: schedule.weekday } : {}),
      ...(schedule.dayOfMonth !== undefined ? { dayOfMonth: schedule.dayOfMonth } : {}),
      windowStart: schedule.windowStart,
      windowEnd: schedule.windowEnd,
      maxDurationSeconds: schedule.maxDurationSeconds,
      scope: this.sanitizeScheduleScope(schedule.scope),
      nextRunAt: schedule.nextRunAt ?? null,
      createdAt: schedule.createdAt,
      updatedAt: schedule.updatedAt,
      ...(schedule.lastJobId ? { lastJobId: schedule.lastJobId } : {}),
      ...(schedule.jwtRequired ? { jwtRequired: true } : {}),
      runs: schedule.runs,
    };
    writeJsonAtomic(this.scheduleFileFor(schedule), signObject(persisted, this.requireSigningKey()));
  }

  // Edits schedule metadata, timing, and optionally the declared scope. The
  // next run is recomputed and both the index and registry are re-signed.
  updateSchedule(
    id: string,
    input: {
      name?: unknown;
      frequency?: unknown;
      scheduledAt?: unknown;
      timeOfDay?: unknown;
      weekday?: unknown;
      dayOfMonth?: unknown;
      windowStart?: unknown;
      windowEnd?: unknown;
      maxDurationSeconds?: unknown;
      scope?: unknown;
    },
  ): ScheduleRecord {
    const schedule = this.getSchedule(id);
    this.requireSigningKey();
    const timing = validateScheduleTiming({
      frequency: input.frequency !== undefined ? input.frequency : schedule.frequency,
      scheduledAt: input.scheduledAt !== undefined ? input.scheduledAt : schedule.scheduledAt,
      timeOfDay: input.timeOfDay !== undefined ? input.timeOfDay : schedule.timeOfDay,
      weekday: input.weekday !== undefined ? input.weekday : schedule.weekday,
      dayOfMonth: input.dayOfMonth !== undefined ? input.dayOfMonth : schedule.dayOfMonth,
      windowStart: input.windowStart !== undefined ? input.windowStart : schedule.windowStart,
      windowEnd: input.windowEnd !== undefined ? input.windowEnd : schedule.windowEnd,
      maxDurationSeconds:
        input.maxDurationSeconds !== undefined ? input.maxDurationSeconds : schedule.maxDurationSeconds,
    });
    let nextScope = this.sanitizeScheduleScope(schedule.scope);
    let jwtRequired = schedule.jwtRequired === true;
    if (input.scope !== undefined) {
      if (!input.scope || typeof input.scope !== 'object' || Array.isArray(input.scope)) {
        throw new ScheduleError('scope must be an object');
      }
      const scope = { ...(input.scope as Record<string, unknown>) };
      const outputDir = typeof scope.outputDir === 'string' ? scope.outputDir.trim() : '';
      if (!outputDir || !path.isAbsolute(outputDir)) {
        throw new ScheduleError('scope.outputDir must be an absolute path');
      }
      const rawUsername = typeof scope.accountUsername === 'string' ? scope.accountUsername.trim() : '';
      const rawPassword = typeof scope.accountPassword === 'string' ? scope.accountPassword : '';
      const accountIdRaw = typeof scope.accountId === 'string' ? scope.accountId.trim() : '';
      if (accountIdRaw && (rawUsername || rawPassword)) {
        throw new ScheduleError('only one test account is allowed per job');
      }
      let accountRecord: SealedAccountRecord | undefined;
      if (rawUsername || rawPassword) {
        if (!rawUsername || !rawPassword) throw new ScheduleError('test account requires both username and password');
        try {
          accountRecord = this.sealCredentials(rawUsername, rawPassword).record;
        } catch (error) {
          if (error instanceof AccountVaultError) throw new ScheduleError(error.message, error.status);
          throw error;
        }
        delete scope.accountUsername;
        delete scope.accountPassword;
        scope.accountId = accountRecord.id;
      } else if (accountIdRaw) {
        accountRecord = this.sealedAccounts.get(accountIdRaw);
        if (!accountRecord) throw new ScheduleError('unknown or expired test account; seal the test account first');
      }
      if (accountRecord && accountRecord.boundJobIds.length > 0 && scope.reuseAccountConfirmed !== true) {
        throw new ScheduleError('schedule reusing a sealed test account requires explicit reuseAccountConfirmed: true');
      }
      const sealedAccount = accountRecord ? { id: accountRecord.id, label: accountRecord.label } : undefined;
      const validation = validateScope(scope as ScopeInput, this.catalog, {
        ownership: this.ownershipForDraft(scope as ScopeInput),
        ...(sealedAccount ? { sealedAccount } : {}),
      });
      if (validation.errors.length > 0) throw new ScheduleError(validation.errors.join('; '));
      const rawJwt = typeof scope.jwtToken === 'string' ? scope.jwtToken : '';
      delete scope.jwtToken;
      if (rawJwt) {
        this.scheduleJwts.set(schedule.id, sealValue(this.sessionKey, rawJwt));
        jwtRequired = true;
      } else if (!schedule.jwtRequired) {
        jwtRequired = false;
      }
      nextScope = this.sanitizeScheduleScope(scope as ScopeInput);
    }
    const now = new Date();
    if (typeof input.name === 'string' && input.name.trim()) {
      schedule.name = input.name.trim().slice(0, 120);
    }
    schedule.frequency = timing.frequency;
    schedule.scheduledAt = timing.scheduledAt;
    schedule.timeOfDay = timing.timeOfDay;
    schedule.weekday = timing.weekday;
    schedule.dayOfMonth = timing.dayOfMonth;
    schedule.windowStart = timing.windowStart;
    schedule.windowEnd = timing.windowEnd;
    schedule.maxDurationSeconds = timing.maxDurationSeconds;
    schedule.scope = nextScope;
    if (jwtRequired) schedule.jwtRequired = true;
    else delete schedule.jwtRequired;
    schedule.nextRunAt = computeNextRunAt(schedule, now);
    schedule.updatedAt = now.toISOString();
    this.writeScheduleIndex(schedule);
    this.writeScheduleRegistry();
    return schedule;
  }

  // Removes a schedule, its persisted files, and its registry entry. An
  // already-running job keeps running under its own max-duration timer.
  deleteSchedule(id: string): { id: string; deleted: true } {
    const schedule = this.getSchedule(id);
    this.requireSigningKey();
    this.schedules.delete(id);
    this.scheduleJwts.delete(id);
    for (const file of [schedule.indexFile, this.scheduleFileFor(schedule)]) {
      try {
        fs.rmSync(file, { force: true });
      } catch {
        // Best effort cleanup of the schedule's own persisted file.
      }
    }
    try {
      fs.rmdirSync(path.dirname(schedule.indexFile));
    } catch {
      // Directory is kept when a concurrent run index still lives there.
    }
    this.writeScheduleRegistry();
    return { id, deleted: true };
  }

  private advanceSchedule(schedule: ScheduleRecord, now: Date): void {
    schedule.nextRunAt = computeNextRunAt(schedule, now);
    schedule.updatedAt = new Date().toISOString();
  }

  private finalizeScheduleRun(schedule: ScheduleRecord, run: ScheduleRunRecord, jobId: string): void {
    // A deleted schedule no longer owns its index file; do not recreate it.
    if (this.schedules.get(schedule.id) !== schedule) return;
    const job = this.jobs.get(jobId);
    if (!job) return;
    run.finishedAt = job.finishedAt ?? new Date().toISOString();
    run.status = job.status === 'completed' || job.status === 'stopped' || job.status === 'failed' ? job.status : 'failed';
    if (job.stopReason) run.reason = job.stopReason;
    if (job.error) run.reason = job.error;
    run.archiveDir = job.jobDir;
    const coverage = buildCoverage(job, this.catalog);
    run.counts = {
      temuan: coverage.filter((row) => row.status === 'TEMUAN').length,
      bersih: coverage.filter((row) => row.status === 'BERSIH').length,
      tidakBisa: coverage.filter((row) => row.status === 'TIDAK BISA DIUJI').length,
      findings: Object.keys(job.lifecycle ?? {}).length,
    };
    run.findingLifecycle = {};
    for (const [findingId, state] of Object.entries(job.lifecycle ?? {})) {
      run.findingLifecycle[findingId] = state.lifecycleStatus;
    }
    schedule.updatedAt = new Date().toISOString();
    this.writeScheduleIndex(schedule);
  }

  // Triggered by the interval timer or by POST /api/schedules/tick. Deterministic
  // tests pass an explicit `now` and call it directly.
  tickSchedules(now = new Date()): { started: ScheduleRunRecord[]; skipped: ScheduleRunRecord[] } {
    const started: ScheduleRunRecord[] = [];
    const skipped: ScheduleRunRecord[] = [];
    for (const schedule of this.schedules.values()) {
      if (!schedule.nextRunAt) continue;
      const due = new Date(schedule.nextRunAt);
      if (Number.isNaN(due.getTime()) || due.getTime() > now.getTime()) continue;
      const slot = schedule.nextRunAt;
      const recordSkipped = (reason: string): void => {
        const run: ScheduleRunRecord = {
          id: `run-${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`,
          scheduleId: schedule.id,
          scheduledFor: slot,
          finishedAt: now.toISOString(),
          status: 'skipped',
          reason,
        };
        schedule.runs.push(run);
        skipped.push(run);
        this.advanceSchedule(schedule, now);
        this.writeScheduleIndex(schedule);
      };
      if (!isWithinWindow(schedule.windowStart, schedule.windowEnd, now)) {
        recordSkipped('outside declared time window');
        continue;
      }
      if (schedule.lastJobId && this.isRunning(schedule.lastJobId)) {
        recordSkipped('previous run still running');
        continue;
      }
      const runScope: Record<string, unknown> = { ...schedule.scope };
      const sealedJwt = this.scheduleJwts.get(schedule.id);
      if (schedule.jwtRequired && !sealedJwt) {
        recordSkipped(
          'sealed JWT from schedule creation is kept in memory only and is no longer available; create a new schedule with jwtToken',
        );
        continue;
      }
      if (sealedJwt) runScope.jwtToken = openValue<string>(this.sessionKey, sealedJwt);
      if (typeof runScope.accountId === 'string' && runScope.accountId) {
        if (!this.sealedAccounts.has(runScope.accountId)) {
          recordSkipped(
            'sealed test account from schedule creation is kept in memory only and is no longer available; create a new schedule with a newly sealed account',
          );
          continue;
        }
        // Confirmation was checked at schedule creation; recurring runs carry it.
        if (schedule.frequency !== 'once' || runScope.reuseAccountConfirmed === true) {
          runScope.reuseAccountConfirmed = true;
        }
        // No silent retention: when the default delete-at-job-end behavior
        // removes the sealed account, the next run skips with a clear reason.
        // Keeping the account requires the explicit opt-in fields declared in
        // the schedule scope.
      }
      const draft = this.createDraft(runScope as ScopeInput);
      if (draft.errors.length > 0 || !draft.job) {
        recordSkipped(`draft rejected: ${draft.errors.join('; ')}`);
        continue;
      }
      const job = draft.job;
      const run: ScheduleRunRecord = {
        id: `run-${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`,
        scheduleId: schedule.id,
        jobId: job.id,
        scheduledFor: slot,
        startedAt: now.toISOString(),
        status: 'running',
      };
      schedule.runs.push(run);
      schedule.lastJobId = job.id;
      started.push(run);
      this.advanceSchedule(schedule, now);
      try {
        this.approve(job.id);
      } catch (error) {
        run.status = 'failed';
        run.reason = errorMessage(error);
        run.finishedAt = new Date().toISOString();
        this.writeScheduleIndex(schedule);
        continue;
      }
      run.archiveDir = job.jobDir;
      this.writeScheduleIndex(schedule);
      const timer = setTimeout(() => {
        const active = this.jobs.get(job.id);
        if (active && this.isRunning(job.id)) {
          active.stopReason = 'Schedule maximum duration reached';
          void this.stop(job.id).catch(() => undefined);
        }
      }, schedule.maxDurationSeconds * 1000);
      (timer as { unref?: () => void }).unref?.();
      this.scheduleTimers.set(run.id, timer);
      void this.waitForJob(job.id).then(() => {
        const pending = this.scheduleTimers.get(run.id);
        if (pending) clearTimeout(pending);
        this.scheduleTimers.delete(run.id);
        this.finalizeScheduleRun(schedule, run, job.id);
      });
    }
    return { started, skipped };
  }

  async waitForScheduleRun(runId: string): Promise<ScheduleRunRecord | undefined> {
    for (const schedule of this.schedules.values()) {
      const run = schedule.runs.find((item) => item.id === runId);
      if (!run) continue;
      if (run.jobId) await this.waitForJob(run.jobId);
      // Allow the finalize microtask to run.
      await Promise.resolve();
      return run;
    }
    return undefined;
  }

  getJob(id: string): Job {
    const job = this.jobs.get(id);
    if (!job) throw new JobNotFoundError();
    return job;
  }

  listJobs(): Job[] {
    return Array.from(this.jobs.values()).sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  isRunning(id: string): boolean {
    return this.runtimes.has(id);
  }

  approve(id: string): Job {
    const job = this.getJob(id);
    if (job.status !== 'draft') {
      throw new JobStateError(`Only a draft job can be approved (current status: ${job.status})`);
    }
    this.start(job);
    return job;
  }

  resume(id: string): Job {
    const job = this.getJob(id);
    if (job.status !== 'stopped' && job.status !== 'failed') {
      throw new JobStateError(`Only a stopped or failed job can be resumed (current status: ${job.status})`);
    }
    if (job.kind === 'http' && job.stats.requestsMade >= job.scope.rateLimit.maxRequests) {
      throw new JobStateError('Request budget is exhausted; create a new draft with a higher approved budget');
    }
    this.start(job);
    return job;
  }

  async stop(id: string): Promise<Job> {
    const job = this.getJob(id);
    const runtime = this.runtimes.get(id);
    if (!runtime || job.status !== 'running') return job;
    job.stopReason = job.stopReason || 'Stopped by user';
    runtime.controller.abort(new StopError());
    if (runtime.promise) await runtime.promise.catch(() => undefined);
    return job;
  }

  async waitForJob(id: string): Promise<Job> {
    const runtime = this.runtimes.get(id);
    if (runtime?.promise) await runtime.promise.catch(() => undefined);
    return this.getJob(id);
  }

  private start(job: Job): void {
    if (this.runtimes.has(job.id)) {
      throw new JobStateError('Job is already running');
    }
    const credentials = this.credentials.get(job.id);
    if (credentials?.sealedAccountId && !this.sealedAccounts.has(credentials.sealedAccountId)) {
      throw new JobStateError('The sealed test account was deleted; create a new draft with the account sealed again');
    }
    const allowed = job.kind === 'http' ? parseAllowedTarget(job.scope.target) : undefined;
    const now = new Date().toISOString();
    job.status = 'running';
    job.approvedAt = job.approvedAt ?? now;
    job.startedAt = job.startedAt ?? now;
    job.finishedAt = undefined;
    job.stopReason = undefined;
    job.error = undefined;
    job.updatedAt = now;
    job.authorization = {
      ...(job.authorization ?? buildAuthorizationProof(job.scope)),
      approvedAt: job.approvedAt,
    };

    try {
      // Create the job folder and initial artifacts before any target traffic so
      // artifact failures stop the job before a request is sent.
      job.jobDir = ensureJobDir(job.scope.outputDir, job.id);
      this.persistArtifacts(job);
    } catch (error) {
      job.status = 'failed';
      job.error = `Could not prepare output folder: ${errorMessage(error)}`;
      job.updatedAt = new Date().toISOString();
      job.finishedAt = job.updatedAt;
      this.releaseJobCredentials(job.id, job);
      throw new Error(job.error);
    }

    const controller = new AbortController();
    const limiter = new RateLimiter(job.scope.rateLimit.requestsPerSecond);
    const runtime: JobRuntime = { controller, limiter, allowed };
    this.runtimes.set(job.id, runtime);
    runtime.promise = this.execute(job, runtime).finally(() => {
      if (this.runtimes.get(job.id) === runtime) this.runtimes.delete(job.id);
    });
  }

  private async execute(job: Job, runtime: JobRuntime): Promise<void> {
    try {
      const ctx = this.createContext(job, job, runtime, { persistOnRequest: true });
      if (job.kind === 'http' && runtime.allowed) {
        runtime.browser = this.browserFactory({
          allowed: runtime.allowed,
          environment: job.scope.environment,
          signal: runtime.controller.signal,
          loginEndpoint: job.scope.loginEndpoint || undefined,
          resolver: this.resolver,
          traffic: this.createBrowserTraffic(ctx, true),
        });
        ctx.browser = runtime.browser;
      }
      if (job.kind === 'http') {
        await this.runHttpModules(ctx, job, runtime);
      } else {
        await runFolderAudit(ctx);
      }
      if (runtime.browser) {
        // Close the per-job browser before publishing the terminal status so
        // no browser process or temporary profile outlives a completed job.
        await runtime.browser.close().catch(() => undefined);
      }
      if (runtime.controller.signal.aborted) throw new StopError();
      job.status = 'completed';
    } catch (error) {
      if (runtime.controller.signal.aborted || error instanceof StopError) {
        job.status = 'stopped';
        job.stopReason = job.stopReason || 'Stopped by user';
      } else if (error instanceof BudgetError) {
        job.status = 'stopped';
        job.stopReason = error.message;
      } else {
        job.status = 'failed';
        job.error = errorMessage(error);
      }
    } finally {
      if (runtime.browser) {
        try {
          await runtime.browser.close();
        } catch {
          // Browser cleanup is best effort and must not hide the job outcome.
        }
      }
      job.updatedAt = new Date().toISOString();
      job.finishedAt = job.updatedAt;
      // Every terminal job end, including a manual stop, applies retention:
      // default delete-at-job-end wipes the sealed account ciphertext now, while
      // explicit opt-in keeps it only until the bounded TTL timer expires. The
      // release happens before the final artifacts are written so job.json,
      // report, and manifest carry the purge/expiry metadata. No plaintext
      // credential ever reaches disk.
      if (job.status === 'completed' || job.status === 'failed' || job.status === 'stopped') {
        this.releaseJobCredentials(job.id, job);
      }
      try {
        this.persistArtifacts(job);
      } catch (error) {
        job.status = 'failed';
        job.error = `Could not write job artifacts: ${errorMessage(error)}`;
      }
    }
  }

  private async runHttpModules(ctx: AuditContext, job: Job, runtime: JobRuntime): Promise<void> {
    const signal = runtime.controller.signal;
    for (const check of this.catalog.checks) {
      if (check.otomasi !== 'otomatis') continue;
      if (job.results[check.id]) continue;
      if (signal.aborted) throw new StopError();
      const mod = this.registry.get(check.id);
      if (!mod) {
        await ctx.record({
          checkId: check.id,
          status: 'TIDAK BISA DIUJI',
          ranAt: new Date().toISOString(),
          summary: 'No module is registered for this automatic check',
          reason: 'No module is registered for this automatic check',
          notes: [],
          evidence: [],
        });
        continue;
      }

      let prereqOk = false;
      let prereqError: string | undefined;
      try {
        prereqOk = mod.prasyarat(ctx) === true;
      } catch (error) {
        prereqError = errorMessage(error);
      }
      if (!prereqOk) {
        let detail: string;
        if (prereqError) {
          detail = `Prerequisite evaluation failed: ${prereqError}`;
        } else {
          let extra: string | undefined;
          try {
            extra = mod.prasyaratDetail?.(ctx);
          } catch {
            extra = undefined;
          }
          detail = extra || check.prasyarat || 'Prerequisite not met';
        }
        await ctx.record({
          checkId: check.id,
          status: 'TIDAK BISA DIUJI',
          ranAt: new Date().toISOString(),
          summary: detail,
          reason: detail,
          notes: [],
          evidence: [],
        });
        continue;
      }

      let moduleResult: ModuleResult;
      try {
        ctx.currentCheckId = check.id;
        moduleResult = await mod.run(ctx);
      } catch (error) {
        if (isControlError(error)) throw error;
        const message = errorMessage(error);
        await ctx.record({
          checkId: check.id,
          status: 'TIDAK BISA DIUJI',
          ranAt: new Date().toISOString(),
          summary: `Check module error: ${message}`,
          reason: `Check module error: ${message}`,
          notes: [],
          evidence: [],
        });
        continue;
      }

      const status =
        moduleResult.status === 'TEMUAN' || moduleResult.status === 'BERSIH' || moduleResult.status === 'TIDAK BISA DIUJI'
          ? moduleResult.status
          : 'TIDAK BISA DIUJI';
      const result: CheckResult = {
        checkId: check.id,
        status,
        ranAt: new Date().toISOString(),
        summary: moduleResult.detail,
        notes: moduleResult.notes ?? [],
        evidence: moduleResult.evidence ?? [],
        ...(moduleResult.reason ? { reason: moduleResult.reason } : {}),
      };
      await ctx.record(result);
    }
  }

  private createBrowserTraffic(ctx: AuditContext, persistOnRequest: boolean): BrowserTraffic {
    return {
      acquire: async () => {
        await ctx.acquireRequest();
      },
      start: (request): BrowserTrafficHandle => {
        const entry: RequestLogEntry = {
          time: new Date().toISOString(),
          method: request.method,
          url: sanitizeUrlForLog(request.url, ctx.secrets),
          ...(ctx.currentCheckId ? { checkId: ctx.currentCheckId } : {}),
          kind: 'browser',
          source: 'browser',
        };
        ctx.job.logs.push(entry);
        const startedAt = Date.now();
        let finished = false;
        const apply = (patch?: BrowserTrafficPatch): void => {
          if (!patch) return;
          if (typeof patch.status === 'number') entry.status = patch.status;
          if (typeof patch.ms === 'number') entry.ms = patch.ms;
          if (typeof patch.error === 'string' && patch.error.length > 0) entry.error = patch.error;
        };
        return {
          update: (patch) => {
            if (finished) return;
            apply(patch);
          },
          finish: (patch) => {
            if (finished) return;
            finished = true;
            apply(patch);
            if (entry.ms === undefined) entry.ms = Date.now() - startedAt;
            if (persistOnRequest) void ctx.persist().catch(() => undefined);
          },
        };
      },
    };
  }

  private createContext(
    jobRun: Job,
    artifactJob: Job,
    runtime: ContextRuntime,
    options: { persistOnRequest: boolean },
  ): AuditContext {
    const catalog = this.catalog;
    const jobCredentials = this.credentials.get(artifactJob.id);
    let account: TestAccountSecret | undefined;
    let jwtToken: string | undefined;
    const secrets: string[] = [];
    if (jobCredentials?.sealedAccountId) {
      const record = this.sealedAccounts.get(jobCredentials.sealedAccountId);
      if (record) {
        account = openValue<TestAccountSecret>(this.sessionKey, record);
        if (account.username) secrets.push(account.username);
        if (account.password) secrets.push(account.password);
      }
    }
    if (jobCredentials?.sealedJwt) {
      jwtToken = openValue<string>(this.sessionKey, jobCredentials.sealedJwt);
      if (jwtToken) secrets.push(jwtToken);
    }
    const { controller, limiter, allowed, browser } = runtime;
    const signal = controller.signal;
    const observations: ObservedResponse[] = [];
    const cache = new Map<string, Promise<unknown>>();
    const pushWafObservation = (observation: WafObservation): void => {
      const list = artifactJob.wafObservations ?? (artifactJob.wafObservations = []);
      const key = (item: WafObservation): string =>
        `${item.checkId}|${item.url}|${item.status}|${item.classification}`;
      if (list.some((item) => key(item) === key(observation))) return;
      if (list.length >= 500) return;
      list.push(observation);
    };
    const noteRenderedPage = (input: {
      checkId: string;
      url: string;
      html: string;
      status?: number;
      headers?: Array<[string, string]> | Record<string, string | string[] | undefined>;
    }): void => {
      const assessment = classifyRenderedPage({
        status: input.status ?? 200,
        headers: input.headers ?? [],
        html: input.html,
      });
      if (!assessment.blocked) return;
      pushWafObservation({
        checkId: input.checkId,
        url: sanitizeUrlForLog(input.url, secrets),
        status: assessment.status,
        classification: assessment.classification,
        blocked: true,
        reason: assessment.reason,
        at: new Date().toISOString(),
      });
    };

    const persist = async (): Promise<void> => {
      if (!options.persistOnRequest) return;
      artifactJob.updatedAt = new Date().toISOString();
      this.persistArtifacts(artifactJob);
    };

    const acquireRequest = async (): Promise<void> => {
      if (signal.aborted) throw new StopError();
      await limiter.wait(signal);
      if (signal.aborted) throw new StopError();
      if (jobRun.stats.requestsMade >= jobRun.scope.rateLimit.maxRequests) {
        throw new BudgetError(`Request budget reached (${jobRun.scope.rateLimit.maxRequests} requests)`);
      }
      jobRun.stats.requestsMade += 1;
    };

    const request = async (req: AuditRequestOptions): Promise<AuditRequestResult> => {
      if (!allowed) throw new Error('HTTP target is not configured');
      if (signal.aborted) throw new StopError();
      const method = req.method ?? 'GET';
      if (method !== 'GET' && method !== 'OPTIONS' && method !== 'POST') {
        throw new ScopeError('Only GET and OPTIONS are allowed, plus C1/C2 POST to the declared login endpoint');
      }

      if (method === 'POST') {
        const loginPath = artifactJob.scope.loginEndpoint;
        const attempt = req.loginAttempt;
        if (!attempt || (attempt !== 'C1' && attempt !== 'C2') || req.checkId !== attempt) {
          throw new ScopeError('Only C1 and C2 may POST, and only to the declared login endpoint');
        }
        if (!loginPath) throw new ScopeError('Login endpoint is not declared in SCOPE');
        const targetUrl = validateUrlAgainstTarget(allowed, buildTargetUrl(allowed, req.path));
        const loginUrl = validateUrlAgainstTarget(allowed, buildTargetUrl(allowed, loginPath));
        if (targetUrl.origin !== loginUrl.origin || targetUrl.pathname !== loginUrl.pathname || targetUrl.search !== loginUrl.search) {
          throw new ScopeError('POST path is not the declared login endpoint');
        }
      }

      let currentUrl = validateUrlAgainstTarget(allowed, buildTargetUrl(allowed, req.path)).toString();
      const initialUrl = currentUrl;
      let currentMethod: 'GET' | 'OPTIONS' | 'POST' = method;
      let currentBody = req.body;
      const redirects: RedirectObservation[] = [];
      const initialHeaders = { ...(req.headers ?? {}) };

      for (let hop = 0; ; hop += 1) {
        if (signal.aborted) throw new StopError();
        await acquireRequest();
        if (signal.aborted) throw new StopError();

        const logEntry = {
          time: new Date().toISOString(),
          method: currentMethod,
          url: sanitizeUrlForLog(currentUrl, secrets),
          checkId: req.checkId,
          kind: 'http' as const,
        };
        jobRun.logs.push({ ...logEntry });
        const storedLog = jobRun.logs[jobRun.logs.length - 1];

        const started = Date.now();
        let response: PinnedResponse;
        try {
          response = await sendPinnedRequest({
            allowed,
            url: currentUrl,
            method: currentMethod,
            headers: req.headers,
            body: currentBody,
            timeoutMs: REQUEST_TIMEOUT_MS,
            maxBytes: MAX_RESPONSE_BYTES,
            signal,
            follow: false,
            maxRedirects: 0,
            resolver: this.resolver,
          });
        } catch (error) {
          storedLog.ms = Date.now() - started;
          storedLog.error = signal.aborted ? 'stopped' : errorMessage(error);
          try {
            await persist();
          } catch {
            // The original request error is the useful failure to report.
          }
          throw error;
        }

        storedLog.status = response.status;
        storedLog.ms = response.durationMs;

        const waf = classifyWafResponse({
          status: response.status,
          headers: response.headerEntries,
          bodyText: response.body.toString('utf8'),
        });
        if (waf.classification !== 'none') {
          const contentType = getHeader(response.headerEntries, 'content-type');
          pushWafObservation({
            checkId: req.checkId,
            url: sanitizeUrlForLog(currentUrl, secrets),
            status: response.status,
            classification: waf.classification,
            blocked: waf.blocked,
            reason: waf.reason,
            at: new Date().toISOString(),
            ...(typeof contentType === 'string' && contentType ? { contentType } : {}),
          });
        }

        for (const cookie of parseSetCookies(response.setCookies)) {
          if (!artifactJob.cookieObservations.some((item) => item.sanitized === cookie.sanitized)) {
            artifactJob.cookieObservations.push(cookie);
          }
        }
        if (observations.length < 2000) {
          observations.push({
            url: sanitizeUrlForLog(currentUrl, secrets),
            method: currentMethod,
            status: response.status,
            headerEntries: sanitizeHeaderEntries(response.headerEntries),
            bodyText: response.body.toString('utf8'),
            checkId: req.checkId,
          });
        }
        await persist();

        if (!isRedirectResponse(response)) {
          response.redirects = [...redirects];
          return { url: initialUrl, method, requestHeaders: initialHeaders, response };
        }

        const location = getHeader(response.headerEntries, 'location') as string;
        let nextUrl = location;
        let allowedHop = false;
        try {
          nextUrl = new URL(location, currentUrl).toString();
          validateUrlAgainstTarget(allowed, nextUrl);
          allowedHop = true;
        } catch {
          allowedHop = false;
        }
        redirects.push({
          from: sanitizeUrlForLog(currentUrl, secrets),
          location: sanitizeUrlForLog(nextUrl, secrets),
          allowed: allowedHop,
        });

        // POST requests never follow redirects, so every POST stays on the
        // declared login endpoint.
        if (!req.follow || !allowedHop || hop >= MAX_REDIRECTS || currentMethod === 'POST') {
          response.redirects = [...redirects];
          return { url: initialUrl, method, requestHeaders: initialHeaders, response };
        }

        if (response.status === 303 || ((response.status === 301 || response.status === 302) && currentMethod === 'POST')) {
          currentMethod = 'GET';
          currentBody = undefined;
        }
        currentUrl = nextUrl;
      }
    };

    const record = async (result: CheckResult): Promise<void> => {
      const redacted = redactEvidenceDeep(result, secrets);
      const blocked = (artifactJob.wafObservations ?? []).filter(
        (item) => item.checkId === result.checkId && item.blocked,
      );
      let safe: CheckResult = redacted;
      if (blocked.length > 0 && redacted.status !== 'TIDAK BISA DIUJI') {
        const latest = blocked[blocked.length - 1];
        const reason = `WAF/challenge response blocked (${latest.classification} at HTTP ${latest.status}); the response cannot support a ${redacted.status} conclusion`;
        safe = {
          ...redacted,
          status: 'TIDAK BISA DIUJI',
          reason,
          notes: [...redacted.notes, reason],
        };
      }
      artifactJob.results[result.checkId] = safe;
      await persist();
    };

    const getCached = async <T>(key: string, loader: () => Promise<T>): Promise<T> => {
      let pending = cache.get(key) as Promise<T> | undefined;
      if (!pending) {
        pending = loader();
        cache.set(key, pending);
      }
      return pending;
    };

    return {
      job: jobRun,
      catalog,
      paths: this.paths,
      baseline: this.baseline,
      signal,
      allowed,
      account,
      jwtToken,
      secrets,
      observations,
      request,
      acquireRequest,
      record,
      noteRenderedPage,
      persist,
      getCached,
      resolver: this.resolver,
      browser,
    };
  }

  private persistArtifacts(job: Job): void {
    const findings = buildFindings(job, this.catalog, this.guidance);
    const store = readLifecycleStore(job.scope.outputDir);
    const hadRecords = Object.keys(store).length > 0;
    reconcileLifecycle(job, findings, store);
    if (hadRecords || findings.length > 0) {
      writeLifecycleStore(job.scope.outputDir, store);
    }
    const secrets = this.secretsForJob(job.id);
    if (job.scope.testAccountsProvided && !job.scope.testAccountLabel) {
      job.scope.testAccountLabel = this.credentials.get(job.id)?.accountLabel ?? this.redactionRefs.get(job.id)?.accountLabel;
    }
    writeJobArtifacts(job, this.catalog, {
      secrets,
      guidance: this.guidance,
      guidanceSha256: this.guidanceSha256,
      signingKey: this.signingKey,
      stateDir: this.stateDir,
      catalogCopies: this.catalogCopies,
    });
  }

  // Manual checks are recorded only after the job has been approved and is not
  // running. Every field is user-supplied; nothing is auto-filled or bulk-set.
  saveManual(jobId: string, checkId: string, input: Record<string, unknown>): Job {
    const job = this.getJob(jobId);
    if (job.status === 'draft') {
      throw new JobStateError('Approve and start the job before recording manual checks');
    }
    if (job.status === 'running') {
      throw new JobStateError('Wait for the running job to finish before recording manual checks');
    }
    const check = this.catalog.checks.find((item) => item.id === checkId);
    if (!check) throw new JobStateError(`Unknown catalog check: ${checkId}`);
    const isManual = check.otomasi === 'manual';
    const isJ2 = check.id === 'J2';
    if (!isManual && !isJ2) {
      throw new JobStateError('Only manual catalog checks can be recorded manually');
    }

    const rawStatus = typeof input.status === 'string' ? input.status.trim() : '';
    const status = rawStatus as ManualStatus;
    if (!MANUAL_STATUSES.has(status)) {
      throw new JobStateError('Manual status must be Belum, TEMUAN, BERSIH, or TIDAK BISA DIUJI');
    }

    if (status === 'Belum') {
      delete job.manual[checkId];
      job.updatedAt = new Date().toISOString();
      this.persistArtifacts(job);
      return job;
    }

    if (isJ2 && !canFillJ2(job)) {
      throw new JobStateError('J2 can only be filled when F1 or F2 is TEMUAN and the users-table dump was reached');
    }

    const evidence = this.redactEvidenceForJob(jobId, clipText(input.evidence));
    if ((status === 'TEMUAN' || status === 'BERSIH') && evidence.length === 0) {
      throw new JobStateError('Evidence text is mandatory for TEMUAN and BERSIH manual checks');
    }
    const notes = this.redactEvidenceForJob(jobId, clipText(input.notes));
    const suggestedFix = this.redactEvidenceForJob(jobId, clipText(input.suggestedFix));
    const dumpedUsersTable = Boolean(input.dumpedUsersTable) && status === 'TEMUAN' && (checkId === 'F1' || checkId === 'F2' || isJ2);

    const entry: ManualEntry = {
      checkId,
      status,
      evidence,
      notes,
      updatedAt: new Date().toISOString(),
      ...(suggestedFix ? { suggestedFix } : {}),
      ...(dumpedUsersTable ? { dumpedUsersTable: true } : {}),
    };
    job.manual[checkId] = entry;
    job.updatedAt = entry.updatedAt;
    this.persistArtifacts(job);
    return job;
  }

  markFindingFixed(jobId: string, findingId: string): Job {
    const job = this.getJob(jobId);
    if (job.status === 'draft' || job.status === 'running') {
      throw new JobStateError('Wait for the job to finish before marking a finding fixed');
    }
    if (!/^[A-Z]\d+-[0-9a-f]{8}$/.test(findingId)) {
      throw new JobStateError('Invalid finding id');
    }
    const store = readLifecycleStore(job.scope.outputDir);
    let record = store[findingId];
    if (!record) {
      this.persistArtifacts(job);
      record = readLifecycleStore(job.scope.outputDir)[findingId];
    }
    if (!record) throw new JobStateError('Finding not found in the lifecycle store');
    const now = new Date().toISOString();
    const next = markFindingFixedRecord(record, now);
    store[findingId] = next;
    writeLifecycleStore(job.scope.outputDir, store);
    job.lifecycle = job.lifecycle ?? {};
    job.lifecycle[findingId] = {
      lifecycleStatus: next.status,
      ...(next.fixMarkedAt ? { fixMarkedAt: next.fixMarkedAt } : {}),
      firstSeenAt: next.firstSeenAt,
      lastSeenAt: next.lastSeenAt,
    };
    job.updatedAt = now;
    this.persistArtifacts(job);
    return job;
  }

  async retest(jobId: string, input: RetestInput): Promise<Job> {
    const job = this.getJob(jobId);
    if (job.status === 'draft' || job.status === 'running') {
      throw new JobStateError('Wait for the job to finish before running a retest');
    }
    const findingId = typeof input.findingId === 'string' ? input.findingId.trim() : '';
    if (!/^[A-Z]\d+-[0-9a-f]{8}$/.test(findingId)) {
      throw new JobStateError('Invalid finding id');
    }
    const mode = input.mode === 'auto' ? 'auto' : input.mode === 'manual' ? 'manual' : null;
    if (!mode) throw new JobStateError('Retest mode must be auto or manual');

    const storeBefore = readLifecycleStore(job.scope.outputDir);
    const record = storeBefore[findingId];
    if (!record) throw new JobStateError('Finding not found in the lifecycle store');
    if (record.status !== 'DIPERBAIKI' && record.status !== 'DIUJI_ULANG') {
      throw new JobStateError(
        record.status === 'DITEMUKAN' || record.status === 'DIBUKA_LAGI'
          ? 'Mark the finding fixed before running a retest'
          : `Retest is not available from lifecycle status ${record.status}`,
      );
    }

    const now = new Date().toISOString();
    let status: RetestRecord['status'] = 'ERROR';
    let detail = '';
    let evidenceText: string | undefined;
    let modeUsed: 'auto' | 'manual' = mode;

    if (mode === 'manual') {
      const rawStatus = typeof input.status === 'string' ? input.status.trim() : '';
      if (!RETEST_STATUSES.has(rawStatus)) {
        throw new JobStateError('Manual retest status must be BERSIH, TEMUAN, or TIDAK BISA DIUJI');
      }
      const evidence = this.redactEvidenceForJob(jobId, clipText(input.evidence));
      if ((rawStatus === 'BERSIH' || rawStatus === 'TEMUAN') && evidence.length === 0) {
        throw new JobStateError('Evidence text is mandatory for a clean or reopening manual retest');
      }
      status = rawStatus as RetestRecord['status'];
      detail =
        evidence ||
        this.redactEvidenceForJob(jobId, clipText(input.notes)) ||
        `Manual retest recorded as ${status}`;
      if (evidence) evidenceText = evidence;
    } else {
      const module = this.registry.get(record.checkId);
      if (!module) {
        throw new JobStateError(`Automatic retest is not available for check ${record.checkId}; use a manual retest with evidence`);
      }
      if (job.kind !== 'http') {
        throw new JobStateError('Automatic retest is not available for a folder job');
      }
      const allowed = parseAllowedTarget(job.scope.target);
      const controller = new AbortController();
      const limiter = new RateLimiter(job.scope.rateLimit.requestsPerSecond);
      const retestJob: Job = {
        ...job,
        logs: [],
        cookieObservations: [],
        results: {},
        stats: job.stats,
      };
      const retestRuntime: ContextRuntime = { controller, limiter, allowed };
      const ctx = this.createContext(retestJob, job, retestRuntime, { persistOnRequest: false });
      const browser = this.browserFactory({
        allowed,
        environment: job.scope.environment,
        signal: controller.signal,
        loginEndpoint: job.scope.loginEndpoint || undefined,
        resolver: this.resolver,
        traffic: this.createBrowserTraffic(ctx, false),
      });
      retestRuntime.browser = browser;
      ctx.browser = browser;
      try {
        let prereqOk = false;
        try {
          prereqOk = module.prasyarat(ctx) === true;
        } catch {
          prereqOk = false;
        }
        if (!prereqOk) {
          let extra: string | undefined;
          try {
            extra = module.prasyaratDetail?.(ctx);
          } catch {
            extra = undefined;
          }
          status = 'TIDAK BISA DIUJI';
          detail = extra || 'Prerequisite not met for automatic retest';
        } else {
          try {
            ctx.currentCheckId = record.checkId;
            const result: ModuleResult = await module.run(ctx);
            status = result.status;
            detail = result.detail;
          } catch (error) {
            status = 'ERROR';
            detail = `Retest error: ${errorMessage(error)}`;
          }
        }
      } finally {
        await browser.close().catch(() => undefined);
      }
      job.logs.push(...retestJob.logs);
    }

    const retestRecord: RetestRecord = {
      id: newRetestId(),
      findingId,
      checkId: record.checkId,
      ranAt: now,
      mode: modeUsed,
      status,
      detail: this.redactEvidenceForJob(jobId, detail),
      ...(evidenceText ? { evidenceText: this.redactEvidenceForJob(jobId, evidenceText) } : {}),
    };
    job.retests = [...(job.retests ?? []), retestRecord];

    if (status === 'BERSIH' || status === 'TEMUAN') {
      const store = readLifecycleStore(job.scope.outputDir);
      const current = store[findingId] ?? record;
      const next = applyRetestOutcome(current, status, now);
      store[findingId] = next;
      writeLifecycleStore(job.scope.outputDir, store);
      job.lifecycle = job.lifecycle ?? {};
      job.lifecycle[findingId] = {
        lifecycleStatus: next.status,
        ...(next.verifiedAt ? { verifiedAt: next.verifiedAt } : {}),
        ...(next.fixMarkedAt ? { fixMarkedAt: next.fixMarkedAt } : {}),
        firstSeenAt: next.firstSeenAt,
        lastSeenAt: next.lastSeenAt,
      };
    }

    job.updatedAt = now;
    this.persistArtifacts(job);
    return job;
  }

  private ensureArtifacts(job: Job): void {
    if (!job.jobDir) {
      job.jobDir = ensureJobDir(job.scope.outputDir, job.id);
    }
    this.persistArtifacts(job);
  }

  // Re-verifies the job's evidence bundle on disk without rewriting it.
  verifyJobBundle(jobId: string): BundleVerification & { jobId: string; bundleDir?: string; trustedKeyIds: string[] } {
    const job = this.getJob(jobId);
    if (job.status === 'draft') throw new JobStateError('Artifacts do not exist for a draft job');
    if (!job.jobDir || !fs.existsSync(path.join(job.jobDir, 'manifest.json'))) this.ensureArtifacts(job);
    const trustedKeys = listTrustedKeys(this.stateDir);
    const result = verifyJobArtifacts(job.jobDir as string, {
      ...(trustedKeys.length > 0 ? { trustedKeys } : {}),
    });
    return { jobId, bundleDir: job.jobDir, trustedKeyIds: trustedKeys.map((key) => key.keyId), ...result };
  }

  // Explicit sign action: signs the current bundle with the active key without
  // rewriting report.md, findings.md, or job.json. Also signs a bundle that was
  // written unsigned after key loss. Refuses if files no longer match the
  // manifest hashes.
  signJobBundle(jobId: string): BundleVerification & { jobId: string; bundleDir?: string; trustedKeyIds: string[] } {
    const job = this.getJob(jobId);
    if (job.status === 'draft') throw new JobStateError('Artifacts do not exist for a draft job');
    if (!this.signingKey) {
      throw new JobStateError('No signing key is available; create a signing key before signing a bundle');
    }
    if (!job.jobDir) job.jobDir = ensureJobDir(job.scope.outputDir, job.id);
    if (!fs.existsSync(path.join(job.jobDir, 'manifest.json'))) this.persistArtifacts(job);
    try {
      signJobBundleArtifacts(job.jobDir, this.signingKey);
    } catch (error) {
      throw new JobStateError(errorMessage(error));
    }
    return this.verifyJobBundle(jobId);
  }

  readArtifact(jobId: string, fileName: string): { body: Buffer; fileName: string } {
    if (!isAllowedArtifact(fileName)) throw new JobStateError('Unknown artifact');
    const job = this.getJob(jobId);
    if (job.status === 'draft') throw new JobStateError('Artifacts do not exist for a draft job');
    if (!job.jobDir) job.jobDir = ensureJobDir(job.scope.outputDir, job.id);
    const file = path.join(job.jobDir, ...fileName.split('/'));
    // Reading an artifact must not rewrite the signed bundle; persist only
    // when the requested file is genuinely missing.
    if (!fs.existsSync(file)) this.persistArtifacts(job);
    if (!fs.existsSync(file)) throw new JobStateError('Artifact not found');
    return { body: fs.readFileSync(file), fileName };
  }

  readFixPrompts(jobId: string): { combined: string; prompts: Record<string, string> } {
    const job = this.getJob(jobId);
    if (job.status === 'draft') throw new JobStateError('Fix prompts do not exist for a draft job');
    if (!job.jobDir || !fs.existsSync(path.join(job.jobDir, 'fix-prompts.md'))) this.ensureArtifacts(job);
    const prompts: Record<string, string> = {};
    const dir = path.join(job.jobDir as string, 'fix-prompts');
    if (fs.existsSync(dir)) {
      for (const name of fs.readdirSync(dir).sort()) {
        if (!name.endsWith('.md')) continue;
        prompts[name.slice(0, -3)] = fs.readFileSync(path.join(dir, name), 'utf8');
      }
    }
    const combined = job.fixPromptsPath && fs.existsSync(job.fixPromptsPath) ? fs.readFileSync(job.fixPromptsPath, 'utf8') : '';
    return { combined, prompts };
  }
}

export type { ModuleResult };
