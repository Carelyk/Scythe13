import type { WafObservation } from './waf';

export type CoverageStatus = 'TEMUAN' | 'BERSIH' | 'TIDAK BISA DIUJI';

export type ManualStatus = 'Belum' | 'TEMUAN' | 'BERSIH' | 'TIDAK BISA DIUJI';

export type Otomasi = 'otomatis' | 'manual' | 'tidak_bisa';

export type Kategori = 'A' | 'B' | 'C' | 'D' | 'E' | 'F' | 'G' | 'H' | 'I' | 'J' | 'K' | 'L';

export type Environment = 'lab' | 'staging' | 'production';

export type LifecycleStatus = 'DITEMUKAN' | 'DIPERBAIKI' | 'DIUJI_ULANG' | 'TERVERIFIKASI' | 'DIBUKA_LAGI';

export interface SeverityDefault {
  level: 'Low' | 'Medium' | 'High' | 'Critical';
  cvss_score: number;
}

// Field names follow the packaged catalog schema exactly. Do not rename them
// without a mapping step in catalog.ts.
export interface CatalogCheck {
  id: string;
  kategori: Kategori;
  titik_uji: string;
  otomasi: Otomasi;
  metode: string;
  prasyarat: string;
  kriteria_temuan: string;
  kriteria_bersih: string;
  severity_default: SeverityDefault | null;
  catatan_severity: string | null;
}

export interface Catalog {
  versi: string;
  keterangan?: string;
  nilai_otomasi?: Record<string, string>;
  checks: CatalogCheck[];
}

export interface CatalogPaths {
  keterangan?: string;
  versi_lama: string[];
  file_sensitif: string[];
  direktori: string[];
  probe_error: string[];
  api: string[];
  robots: string[];
  endpoint_lama: string[];
  dokumen: string[];
  [key: string]: unknown;
}

export interface DependencyBaseline {
  keterangan?: string;
  diperbarui?: string;
  catatan?: string;
  library: Record<string, string>;
}

export interface GuidanceEntry {
  rootCause?: string;
  suggestedFix?: string;
  whereToLook?: string;
  cwe?: string;
}

export interface GuidanceCatalog {
  keterangan?: string;
  checks: Record<string, GuidanceEntry>;
}

export interface OwnershipProof {
  domain: string;
  method: 'dns_txt' | 'well_known' | 'local_declaration';
  verifiedAt: string;
  expiresAt: string | null;
  tokenHash: string | null;
  tokenHashPrefix?: string;
}

export interface RateLimitScope {
  requestsPerSecond: number;
  maxRequests: number;
  explicitRaise: boolean;
}

export interface ScopeRecord {
  owner: string;
  /** Person or role that granted authorization for this test (defaults to owner). */
  authorizedBy?: string;
  target: string;
  exclusions: string;
  environment: Environment;
  timeWindow: string;
  allowedTechniques: string;
  rateLimit: RateLimitScope;
  loginEndpoint: string;
  allowLoginBurst: boolean;
  testAccountsProvided: boolean;
  /** Non-secret label shown in place of the sealed test account identity. */
  testAccountLabel?: string;
  jwtProvided: boolean;
  extraPaths: string[];
  outputDir: string;
  stopConditions: string;
  rawEvidence: boolean;
  localOwnershipDeclared: boolean;
  ownership?: OwnershipProof;
  /**
   * Explicit opt-in to keep the sealed account after the job ends. Requires
   * retainAccountConfirmed and a bounded retainTtlSeconds.
   */
  retainAccountAfterJob?: boolean;
  retainAccountConfirmed?: boolean;
  retainTtlSeconds?: number;
}

export interface AuthorizationProof {
  owner: string;
  /** Explicit person or role that granted permission to test. */
  authorizedBy: string;
  target: string;
  environment: Environment;
  authorizationBasis: string;
  exclusions: string;
  timeWindow: string;
  allowedTechniques: string;
  stopConditions: string;
  rateLimit: RateLimitScope;
  ownership?: OwnershipProof;
  declaredAt: string;
  approvedAt?: string;
  /** Declaration status only; this app does not verify third-party authorization. */
  verificationStatus: 'declared_not_verified';
  thirdPartyVerified: boolean;
  statement: string;
}

export interface RetentionRecord {
  retainAccountAfterJob: boolean;
  confirmed: boolean;
  ttlSeconds: number | null;
  accountLabel?: string;
  startedAt?: string;
  expiresAt?: string | null;
  purgedAt?: string;
  purgeReason?: string;
}

export interface PreflightItem {
  id: string;
  label: string;
  ready: boolean;
  detail: string;
}

export interface PlanCheck {
  id: string;
  kategori: Kategori;
  titik_uji: string;
  otomasi: Otomasi;
  metode: string;
  prasyarat: string;
  planned: 'dijalankan' | 'manual' | 'TIDAK BISA DIUJI';
  plannedReason: string;
}

export interface NotTestableItem {
  id: string;
  titik_uji: string;
  reason: string;
}

export interface Plan {
  kind: 'http' | 'folder';
  target: string;
  checks: PlanCheck[];
  /** Consolidated list of checks that will not run, with the reason. */
  notTestable?: NotTestableItem[];
  limits: {
    requestsPerSecond: number;
    maxRequests: number;
    timeoutMs: number;
    maxResponseBytes: number;
  };
  estimatedMaxRequests: number;
  preflight: PreflightItem[];
  requiresApproval: true;
}

export interface EvidenceRequest {
  method: string;
  url: string;
  headers: Record<string, string>;
}

export interface EvidenceResponse {
  status: number;
  headers: Array<[string, string]>;
  signature?: string;
  note?: string;
  bodyExcerpt?: string;
}

export interface EvidenceItem {
  label: string;
  request: EvidenceRequest;
  response?: EvidenceResponse;
  observation?: string;
}

export interface CheckResult {
  checkId: string;
  status: CoverageStatus;
  ranAt: string;
  summary: string;
  reason?: string;
  notes: string[];
  evidence: EvidenceItem[];
}

export interface RequestLogEntry {
  time: string;
  method: string;
  url: string;
  checkId?: string;
  status?: number;
  ms?: number;
  error?: string;
  kind?: 'http' | 'tls' | 'browser';
  /** Present only for requests made by the headless browser transport. */
  source?: 'browser';
}

export interface FolderCandidate {
  patternId: string;
  pattern: string;
  mappedCheck: string;
  path: string;
  line: number;
  reason: string;
}

export interface CookieObservation {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string | null;
  sanitized: string;
}

export interface FolderAuditResult {
  ranAt: string;
  scannedFiles: number;
  scannedBytes: number;
  truncated: boolean;
  skipped: {
    dirs: number;
    symlinks: number;
    binary: number;
    tooLarge: number;
    limited: number;
  };
  manifests: string[];
  candidates: FolderCandidate[];
}

export interface ManualEntry {
  checkId: string;
  status: ManualStatus;
  evidence: string;
  notes: string;
  suggestedFix?: string;
  dumpedUsersTable?: boolean;
  updatedAt: string;
}

export interface RetestRecord {
  id: string;
  findingId: string;
  checkId: string;
  ranAt: string;
  mode: 'auto' | 'manual';
  status: CoverageStatus | 'ERROR';
  detail: string;
  evidenceText?: string;
}

export type JobStatus = 'draft' | 'running' | 'completed' | 'stopped' | 'failed';

export interface Job {
  schemaVersion: 2;
  id: string;
  catalogSha256: string;
  pathsSha256: string;
  baselineSha256: string;
  createdAt: string;
  updatedAt: string;
  status: JobStatus;
  kind: 'http' | 'folder';
  scope: ScopeRecord;
  plan: Plan;
  approvedAt?: string;
  startedAt?: string;
  finishedAt?: string;
  stopReason?: string;
  error?: string;
  stats: {
    requestsMade: number;
  };
  results: Record<string, CheckResult>;
  manual: Record<string, ManualEntry>;
  cookieObservations: CookieObservation[];
  folder?: FolderAuditResult;
  logs: RequestLogEntry[];
  retests?: RetestRecord[];
  lifecycle?: Record<string, FindingLifecycleState>;
  authorization?: AuthorizationProof;
  retention?: RetentionRecord;
  wafObservations?: WafObservation[];
  jobDir?: string;
  findingsPath?: string;
  reportPath?: string;
  manifestPath?: string;
  fixPromptsPath?: string;
}

export interface CoverageRow {
  id: string;
  kategori: Kategori;
  titik_uji: string;
  metode: string;
  otomasi: Otomasi;
  hasil: string;
  status: CoverageStatus | 'Belum';
  source: 'auto' | 'manual' | 'tidak_bisa' | 'folder';
  alasan: string;
}

export interface CategorySummary {
  kategori: Kategori;
  total: number;
  otomatis: number;
  manual: number;
  belum: number;
  temuan: number;
  bersih: number;
  tidakBisa: number;
  status: 'belum dikerjakan' | 'sebagian' | 'selesai';
}

export interface Finding {
  id: string;
  checkId: string;
  source: 'auto' | 'manual';
  title: string;
  asset: string;
  weakness: string;
  severityLevel: string | null;
  severityScore: number | null;
  severityText: string;
  summary: string;
  steps: string[];
  impact: string;
  evidence: EvidenceItem[];
  evidenceText?: string;
  fix: string;
  notTested: string;
  rootCause: string;
  whereToLook: string;
  retestSteps: string[];
  lifecycleStatus?: LifecycleStatus;
  verifiedAt?: string;
  fixMarkedAt?: string;
  firstSeenAt?: string;
  lastSeenAt?: string;
  parameter?: string;
  kind?: string;
}

export interface FindingLifecycleRecord {
  id: string;
  checkId: string;
  asset: string;
  status: LifecycleStatus;
  firstSeenAt: string;
  lastSeenAt: string;
  fixMarkedAt?: string;
  verifiedAt?: string;
  cleanStreak: number;
  lastRunJobId?: string;
}

export interface FindingLifecycleState {
  lifecycleStatus: LifecycleStatus;
  verifiedAt?: string;
  fixMarkedAt?: string;
  firstSeenAt?: string;
  lastSeenAt?: string;
}

export type ScheduleFrequency = 'once' | 'daily' | 'weekly' | 'monthly';

export type ScheduleRunStatus = 'running' | 'completed' | 'stopped' | 'failed' | 'skipped';

export interface ScheduleRunRecord {
  id: string;
  scheduleId: string;
  jobId?: string;
  scheduledFor: string;
  startedAt?: string;
  finishedAt?: string;
  status: ScheduleRunStatus;
  reason?: string;
  archiveDir?: string;
  counts?: {
    temuan: number;
    bersih: number;
    tidakBisa: number;
    findings: number;
  };
  findingLifecycle?: Record<string, LifecycleStatus | undefined>;
}

export interface ScheduleRecord {
  id: string;
  name: string;
  frequency: ScheduleFrequency;
  scheduledAt?: string;
  timeOfDay?: string;
  weekday?: number;
  dayOfMonth?: number;
  windowStart: string;
  windowEnd: string;
  maxDurationSeconds: number;
  scope: ScopeInput;
  nextRunAt?: string;
  createdAt: string;
  updatedAt: string;
  lastJobId?: string;
  runs: ScheduleRunRecord[];
  indexFile: string;
  /** True when the schedule was created with a JWT that exists only in memory. */
  jwtRequired?: boolean;
}

export interface ScopeInput {
  owner?: unknown;
  authorizedBy?: unknown;
  target?: unknown;
  exclusions?: unknown;
  environment?: unknown;
  timeWindow?: unknown;
  allowedTechniques?: unknown;
  ratePerSecond?: unknown;
  maxRequests?: unknown;
  allowRaise?: unknown;
  accountUsername?: unknown;
  accountPassword?: unknown;
  /** Id of an account sealed through /api/accounts/seal. Prefer this over raw fields. */
  accountId?: unknown;
  /** Explicit confirmation required before a sealed account is reused for another job. */
  reuseAccountConfirmed?: unknown;
  /**
   * Explicit opt-in to keep the sealed test-account ciphertext after the job
   * ends. Default is false: the sealed record is wiped at job end. When true,
   * retainAccountConfirmed must also be true and retainTtlSeconds must be set.
   */
  retainAccountAfterJob?: unknown;
  retainAccountConfirmed?: unknown;
  retainTtlSeconds?: unknown;
  loginEndpoint?: unknown;
  allowLoginBurst?: unknown;
  jwtToken?: unknown;
  extraPaths?: unknown;
  outputDir?: unknown;
  stopConditions?: unknown;
  rawEvidence?: unknown;
  localOwnershipDeclared?: unknown;
}

export interface TestAccountSecret {
  username: string;
  password: string;
}

export interface OwnershipStoreRecord {
  domain: string;
  method: 'dns_txt' | 'well_known';
  verifiedAt: string;
  expiresAt: string;
  tokenHash: string;
}
