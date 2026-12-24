import type { BrowserProvider } from './browser';
import type { AllowedTarget, ResolveFn } from './guard';
import type {
  Catalog,
  CatalogPaths,
  DependencyBaseline,
  EvidenceItem,
  FolderAuditResult,
  Job,
  TestAccountSecret,
} from './types';

export interface AuditRequestOptions {
  path: string;
  method?: 'GET' | 'OPTIONS' | 'POST';
  headers?: Record<string, string>;
  follow?: boolean;
  label: string;
  body?: string;
  /** Only C1 and C2 may use POST, and only against the declared login endpoint. */
  loginAttempt?: 'C1' | 'C2';
  checkId: string;
}

export interface AuditRequestResult {
  url: string;
  method: string;
  requestHeaders: Record<string, string>;
  response: import('./httpClient').PinnedResponse;
}

export interface ObservedResponse {
  url: string;
  method: string;
  status: number;
  headerEntries: Array<[string, string]>;
  bodyText: string;
  checkId: string;
}

export interface AuditContext {
  job: Job;
  catalog: Catalog;
  paths: CatalogPaths;
  baseline: DependencyBaseline;
  signal: AbortSignal;
  allowed?: AllowedTarget;
  account?: TestAccountSecret;
  jwtToken?: string;
  /** Raw sensitive values that must never reach an artifact. In memory only. */
  secrets: string[];
  /** In-memory responses observed in this job; never persisted as raw bodies. */
  observations: ObservedResponse[];
  /** Optional resolver injection for deterministic local SSRF and pinning tests. */
  resolver?: ResolveFn;
  /** Catalog check id currently executing, used for browser traffic log entries. */
  currentCheckId?: string;
  /** Per-job headless browser provider; absent for folder audits and unit tests. */
  browser?: BrowserProvider;
  request(options: AuditRequestOptions): Promise<AuditRequestResult>;
  /** Reserves one request from the shared per-job limiter and budget. */
  acquireRequest(): Promise<void>;
  /** Redacts and stores one check result, then persists artifacts. */
  record(result: import('./types').CheckResult): Promise<void>;
  /**
   * Classifies a rendered browser page for WAF/challenge interstitials.
   * Optional so unit-test mocks that never render pages do not need it.
   */
  noteRenderedPage?(input: {
    checkId: string;
    url: string;
    html: string;
    status?: number;
    headers?: Array<[string, string]> | Record<string, string | string[] | undefined>;
  }): void;
  persist(): Promise<void>;
  getCached<T>(key: string, loader: () => Promise<T>): Promise<T>;
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function isControlError(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  return error.name === 'StopError' || error.name === 'BudgetError';
}

export type StoredEvidenceItem = EvidenceItem;
export type StoredFolderResult = FolderAuditResult;
