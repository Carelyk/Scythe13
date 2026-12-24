import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  Catalog,
  CatalogCheck,
  EvidenceItem,
  Finding,
  FindingLifecycleRecord,
  FindingLifecycleState,
  GuidanceEntry,
  Job,
} from './types';

import { APP_VERSION } from './version';

export const LIFECYCLE_STORE_FILE = 'lifecycle.json';
export { APP_VERSION };

export function sha256Hex(value: string | Buffer): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

// Stable finding ID: <check_id>-<hash of asset + parameter + kind>.
export function findingId(checkId: string, asset: string, parameter = '', kind = ''): string {
  const hash = sha256Hex(`${asset}|${parameter}|${kind}`).slice(0, 8);
  return `${checkId}-${hash}`;
}

function lifecyclePath(outputDir: string): string {
  return path.join(path.resolve(outputDir), LIFECYCLE_STORE_FILE);
}

export function readLifecycleStore(outputDir: string): Record<string, FindingLifecycleRecord> {
  const file = lifecyclePath(outputDir);
  if (!fs.existsSync(file)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    const out: Record<string, FindingLifecycleRecord> = {};
    for (const [id, record] of Object.entries(parsed as Record<string, unknown>)) {
      if (!record || typeof record !== 'object') continue;
      const r = record as Partial<FindingLifecycleRecord>;
      if (typeof r.checkId !== 'string' || typeof r.asset !== 'string' || typeof r.status !== 'string') continue;
      out[id] = {
        id,
        checkId: r.checkId,
        asset: r.asset,
        status: r.status as FindingLifecycleRecord['status'],
        firstSeenAt: typeof r.firstSeenAt === 'string' ? r.firstSeenAt : new Date().toISOString(),
        lastSeenAt: typeof r.lastSeenAt === 'string' ? r.lastSeenAt : new Date().toISOString(),
        cleanStreak: typeof r.cleanStreak === 'number' && Number.isFinite(r.cleanStreak) ? r.cleanStreak : 0,
        ...(r.fixMarkedAt ? { fixMarkedAt: r.fixMarkedAt } : {}),
        ...(r.verifiedAt ? { verifiedAt: r.verifiedAt } : {}),
        ...(r.lastRunJobId ? { lastRunJobId: r.lastRunJobId } : {}),
      };
    }
    return out;
  } catch {
    return {};
  }
}

export function writeLifecycleStore(outputDir: string, store: Record<string, FindingLifecycleRecord>): void {
  const root = path.resolve(outputDir);
  fs.mkdirSync(root, { recursive: true });
  const file = lifecyclePath(outputDir);
  const temp = `${file}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(temp, `${JSON.stringify(store, null, 2)}\n`, 'utf8');
  fs.renameSync(temp, file);
}

// Reconciles the current confirmed findings of a job with the persistent
// lifecycle store. Re-detection inside the same job run is not treated as a new
// occurrence; a different job run seeing the same finding again reopens it.
export function reconcileLifecycle(job: Job, findings: Finding[], store: Record<string, FindingLifecycleRecord>): void {
  const now = new Date().toISOString();
  job.lifecycle = job.lifecycle ?? {};
  for (const finding of findings) {
    const existing = store[finding.id];
    let record: FindingLifecycleRecord;
    if (!existing) {
      record = {
        id: finding.id,
        checkId: finding.checkId,
        asset: finding.asset,
        status: 'DITEMUKAN',
        firstSeenAt: now,
        lastSeenAt: now,
        cleanStreak: 0,
        lastRunJobId: job.id,
      };
    } else if (existing.lastRunJobId === job.id) {
      // Same job run: keep the lifecycle status reached through explicit
      // fix-marking and retests, only refresh the last-seen time.
      record = { ...existing, lastSeenAt: now };
    } else {
      record = { ...existing, lastSeenAt: now, lastRunJobId: job.id };
      if (existing.status === 'TERVERIFIKASI' || existing.status === 'DIPERBAIKI' || existing.status === 'DIUJI_ULANG') {
        record.status = 'DIBUKA_LAGI';
        record.cleanStreak = 0;
        delete record.verifiedAt;
        delete record.fixMarkedAt;
      }
    }
    store[finding.id] = record;
    const state: FindingLifecycleState = {
      lifecycleStatus: record.status,
      ...(record.verifiedAt ? { verifiedAt: record.verifiedAt } : {}),
      ...(record.fixMarkedAt ? { fixMarkedAt: record.fixMarkedAt } : {}),
      firstSeenAt: record.firstSeenAt,
      lastSeenAt: record.lastSeenAt,
    };
    job.lifecycle[finding.id] = state;
    finding.lifecycleStatus = record.status;
    finding.verifiedAt = record.verifiedAt;
    finding.fixMarkedAt = record.fixMarkedAt;
    finding.firstSeenAt = record.firstSeenAt;
    finding.lastSeenAt = record.lastSeenAt;
  }
}

export function markFindingFixedRecord(record: FindingLifecycleRecord, at: string): FindingLifecycleRecord {
  const next: FindingLifecycleRecord = {
    ...record,
    status: 'DIPERBAIKI',
    fixMarkedAt: at,
    cleanStreak: 0,
  };
  delete next.verifiedAt;
  return next;
}

// A finding reaches TERVERIFIKASI only after at least two clean real retests.
export function applyRetestOutcome(record: FindingLifecycleRecord, status: CoverageStatus | 'ERROR', at: string): FindingLifecycleRecord {
  if (status === 'TEMUAN') {
    const next: FindingLifecycleRecord = {
      ...record,
      status: 'DIBUKA_LAGI',
      cleanStreak: 0,
    };
    delete next.verifiedAt;
    return next;
  }
  if (status === 'BERSIH') {
    const cleanStreak = record.cleanStreak + 1;
    if (cleanStreak >= 2) {
      return { ...record, status: 'TERVERIFIKASI', cleanStreak, verifiedAt: at };
    }
    return { ...record, status: 'DIUJI_ULANG', cleanStreak };
  }
  return record;
}

export function applyLifecycleStateToFindings(job: Job, findings: Finding[]): void {
  for (const finding of findings) {
    const state = job.lifecycle?.[finding.id];
    if (!state) continue;
    finding.lifecycleStatus = state.lifecycleStatus;
    if (state.verifiedAt) finding.verifiedAt = state.verifiedAt;
    if (state.fixMarkedAt) finding.fixMarkedAt = state.fixMarkedAt;
    if (state.firstSeenAt) finding.firstSeenAt = state.firstSeenAt;
    if (state.lastSeenAt) finding.lastSeenAt = state.lastSeenAt;
  }
}

function renderEvidenceBlock(finding: Finding): string[] {
  const lines: string[] = [];
  if (finding.evidenceText) {
    lines.push('```text');
    lines.push(finding.evidenceText);
    lines.push('```');
  }
  for (const item of finding.evidence) {
    lines.push(`- ${item.label}`);
    lines.push('');
    lines.push('```http');
    lines.push(`${item.request.method} ${item.request.url}`);
    for (const [key, value] of Object.entries(item.request.headers || {})) {
      lines.push(`${key}: ${value}`);
    }
    if (item.response) {
      lines.push(`HTTP ${item.response.status}`);
      for (const [key, value] of item.response.headers || []) lines.push(`${key}: ${value}`);
      if (item.response.signature) lines.push(`X-Signature: ${item.response.signature}`);
      if (item.response.note) lines.push(`X-Note: ${item.response.note}`);
      if (item.response.bodyExcerpt) lines.push(`Body excerpt: ${item.response.bodyExcerpt}`);
    }
    lines.push('```');
    if (item.observation) lines.push(`Observation: ${item.observation}`);
    lines.push('');
  }
  if (lines.length === 0) lines.push('_No evidence block was recorded._');
  return lines;
}

export function renderFixPrompt(finding: Finding, check: CatalogCheck, guidance?: GuidanceEntry): string {
  const lines: string[] = [];
  lines.push(`# Fix prompt - ${finding.id}`);
  lines.push('');
  lines.push(`Check: ${check.id} - ${check.titik_uji}`);
  lines.push(`Asset: ${finding.asset}`);
  lines.push(`Lifecycle status: ${finding.lifecycleStatus ?? 'DITEMUKAN'}`);
  lines.push(`Severity: ${finding.severityText}`);
  lines.push('');
  lines.push('## 1. Root cause');
  lines.push(finding.rootCause || guidance?.rootCause || 'Root cause not yet confirmed; fill this in after validating the finding.');
  lines.push('');
  lines.push('## 2. Evidence (redacted)');
  lines.push(...renderEvidenceBlock(finding));
  lines.push('');
  lines.push('## 3. Where to look');
  lines.push(finding.whereToLook || guidance?.whereToLook || 'Locate every code path and configuration that shares the root cause, not only the endpoint named in the report.');
  lines.push('');
  lines.push('## 4. Constraints');
  lines.push('- Keep the patch minimal and fix the root cause, not the symptom.');
  lines.push('- Do not refactor unrelated code.');
  lines.push('- Do not replace dependencies; if a dependency must be replaced, write a separate recommendation.');
  lines.push('- Do not touch files outside what the root cause requires.');
  lines.push('');
  lines.push('## 5. Retest steps (run exactly these)');
  finding.retestSteps.forEach((step, index) => lines.push(`${index + 1}. ${step}`));
  lines.push('A finding becomes TERVERIFIKASI only after at least two real clean retest runs. A clean click or untested claim is not enough.');
  lines.push('');
  lines.push('## 6. If the patch fails');
  lines.push('Do not stack another patch on top. Return to step 1, re-identify the root cause, and start again from the original evidence.');
  lines.push('');
  const remediation = finding.fix || guidance?.suggestedFix;
  if (remediation) {
    lines.push('## Suggested remediation');
    lines.push(remediation);
    lines.push('');
  }
  return lines.join('\n');
}

export function buildFixPromptMap(job: Job, findings: Finding[], catalog: Catalog, guidance: Record<string, GuidanceEntry>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const finding of findings) {
    const check = catalog.checks.find((item) => item.id === finding.checkId);
    if (!check) continue;
    out[finding.id] = renderFixPrompt(finding, check, guidance[finding.checkId]);
  }
  return out;
}

export function renderCombinedFixPrompts(prompts: Record<string, string>): string {
  const ids = Object.keys(prompts).sort();
  if (ids.length === 0) return '# Fix prompts\n\n_No confirmed findings in this job yet._\n';
  const blocks = ids.map((id) => prompts[id].trim());
  return `# Fix prompts - combined\n\n${blocks.join('\n\n---\n\n')}\n`;
}

export function renderEvidenceForInline(evidence: EvidenceItem[]): string {
  if (evidence.length === 0) return '_No structured evidence items._';
  return evidence.map((item) => `${item.label}: ${item.request.method} ${item.request.url}`).join('; ');
}
