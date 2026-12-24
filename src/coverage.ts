import type {
  Catalog,
  CatalogCheck,
  CategorySummary,
  CoverageRow,
  Finding,
  GuidanceCatalog,
  GuidanceEntry,
  Job,
  Kategori,
} from './types';
import { J2_REASON } from './scope';
import { findingId } from './lifecycle';

const CATEGORY_ORDER: Kategori[] = ['A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L'];

// J2 is fillable manually only after F1 or F2 is marked TEMUAN and the user
// confirms that the users-table dump was actually reached.
export function canFillJ2(job: Job): boolean {
  for (const id of ['F1', 'F2']) {
    const entry = job.manual[id];
    if (entry && entry.status === 'TEMUAN' && entry.dumpedUsersTable === true) return true;
  }
  return false;
}

function clip(text: string, max = 600): string {
  const flat = text.replace(/\s+/g, ' ').trim();
  return flat.length > max ? `${flat.slice(0, max)}...` : flat;
}

function candidateCounts(job: Job): Map<string, number> {
  const counts = new Map<string, number>();
  if (job.kind !== 'folder' || !job.folder) return counts;
  for (const candidate of job.folder.candidates) {
    counts.set(candidate.mappedCheck, (counts.get(candidate.mappedCheck) ?? 0) + 1);
  }
  return counts;
}

// Builds the 76-row coverage table strictly from catalog/checks.json. Rows come
// from recorded module results, explicit user manual entries, or the fixed J2
// reason. A check that did not run is never reported as BERSIH.
export function buildCoverage(job: Job, catalog: Catalog): CoverageRow[] {
  const candidates = candidateCounts(job);
  const pending = job.status === 'draft' || job.status === 'running';
  const stoppedReason = job.stopReason || job.error || 'Job stopped before this check ran';

  return catalog.checks.map((check) => {
    const base = {
      id: check.id,
      kategori: check.kategori,
      titik_uji: check.titik_uji,
      metode: check.metode,
      otomasi: check.otomasi,
    };

    if (check.otomasi === 'otomatis') {
      const result = job.results[check.id];
      if (result) {
        return {
          ...base,
          hasil: clip(result.summary),
          status: result.status,
          source: 'auto',
          alasan: result.reason || '',
        };
      }
      if (job.kind === 'folder') {
        const mapped = candidates.get(check.id) ?? 0;
        if (mapped > 0) {
          return {
            ...base,
            hasil: `Kandidat audit folder: ${mapped} kandidat`,
            status: 'TEMUAN',
            source: 'folder',
            alasan: 'Kandidat audit folder (bukan temuan terkonfirmasi); perlu ditinjau manual',
          };
        }
        return {
          ...base,
          hasil: 'Tidak dijalankan untuk target folder',
          status: 'TIDAK BISA DIUJI',
          source: 'auto',
          alasan: 'Target folder lokal: pemeriksaan HTTP tidak dijalankan dan audit source tidak menyatakan BERSIH',
        };
      }
      if (pending) {
        return {
          ...base,
          hasil: 'Belum dijalankan',
          status: 'Belum',
          source: 'auto',
          alasan: 'Menunggu giliran',
        };
      }
      return {
        ...base,
        hasil: 'Tidak dijalankan',
        status: 'TIDAK BISA DIUJI',
        source: 'auto',
        alasan: stoppedReason,
      };
    }

    if (check.otomasi === 'tidak_bisa') {
      const manual = job.manual[check.id];
      if (manual && manual.status !== 'Belum' && manual.dumpedUsersTable) {
        return {
          ...base,
          hasil: clip(manual.evidence),
          status: manual.status,
          source: 'manual',
          alasan: J2_REASON,
        };
      }
      return {
        ...base,
        hasil: '-',
        status: 'TIDAK BISA DIUJI',
        source: 'tidak_bisa',
        alasan: J2_REASON,
      };
    }

    const manual = job.manual[check.id];
    if (manual && manual.status !== 'Belum') {
      return {
        ...base,
        hasil: clip(manual.evidence || manual.notes || '-'),
        status: manual.status,
        source: 'manual',
        alasan: manual.status === 'TIDAK BISA DIUJI' ? manual.notes || 'Ditandai TIDAK BISA DIUJI oleh user' : '',
      };
    }
    if (job.kind === 'folder') {
      const mapped = candidates.get(check.id) ?? 0;
      if (mapped > 0) {
        return {
          ...base,
          hasil: `Kandidat audit folder: ${mapped} kandidat`,
          status: 'TEMUAN',
          source: 'folder',
          alasan: 'Kandidat audit folder (belum dikonfirmasi); kartu manual masih Belum',
        };
      }
    }
    return {
      ...base,
      hasil: '-',
      status: 'Belum',
      source: 'manual',
      alasan: '',
    };
  });
}

export function buildCategorySummaries(rows: CoverageRow[], catalog: Catalog): CategorySummary[] {
  const byId = new Map(catalog.checks.map((check) => [check.id, check]));
  const out: CategorySummary[] = [];
  for (const kategori of CATEGORY_ORDER) {
    const categoryRows = rows.filter((row) => row.kategori === kategori);
    if (categoryRows.length === 0) continue;
    const checks = categoryRows.map((row) => byId.get(row.id)).filter((check): check is CatalogCheck => Boolean(check));
    const belum = categoryRows.filter((row) => row.status === 'Belum').length;
    const resolved = categoryRows.length - belum;
    const status: CategorySummary['status'] = resolved === 0 ? 'belum dikerjakan' : belum === 0 ? 'selesai' : 'sebagian';
    out.push({
      kategori,
      total: categoryRows.length,
      otomatis: checks.filter((check) => check.otomasi === 'otomatis').length,
      manual: checks.filter((check) => check.otomasi === 'manual').length,
      belum,
      temuan: categoryRows.filter((row) => row.status === 'TEMUAN').length,
      bersih: categoryRows.filter((row) => row.status === 'BERSIH').length,
      tidakBisa: categoryRows.filter((row) => row.status === 'TIDAK BISA DIUJI').length,
      status,
    });
  }
  return out;
}

const IMPACT_BY_CATEGORY: Record<string, string> = {
  A: 'Exposed information lowers the attacker effort needed to map the application, find forgotten functionality, or obtain credentials and internal details.',
  B: 'A weak configuration lowers the cost of browser-based or cross-origin attacks against users and services of this asset.',
  C: 'Weak authentication protections make credential guessing, account enumeration, or account takeover easier.',
  D: 'Weak session or token handling can let an attacker steal, replay, or tamper with authenticated sessions.',
  G: 'API weaknesses can expose data or allow abuse of backend resources without proper authorization.',
  I: 'Verbose errors and leaked paths give an attacker implementation details that support follow-up attacks.',
  J: 'Weak transport settings or plaintext sensitive data can be intercepted or exposed to unauthorized parties.',
  K: 'Outdated or unprotected client-side code increases supply-chain and script-injection risk for users of this asset.',
  L: 'Legacy or local-specific exposure may bypass newer controls when it still returns application content.',
};

function assetOf(job: Job): string {
  if (job.kind === 'folder') return job.scope.target;
  try {
    const url = new URL(job.scope.target);
    const base = url.pathname.replace(/\/+$/, '');
    return `${url.origin}${base}`;
  } catch {
    return job.plan.target;
  }
}

function autoSteps(check: CatalogCheck, finding: Finding): string[] {
  const steps: string[] = [];
  if (finding.evidence.length > 0) {
    for (const item of finding.evidence.slice(0, 5)) {
      const method = item.request.method || 'GET';
      steps.push(`Send ${method} ${item.request.url} within the approved SCOPE limits.`);
    }
    steps.push('Observe the response and the evidence block below; it matches the catalog finding criterion.');
  } else {
    steps.push(`Run the ${check.id} method from the catalog: ${check.metode}.`);
    steps.push('Observe the result; it satisfies the catalog finding criterion.');
  }
  return steps;
}

function manualSteps(check: CatalogCheck): string[] {
  return [
    'Prepare the prerequisites from the catalog for this check.',
    `Execute the manual method: ${check.metode}.`,
    'Capture the observation in the Evidence section below and compare it with kriteria_temuan and kriteria_bersih.',
  ];
}

// Builds confirmed findings from current TEMUAN results and manual entries.
// Folder audit candidates are intentionally excluded here; they are candidates,
// not confirmed vulnerabilities.
export function buildFindings(job: Job, catalog: Catalog, guidance: GuidanceCatalog | Record<string, GuidanceEntry> = {}): Finding[] {
  const guidanceMap: Record<string, GuidanceEntry> = 'checks' in guidance ? (guidance as GuidanceCatalog).checks : (guidance as Record<string, GuidanceEntry>);
  const asset = assetOf(job);
  const findings: Finding[] = [];

  for (const check of catalog.checks) {
    const guide = guidanceMap[check.id];

    if (check.otomasi === 'otomatis') {
      const result = job.results[check.id];
      if (!result || result.status !== 'TEMUAN') continue;
      const id = findingId(check.id, asset, '', 'auto');
      const sev = check.severity_default;
      const finding: Finding = {
        id,
        checkId: check.id,
        source: 'auto',
        title: `${check.titik_uji} at ${asset}`,
        asset,
        weakness: `${check.id} - ${check.titik_uji}: ${check.kriteria_temuan}`,
        severityLevel: sev ? sev.level : null,
        severityScore: sev ? sev.cvss_score : null,
        severityText: sev ? `${sev.level} (CVSS ${sev.cvss_score})` : 'severity ditentukan saat triage',
        summary: result.summary,
        steps: [],
        impact: `${IMPACT_BY_CATEGORY[check.kategori] || 'The observed condition weakens the target.'} (${check.id}: ${check.titik_uji})`,
        evidence: result.evidence,
        fix: guide?.suggestedFix || `Apply the ${check.id} remediation and verify with a real retest using the same method.`,
        notTested: `Only the catalog method "${check.metode}" was used. Write methods, brute force (outside approved C1), DoS, evasion, and anything outside SCOPE (${job.scope.exclusions}) were not tested.`,
        rootCause: guide?.rootCause || 'Root cause not yet confirmed; fill this in after validating the finding.',
        whereToLook: guide?.whereToLook || `Locate the request handlers and configuration paths responsible for ${check.titik_uji} at ${asset}.`,
        retestSteps: [
          `Repeat the ${check.id} check with the same method: ${check.metode}.`,
          `Confirm the previous behaviour no longer matches kriteria_temuan: ${check.kriteria_temuan}.`,
          `Capture fresh evidence showing kriteria_bersih: ${check.kriteria_bersih}.`,
        ],
        parameter: '',
        kind: 'auto',
      };
      finding.steps = autoSteps(check, finding);
      const state = job.lifecycle?.[id];
      if (state) {
        finding.lifecycleStatus = state.lifecycleStatus;
        if (state.verifiedAt) finding.verifiedAt = state.verifiedAt;
        if (state.fixMarkedAt) finding.fixMarkedAt = state.fixMarkedAt;
        if (state.firstSeenAt) finding.firstSeenAt = state.firstSeenAt;
        if (state.lastSeenAt) finding.lastSeenAt = state.lastSeenAt;
      } else {
        finding.lifecycleStatus = 'DITEMUKAN';
      }
      findings.push(finding);
      continue;
    }

    if (check.otomasi === 'manual') {
      const manual = job.manual[check.id];
      if (!manual || manual.status !== 'TEMUAN') continue;
      const id = findingId(check.id, asset, '', 'manual');
      const guide = guidanceMap[check.id];
      const finding: Finding = {
        id,
        checkId: check.id,
        source: 'manual',
        title: `${check.titik_uji} at ${asset}`,
        asset,
        weakness: `${check.id} - ${check.titik_uji}: ${check.kriteria_temuan}`,
        severityLevel: null,
        severityScore: null,
        severityText: 'severity ditentukan saat triage',
        summary: manual.evidence,
        steps: manualSteps(check),
        impact: `${IMPACT_BY_CATEGORY[check.kategori] || 'The observed condition weakens the target.'} (${check.id}: ${check.titik_uji})`,
        evidence: [],
        evidenceText: manual.evidence,
        fix: manual.suggestedFix || guide?.suggestedFix || `Apply remediation for ${check.id} and verify with two clean manual retests.`,
        notTested: `Manual finding recorded by the user; automated verification was not performed. Anything outside SCOPE (${job.scope.exclusions}) was not tested.`,
        rootCause: guide?.rootCause || 'Root cause not yet confirmed; fill this in after validating the finding.',
        whereToLook: guide?.whereToLook || `Locate the code or configuration path responsible for ${check.titik_uji} at ${asset}.`,
        retestSteps: [
          `Repeat the manual method for ${check.id}: ${check.metode}.`,
          `Confirm the finding no longer matches kriteria_temuan: ${check.kriteria_temuan}.`,
          `Record fresh evidence showing kriteria_bersih: ${check.kriteria_bersih}.`,
        ],
        parameter: '',
        kind: 'manual',
      };
      const state = job.lifecycle?.[id];
      if (state) {
        finding.lifecycleStatus = state.lifecycleStatus;
        if (state.verifiedAt) finding.verifiedAt = state.verifiedAt;
        if (state.fixMarkedAt) finding.fixMarkedAt = state.fixMarkedAt;
        if (state.firstSeenAt) finding.firstSeenAt = state.firstSeenAt;
        if (state.lastSeenAt) finding.lastSeenAt = state.lastSeenAt;
      } else {
        finding.lifecycleStatus = 'DITEMUKAN';
      }
      findings.push(finding);
    }
  }
  return findings;
}
