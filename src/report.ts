import type {
  Catalog,
  EvidenceItem,
  Finding,
  GuidanceCatalog,
  GuidanceEntry,
  Job,
} from './types';
import { buildCategorySummaries, buildCoverage, buildFindings } from './coverage';
import { readLifecycleStore } from './lifecycle';
import { J2_REASON, J2_NOTE } from './scope';
import { redactEvidenceText } from './redact';
import { APP_VERSION } from './version';
import { SIGNATURE_THREAT_MODEL } from './signing';

export type ReportLang = 'id' | 'en';

function cell(value: unknown): string {
  const text = value === undefined || value === null ? '' : String(value);
  return text.replace(/\r?\n/g, ' ').replace(/\|/g, '\\|');
}

function clip(value: string, max = 400): string {
  const flat = value.replace(/\s+/g, ' ').trim();
  return flat.length > max ? `${flat.slice(0, max)}...` : flat;
}

function guidanceMapOf(guidance?: GuidanceCatalog | Record<string, GuidanceEntry>): Record<string, GuidanceEntry> {
  if (!guidance) return {};
  return 'checks' in guidance ? (guidance as GuidanceCatalog).checks : (guidance as Record<string, GuidanceEntry>);
}

function renderEvidence(finding: Finding): string[] {
  const lines: string[] = [];
  if (finding.evidenceText) {
    lines.push('```text');
    lines.push(finding.evidenceText);
    lines.push('```');
    lines.push('');
  }
  for (const item of finding.evidence) {
    const block = renderEvidenceItem(item);
    if (block.length > 0) {
      lines.push(...block);
      lines.push('');
    }
  }
  if (lines.length === 0) return ['_No evidence block was recorded._'];
  return lines;
}

function renderEvidenceItem(item: EvidenceItem): string[] {
  const lines: string[] = [];
  const req = item.request;
  lines.push(`- ${item.label}`);
  lines.push('');
  lines.push('  ```http');
  lines.push(`  ${req.method} ${req.url}`);
  for (const [key, value] of Object.entries(req.headers || {})) {
    lines.push(`  ${key}: ${value}`);
  }
  if (item.response) {
    lines.push('');
    if (item.request.method !== 'HTML PARSE' && item.request.method !== 'OBSERVE' && item.request.method !== 'ANALYZE' && item.request.method !== 'DECODE') {
      lines.push(`  HTTP ${item.response.status}`);
    }
    for (const [key, value] of item.response.headers || []) {
      lines.push(`  ${key}: ${value}`);
    }
    if (item.response.signature) lines.push(`  X-Signature: ${item.response.signature}`);
    if (item.response.note) lines.push(`  X-Note: ${item.response.note}`);
    if (item.response.bodyExcerpt) {
      lines.push('');
      lines.push(`  ${item.response.bodyExcerpt}`);
    }
  }
  lines.push('  ```');
  if (item.observation) lines.push(`  Observation: ${item.observation}`);
  return lines;
}

function renderFindingBlock(finding: Finding, checkNote?: string | null): string[] {
  const lines: string[] = [];
  lines.push(`### ${finding.id}: ${finding.title}`);
  lines.push('');
  lines.push(`- **Title**: ${finding.title}`);
  lines.push(`- **Asset**: ${finding.asset}`);
  lines.push(`- **Weakness**: ${finding.weakness}`);
  lines.push(`- **Severity**: ${finding.severityText}${checkNote ? `; ${checkNote}` : ''}`);
  lines.push(`- **Summary**: ${finding.summary}`);
  lines.push('- **Steps to Reproduce**:');
  finding.steps.forEach((step, index) => lines.push(`  ${index + 1}. ${step}`));
  lines.push(`- **Impact**: ${finding.impact}`);
  lines.push('- **Evidence**:');
  lines.push('');
  for (const evidenceLine of renderEvidence(finding)) lines.push(evidenceLine.startsWith('```') || evidenceLine.startsWith('  ') || evidenceLine === '' ? evidenceLine : `  ${evidenceLine}`);
  lines.push('');
  lines.push(`- **Suggested Fix**: ${finding.fix}`);
  lines.push(`- **Not Tested**: ${finding.notTested}`);
  lines.push(`- **Lifecycle status**: ${finding.lifecycleStatus ?? 'DITEMUKAN'}${finding.verifiedAt ? ` (verified at ${finding.verifiedAt})` : ''}`);
  lines.push('');
  return lines;
}

function renderScope(job: Job, lang: ReportLang): string[] {
  const scope = job.scope;
  const en = lang === 'en';
  const lines: string[] = ['## SCOPE', ''];
  lines.push(`- ${en ? 'Owner / authorization' : 'Owner / authorization'}: ${scope.owner}`);
  lines.push(`- ${en ? 'Target' : 'Target'}: ${scope.target}`);
  lines.push(`- ${en ? 'Exclusions' : 'Exclusions'}: ${scope.exclusions}`);
  lines.push(`- ${en ? 'Environment' : 'Environment'}: ${scope.environment}`);
  lines.push(`- ${en ? 'Time window' : 'Time window'}: ${scope.timeWindow}`);
  lines.push(`- ${en ? 'Allowed techniques' : 'Allowed techniques'}: ${scope.allowedTechniques}`);
  lines.push(
    `- ${en ? 'Rate limit' : 'Rate limit'}: ${scope.rateLimit.requestsPerSecond} ${en ? 'requests/second' : 'requests/second'}; ${en ? 'max' : 'max'} ${scope.rateLimit.maxRequests} ${en ? 'requests per job' : 'requests per job'}; explicit raise=${scope.rateLimit.explicitRaise ? 'yes' : 'no'}`,
  );
  lines.push(`- ${en ? 'Login endpoint' : 'Login endpoint'}: ${scope.loginEndpoint || (en ? 'not declared' : 'not declared')}`);
  lines.push(
    `- ${en ? 'C1 login burst toggle' : 'C1 login burst toggle'}: ${scope.allowLoginBurst ? (en ? 'ON (explicit approval for up to 30 failed logins against the test account)' : 'ON (explicit approval for up to 30 failed logins against the test account)') : 'OFF'}`,
  );
  lines.push(
    en
      ? `- Test account provided: ${
          scope.testAccountsProvided
            ? `yes, sealed in memory and shown only as ${scope.testAccountLabel || 'akun uji #1'}; full username and password are never written to logs or artifacts`
            : 'no'
        }`
      : `- Test account provided: ${
          scope.testAccountsProvided
            ? `yes, sealed in memory and shown only as ${scope.testAccountLabel || 'akun uji #1'}; full username and password are never written to logs or artifacts`
            : 'no'
        }`,
  );
  lines.push(
    en
      ? `- User-supplied JWT provided: ${scope.jwtProvided ? 'yes (kept in memory only, never written to artifacts)' : 'no'}`
      : `- User-supplied JWT provided: ${scope.jwtProvided ? 'yes (kept in memory only, never written to artifacts)' : 'no'}`,
  );
  lines.push(`- ${en ? 'Extra paths' : 'Extra paths'}: ${scope.extraPaths.length > 0 ? scope.extraPaths.join(', ') : 'none'}`);
  lines.push(`- ${en ? 'Output folder' : 'Output folder'}: ${scope.outputDir}`);
  lines.push(`- ${en ? 'Stop conditions' : 'Stop conditions'}: ${scope.stopConditions}`);
  lines.push(`- ${en ? 'Raw evidence option' : 'Raw evidence option'}: ${scope.rawEvidence ? 'ON (lab environment only)' : 'off'}`);
  const ownership = scope.ownership;
  if (ownership) {
    if (ownership.method === 'local_declaration') {
      lines.push(
        en
          ? `- Ownership: explicit local declaration for ${ownership.domain} (exempt from DNS/well-known verification; host and port declared in SCOPE); declared at ${ownership.verifiedAt}`
          : `- Ownership: explicit local declaration for ${ownership.domain} (exempt from DNS/well-known verification; host and port declared in SCOPE); declared at ${ownership.verifiedAt}`,
      );
    } else {
      lines.push(
        `- ${en ? 'Ownership' : 'Ownership'}: ${ownership.method} verified at ${ownership.verifiedAt}; valid until ${ownership.expiresAt || 'n/a'}; token hash ${ownership.tokenHash || 'n/a'}`,
      );
    }
  } else {
    lines.push(`- ${en ? 'Ownership' : 'Ownership'}: ${en ? 'not recorded' : 'not recorded'}`);
  }
  const retention = job.retention;
  if (retention?.retainAccountAfterJob) {
    lines.push(
      en
        ? `- Account retention after job end: ON (explicit opt-in, confirmed=${retention.confirmed ? 'yes' : 'no'}); TTL ${retention.ttlSeconds} seconds; expires at ${retention.expiresAt || 'not started'}${retention.purgedAt ? `; purged at ${retention.purgedAt} (${retention.purgeReason || 'purged'})` : ''}`
        : `- Retensi akun setelah job selesai: AKTIF (opt-in eksplisit, confirmed=${retention.confirmed ? 'yes' : 'no'}); TTL ${retention.ttlSeconds} detik; kedaluwarsa ${retention.expiresAt || 'belum dimulai'}${retention.purgedAt ? `; dihapus pada ${retention.purgedAt} (${retention.purgeReason || 'purged'})` : ''}`,
    );
  } else if (retention) {
    lines.push(
      en
        ? `- Account retention after job end: OFF (default: sealed account deleted at job end${retention.purgedAt ? ` at ${retention.purgedAt}` : ''})`
        : `- Retensi akun setelah job selesai: OFF (default: akun tersegel dihapus saat job selesai${retention.purgedAt ? ` pada ${retention.purgedAt}` : ''})`,
    );
  } else {
    lines.push(
      en
        ? '- Account retention after job end: OFF (default: sealed account deleted at job end)'
        : '- Retensi akun setelah job selesai: OFF (default: akun tersegel dihapus saat job selesai)',
    );
  }
  lines.push('');
  return lines;
}

function renderAuthorizationProof(job: Job, lang: ReportLang): string[] {
  const en = lang === 'en';
  const authorization = job.authorization;
  const lines: string[] = [en ? '## Authorization proof' : '## Bukti otorisasi', ''];
  if (!authorization) {
    lines.push(en ? 'No authorization proof was recorded for this job.' : 'Tidak ada bukti otorisasi yang tercatat untuk job ini.');
    lines.push('');
    return lines;
  }
  lines.push(`- ${en ? 'Owner / authorization basis' : 'Owner / dasar otorisasi'}: ${authorization.owner}`);
  lines.push(`- ${en ? 'Authorized by (permission giver)' : 'Diberi izin oleh (pemberi izin)'}: ${authorization.authorizedBy || authorization.owner}`);
  lines.push(`- ${en ? 'Target' : 'Target'}: ${authorization.target}`);
  lines.push(`- ${en ? 'Environment' : 'Environment'}: ${authorization.environment}`);
  lines.push(`- ${en ? 'Exclusions' : 'Pengecualian'}: ${authorization.exclusions}`);
  lines.push(`- ${en ? 'Time window' : 'Jendela waktu'}: ${authorization.timeWindow}`);
  lines.push(`- ${en ? 'Allowed techniques' : 'Teknik yang diizinkan'}: ${authorization.allowedTechniques}`);
  lines.push(`- ${en ? 'Stop conditions' : 'Kondisi berhenti'}: ${authorization.stopConditions || job.scope.stopConditions}`);
  const rate = authorization.rateLimit;
  if (rate) {
    lines.push(
      `- ${en ? 'Rate limits' : 'Batas laju'}: ${rate.requestsPerSecond} ${en ? 'requests/second' : 'permintaan/detik'}, ${en ? 'max' : 'maks'} ${rate.maxRequests} ${en ? 'requests per job' : 'permintaan per job'}; explicit raise=${rate.explicitRaise ? 'yes' : 'no'}`,
    );
  }
  lines.push(
    `- ${en ? 'Verification status' : 'Status verifikasi'}: ${authorization.verificationStatus || 'declared_not_verified'}; thirdPartyVerified=${authorization.thirdPartyVerified === true ? 'yes' : 'no'} (${en ? 'recorded owner declaration, not a third-party verified certificate' : 'deklarasi pemilik yang tercatat, bukan sertifikat terverifikasi pihak ketiga'})`,
  );
  if (authorization.ownership) {
    const ownership = authorization.ownership;
    lines.push(
      `- ${en ? 'Ownership proof' : 'Bukti kepemilikan'}: ${ownership.method}; domain=${ownership.domain}; verifiedAt=${ownership.verifiedAt}; expiresAt=${ownership.expiresAt || 'n/a'}`,
    );
    if (ownership.tokenHash) lines.push(`- ${en ? 'Ownership token hash' : 'Hash token kepemilikan'}: ${ownership.tokenHash}`);
  } else {
    lines.push(`- ${en ? 'Ownership proof' : 'Bukti kepemilikan'}: ${en ? 'not recorded' : 'tidak tercatat'}`);
  }
  lines.push(`- ${en ? 'Declared at' : 'Dideklarasikan pada'}: ${authorization.declaredAt}`);
  lines.push(`- ${en ? 'Approved at' : 'Disetujui pada'}: ${authorization.approvedAt || (en ? 'not approved' : 'belum disetujui')}`);
  lines.push(`- ${en ? 'Statement' : 'Pernyataan'}: ${authorization.statement}`);
  lines.push('');
  return lines;
}

function renderCoverageTable(job: Job, catalog: Catalog, lang: ReportLang): string[] {
  const coverage = buildCoverage(job, catalog);
  const en = lang === 'en';
  const lines: string[] = [en ? '## Coverage (all 76 catalog checks)' : '## Coverage (all 76 catalog checks)', ''];
  lines.push(
    en
      ? '| ID | Category | Test point | Automation | Method | Result | Status | Reason |'
      : '| ID | Kategori | Titik uji | Otomasi | Metode | Hasil | Status | Alasan |',
  );
  lines.push('|---|---|---|---|---|---|---|---|');
  for (const row of coverage) {
    lines.push(`| ${cell(row.id)} | ${cell(row.kategori)} | ${cell(row.titik_uji)} | ${cell(row.otomasi)} | ${cell(row.metode)} | ${cell(clip(row.hasil, 300))} | ${cell(row.status)} | ${cell(row.alasan)} |`);
  }
  lines.push('');
  lines.push(en ? '### Category summary' : '### Category summary');
  lines.push('');
  lines.push(
    en
      ? '| Category | Total | Automatic | Manual | Pending | TEMUAN | BERSIH | TIDAK BISA DIUJI | Status |'
      : '| Kategori | Total | Otomatis | Manual | Belum | TEMUAN | BERSIH | TIDAK BISA DIUJI | Status |',
  );
  lines.push('|---|---|---|---|---|---|---|---|---|');
  for (const cat of buildCategorySummaries(coverage, catalog)) {
    lines.push(`| ${cat.kategori} | ${cat.total} | ${cat.otomatis} | ${cat.manual} | ${cat.belum} | ${cat.temuan} | ${cat.bersih} | ${cat.tidakBisa} | ${cat.status} |`);
  }
  lines.push('');
  return lines;
}

function renderFolderSection(job: Job): string[] {
  const lines: string[] = ['## Folder audit candidates (not confirmed findings)', ''];
  const folder = job.folder;
  if (!folder) {
    lines.push('No folder audit was recorded for this job.');
    lines.push('');
    return lines;
  }
  lines.push(`- Scanned files: ${folder.scannedFiles}`);
  lines.push(`- Scanned bytes: ${folder.scannedBytes}`);
  lines.push(`- Truncated: ${folder.truncated ? 'yes' : 'no'}`);
  lines.push(`- Skipped: dirs=${folder.skipped.dirs}, symlinks=${folder.skipped.symlinks}, binary=${folder.skipped.binary}, tooLarge=${folder.skipped.tooLarge}, limited=${folder.skipped.limited}`);
  lines.push(`- Manifests observed: ${folder.manifests.length > 0 ? folder.manifests.join(', ') : 'none'}`);
  lines.push(`- Candidate count: ${folder.candidates.length}`);
  lines.push('');
  if (folder.candidates.length > 0) {
    lines.push('| Pattern | Mapped check | Relative path | Line | Reason |');
    lines.push('|---|---|---|---|---|');
    for (const candidate of folder.candidates) {
      lines.push(`| ${cell(candidate.patternId)} (${cell(candidate.pattern)}) | ${cell(candidate.mappedCheck)} | ${cell(candidate.path)} | ${candidate.line > 0 ? candidate.line : '-'} | ${cell(candidate.reason)} |`);
    }
    lines.push('');
  }
  return lines;
}

function renderWafSection(job: Job, lang: ReportLang): string[] {
  const en = lang === 'en';
  const observations = job.wafObservations ?? [];
  const lines: string[] = [en ? '## WAF and challenge observations' : '## Observasi WAF dan challenge', ''];
  if (observations.length === 0) {
    lines.push(en ? 'No WAF, challenge, or non-application rate-limit response was observed.' : 'Tidak ada respons WAF, challenge, atau rate limit non-aplikasi yang teramati.');
    lines.push('');
    return lines;
  }
  const blocked = observations.filter((item) => item.blocked).length;
  lines.push(
    en
      ? `- Observations: ${observations.length}; blocked: ${blocked}. A blocked response cannot support a BERSIH conclusion.`
      : `- Observasi: ${observations.length}; diblokir: ${blocked}. Respons yang diblokir tidak dapat mendukung kesimpulan BERSIH.`,
  );
  lines.push('');
  lines.push(en ? '| Check | Status | Classification | Blocked | Reason |' : '| Check | Status | Klasifikasi | Diblokir | Alasan |');
  lines.push('|---|---|---|---|---|');
  for (const item of observations.slice(0, 100)) {
    lines.push(`| ${cell(item.checkId)} | ${item.status} | ${cell(item.classification)} | ${item.blocked ? 'yes' : 'no'} | ${cell(item.reason)} |`);
  }
  lines.push('');
  return lines;
}

function renderSummarySection(
  job: Job,
  catalog: Catalog,
  coverage: ReturnType<typeof buildCoverage>,
  findings: Finding[],
  lang: ReportLang,
): string[] {
  const en = lang === 'en';
  const autoChecks = catalog.checks.filter((check) => check.otomasi === 'otomatis');
  const recordedAuto = autoChecks.filter((check) => job.results[check.id]).length;
  const manualChecks = catalog.checks.filter((check) => check.otomasi === 'manual');
  const manualFilled = manualChecks.filter((check) => {
    const entry = job.manual[check.id];
    return Boolean(entry && entry.status !== 'Belum');
  }).length;
  const manualPending = manualChecks.length - manualFilled;
  const observations = job.wafObservations ?? [];
  const blocked = observations.filter((item) => item.blocked);
  const blockedChecks = Array.from(new Set(blocked.map((item) => item.checkId)));
  const count = (status: string) => coverage.filter((row) => row.status === status).length;
  const openFindings = findings.filter((finding) => finding.lifecycleStatus !== 'TERVERIFIKASI').length;
  const totalChecks = catalog.checks.length;
  const checksRun = recordedAuto + manualFilled;
  const partialRenders = observations.filter((item) => item.classification === 'challenge_partial_render').length;

  const lines: string[] = [en ? '## Summary' : '## Ringkasan', ''];
  if (en) {
    lines.push(`- App version: ${APP_VERSION}`);
    lines.push(`- Checks run: ${checksRun} of ${totalChecks} checks (automatic results recorded: ${recordedAuto} of ${autoChecks.length}; manual checks filled: ${manualFilled} of ${manualChecks.length}).`);
    lines.push(`- Manual checks still pending (Belum): ${manualPending}. J2 is not automatically testable.`);
    lines.push(`- Coverage totals: ${count('TEMUAN')} TEMUAN, ${count('BERSIH')} BERSIH, ${count('TIDAK BISA DIUJI')} TIDAK BISA DIUJI, ${count('Belum')} Belum.`);
    lines.push(`- Confirmed findings: ${findings.length} (open: ${openFindings}, verified: ${findings.length - openFindings}).`);
    lines.push(`- WAF/challenge blocked responses observed: ${blocked.length}${blockedChecks.length > 0 ? `; checks affected: ${blockedChecks.join(', ')}` : ''}; partial-render challenge pages: ${partialRenders}.`);
    lines.push('- Honest reading: BERSIH only means that specific check ran and matched its clean criteria. It is not a security guarantee. TIDAK BISA DIUJI, Belum, WAF-blocked, and unproven items are not clean results.');
  } else {
    lines.push(`- Versi aplikasi: ${APP_VERSION}`);
    lines.push(`- Pemeriksaan dijalankan: ${checksRun} dari ${totalChecks} check (hasil otomatis tercatat: ${recordedAuto} dari ${autoChecks.length}; pemeriksaan manual terisi: ${manualFilled} dari ${manualChecks.length}).`);
    lines.push(`- Pemeriksaan manual masih menunggu (Belum): ${manualPending}. J2 tidak dapat diuji otomatis.`);
    lines.push(`- Total cakupan: ${count('TEMUAN')} TEMUAN, ${count('BERSIH')} BERSIH, ${count('TIDAK BISA DIUJI')} TIDAK BISA DIUJI, ${count('Belum')} Belum.`);
    lines.push(`- Temuan terkonfirmasi: ${findings.length} (terbuka: ${openFindings}, terverifikasi: ${findings.length - openFindings}).`);
    lines.push(`- Respons yang diblokir WAF/challenge: ${blocked.length}${blockedChecks.length > 0 ? `; pemeriksaan terdampak: ${blockedChecks.join(', ')}` : ''}; halaman challenge partial render: ${partialRenders}.`);
    lines.push('- Pembacaan jujur: BERSIH hanya berarti pemeriksaan tersebut berjalan dan memenuhi kriteria bersihnya. Itu bukan jaminan keamanan. TIDAK BISA DIUJI, Belum, diblokir WAF, dan item yang belum terbukti bukan hasil bersih.');
  }
  lines.push('');
  return lines;
}

export function renderReportMarkdown(
  job: Job,
  catalog: Catalog,
  guidance?: GuidanceCatalog | Record<string, GuidanceEntry>,
  lang: ReportLang = 'id',
): string {
  const guideMap = guidanceMapOf(guidance);
  const coverage = buildCoverage(job, catalog);
  const findings = buildFindings(job, catalog, guideMap);
  const checkById = new Map(catalog.checks.map((check) => [check.id, check]));
  const store = readLifecycleStore(job.scope.outputDir);
  const finished = job.finishedAt || job.updatedAt || job.createdAt;
  const shortSha = job.catalogSha256.slice(0, 12);
  const en = lang === 'en';

  const open = findings.filter((finding) => finding.lifecycleStatus !== 'TERVERIFIKASI');
  const verifiedIds = new Set<string>();
  const verifiedLines: string[] = [];
  for (const record of Object.values(store)) {
    if (record.status !== 'TERVERIFIKASI') continue;
    verifiedIds.add(record.id);
    const current = findings.find((finding) => finding.id === record.id);
    if (current) {
      verifiedLines.push(`- ${record.id} (${record.checkId}) - ${current.title} - verified at ${record.verifiedAt || 'unknown'}`);
    } else {
      verifiedLines.push(`- ${record.id} (${record.checkId}) at ${record.asset} - verified at ${record.verifiedAt || 'unknown'}`);
    }
  }
  for (const finding of findings) {
    if (finding.lifecycleStatus === 'TERVERIFIKASI' && !verifiedIds.has(finding.id)) {
      verifiedIds.add(finding.id);
      verifiedLines.push(`- ${finding.id} (${finding.checkId}) - ${finding.title} - verified at ${finding.verifiedAt || 'unknown'}`);
    }
  }

  const lines: string[] = [];
  lines.push(en ? `# Pentest Report - ${job.id}` : `# Laporan Pentest - ${job.id}`);
  lines.push('');
  lines.push(
    en
      ? `Generated with catalog version ${shortSha} at ${finished}`
      : `Dibuat dengan katalog versi ${shortSha} pada ${finished}`,
  );
  lines.push('');
  lines.push(`- ${en ? 'App version' : 'Versi aplikasi'}: ${APP_VERSION}`);
  lines.push(`- Job status: ${job.status}${job.stopReason ? ` (${job.stopReason})` : ''}${job.error ? ` - ${job.error}` : ''}`);
  lines.push(`- Schema version: ${job.schemaVersion}`);
  lines.push(`- Catalog SHA-256: ${job.catalogSha256}`);
  lines.push(`- Paths SHA-256: ${job.pathsSha256}`);
  lines.push(`- Dependency baseline SHA-256: ${job.baselineSha256}`);
  lines.push(`- Result counts: ${coverage.filter((row) => row.status === 'TEMUAN').length} TEMUAN, ${coverage.filter((row) => row.status === 'BERSIH').length} BERSIH, ${coverage.filter((row) => row.status === 'TIDAK BISA DIUJI').length} TIDAK BISA DIUJI, ${coverage.filter((row) => row.status === 'Belum').length} Belum`);
  lines.push('');

  lines.push(...renderSummarySection(job, catalog, coverage, findings, lang));
  lines.push(...renderScope(job, lang));
  lines.push(...renderAuthorizationProof(job, lang));
  lines.push(...renderCoverageTable(job, catalog, lang));

  lines.push('## Confirmed findings (open)');
  lines.push('');
  if (open.length === 0) {
    lines.push(en ? 'No open confirmed findings were recorded in this job.' : 'No open confirmed findings were recorded in this job.');
    lines.push('');
  } else {
    for (const finding of open) {
      const check = checkById.get(finding.checkId);
      lines.push(...renderFindingBlock(finding, check?.catatan_severity));
    }
  }

  lines.push('## Verified findings');
  lines.push('');
  if (verifiedLines.length === 0) {
    lines.push(en ? 'No finding has reached TERVERIFIKASI (two clean retests) yet.' : 'No finding has reached TERVERIFIKASI (two clean retests) yet.');
  } else {
    for (const line of verifiedLines) lines.push(line);
  }
  lines.push('');

  lines.push(en ? '## Unproven' : '## Belum terbukti');
  lines.push('');
  const unproven: string[] = [];
  if (job.folder) {
    for (const candidate of job.folder.candidates) {
      unproven.push(
        `- Folder audit candidate ${candidate.patternId} (mapped to ${candidate.mappedCheck}) at ${candidate.path}:${candidate.line > 0 ? candidate.line : '-'} - ${candidate.reason}. Candidate only, not a confirmed finding.`,
      );
    }
  }
  for (const row of coverage) {
    if (row.status !== 'TEMUAN' || row.source !== 'auto') continue;
    const result = job.results[row.id];
    if (!result || result.evidence.length === 0) {
      unproven.push(`- ${row.id} (${row.titik_uji}) was marked TEMUAN without an evidence block; unproven until re-tested.`);
    }
  }
  if (unproven.length === 0) {
    lines.push('No unproven candidate or TEMUAN without evidence was recorded. Folder audit matches are candidates and are listed separately below; they are never treated as confirmed findings.');
  } else {
    for (const line of unproven) lines.push(line);
  }
  lines.push('');

  lines.push(...renderFolderSection(job));
  lines.push(...renderWafSection(job, lang));

  lines.push(en ? '## Cannot be tested and not yet tested' : '## TIDAK BISA DIUJI and not yet tested');
  lines.push('');
  const cannot = coverage.filter((row) => row.status === 'TIDAK BISA DIUJI');
  if (cannot.length === 0) {
    lines.push('No catalog check is in TIDAK BISA DIUJI state.');
  } else {
    for (const row of cannot) lines.push(`- ${row.id} (${row.titik_uji}): ${row.alasan}`);
  }
  const pendingManual = coverage.filter((row) => row.status === 'Belum');
  if (pendingManual.length > 0) {
    lines.push(`- Manual checks still Belum: ${pendingManual.map((row) => row.id).join(', ')}`);
  }
  lines.push(`- J2 note: ${J2_REASON} ${J2_NOTE}`);
  lines.push('');

  lines.push('## Limitations');
  lines.push('');
  lines.push('- J1 performs one TLS handshake and reports the negotiated protocol and cipher. It does not enumerate every supported cipher suite.');
  lines.push('- K4 compares detected client library versions only with the local catalog/dependency-baseline.json; no npm registry or external advisory service is called.');
  lines.push('- C1 runs only with the explicit login-burst toggle, a declared login endpoint, and a declared test account; it stops at the first 429, Retry-After, lockout message, or consecutive 5xx.');
  lines.push('- G1 sends at most 30 GET probes; this implementation uses 10 GET probes at the configured rate limit.');
  lines.push('- The app makes no AI calls and no external service calls other than ownership verification explicitly requested by the user.');
  lines.push('- BERSIH means the listed check ran and matched its kriteria_bersih; it is not a claim that the asset is secure.');
  lines.push('- TERVERIFIKASI requires at least two clean retests after DIPERBAIKI; a manual click alone never verifies a finding.');
  lines.push('- A WAF, challenge page, or HTML rate-limit response downgrades an affected check to TIDAK BISA DIUJI; a blocked response is never reported as BERSIH.');
  lines.push(`- Evidence manifests and schedule files are signed with Ed25519. ${SIGNATURE_THREAT_MODEL}`);
  lines.push('- The authorization proof is a recorded owner declaration in SCOPE, not an independently verified certificate.');
  lines.push('');

  return redactEvidenceText(lines.join('\n'));
}

export function renderProgressMarkdown(job: Job, catalog: Catalog, guidance?: GuidanceCatalog | Record<string, GuidanceEntry>): string {
  const guideMap = guidanceMapOf(guidance);
  const coverage = buildCoverage(job, catalog);
  const lines: string[] = [];
  lines.push(`# Findings and progress - ${job.id}`);
  lines.push('');
  lines.push(`Dibuat dengan katalog versi ${job.catalogSha256.slice(0, 12)} pada ${job.updatedAt || job.createdAt}`);
  lines.push('');
  lines.push(`- Status: ${job.status}${job.stopReason ? ` (${job.stopReason})` : ''}${job.error ? ` - ${job.error}` : ''}`);
  lines.push(`- Requests made: ${job.stats.requestsMade}`);
  lines.push(`- Started: ${job.startedAt || '-'}; finished: ${job.finishedAt || '-'}`);
  lines.push('');
  lines.push('## Coverage');
  lines.push('');
  lines.push('| ID | Kategori | Titik uji | Metode | Hasil | Status | Alasan |');
  lines.push('|---|---|---|---|---|---|---|');
  for (const row of coverage) {
    lines.push(`| ${cell(row.id)} | ${cell(row.kategori)} | ${cell(row.titik_uji)} | ${cell(row.metode)} | ${cell(clip(row.hasil, 300))} | ${cell(row.status)} | ${cell(row.alasan)} |`);
  }
  lines.push('');

  lines.push('## Automatic check details');
  lines.push('');
  for (const check of catalog.checks) {
    if (check.otomasi !== 'otomatis') continue;
    const result = job.results[check.id];
    if (!result) continue;
    lines.push(`### ${check.id} - ${result.status}`);
    lines.push('');
    lines.push(`- Test point: ${check.titik_uji}`);
    lines.push(`- Summary: ${result.summary}`);
    if (result.reason) lines.push(`- Reason: ${result.reason}`);
    for (const note of result.notes) lines.push(`- Note: ${note}`);
    for (const item of result.evidence.slice(0, 8)) {
      lines.push(`- Evidence: ${item.label} (${item.request.method} ${item.request.url})${item.response?.note ? ` - ${item.response.note}` : ''}${item.observation ? ` - ${item.observation}` : ''}`);
    }
    lines.push('');
  }

  const filledManual = Object.values(job.manual).filter((entry) => entry.status !== 'Belum');
  lines.push('## Manual entries');
  lines.push('');
  if (filledManual.length === 0) {
    lines.push('No manual check has been filled yet.');
  } else {
    for (const entry of filledManual.sort((a, b) => a.checkId.localeCompare(b.checkId))) {
      const check = catalog.checks.find((item) => item.id === entry.checkId);
      lines.push(`### ${entry.checkId} - ${entry.status}`);
      lines.push('');
      lines.push(`- Test point: ${check?.titik_uji || ''}`);
      lines.push(`- Evidence: ${entry.evidence}`);
      if (entry.notes) lines.push(`- Notes: ${entry.notes}`);
      if (entry.suggestedFix) lines.push(`- Suggested Fix: ${entry.suggestedFix}`);
      lines.push('');
    }
  }

  const findings = buildFindings(job, catalog, guideMap);
  lines.push('## Findings and lifecycle');
  lines.push('');
  if (findings.length === 0) {
    lines.push('No confirmed findings in this job yet.');
  } else {
    for (const finding of findings) {
      lines.push(`- ${finding.id} (${finding.checkId}, ${finding.lifecycleStatus || 'DITEMUKAN'}): ${finding.title}`);
    }
  }
  lines.push('');

  if (job.retests && job.retests.length > 0) {
    lines.push('## Retests');
    lines.push('');
    for (const retest of job.retests) {
      lines.push(`- ${retest.ranAt} ${retest.findingId} (${retest.mode}): ${retest.status} - ${retest.detail}`);
    }
    lines.push('');
  }

  lines.push(...renderFolderSection(job));
  return redactEvidenceText(lines.join('\n'));
}

export function normalizeReportLang(value: unknown): ReportLang {
  return value === 'en' ? 'en' : 'id';
}

export function renderMarkdown(
  job: Job,
  catalog: Catalog,
  mode: 'report' | 'progress' = 'report',
  guidance?: GuidanceCatalog | Record<string, GuidanceEntry>,
  lang: ReportLang = 'id',
): string {
  return mode === 'progress'
    ? renderProgressMarkdown(job, catalog, guidance)
    : renderReportMarkdown(job, catalog, guidance, normalizeReportLang(lang));
}
