import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { Catalog, GuidanceCatalog, GuidanceEntry, Job } from './types';
import { buildCoverage, buildFindings } from './coverage';
import { APP_VERSION, buildFixPromptMap, renderCombinedFixPrompts, sha256Hex } from './lifecycle';
import { renderMarkdown } from './report';
import { redactDeep, redactEvidenceDeep, redactEvidenceText } from './redact';
import { assertAppVersion } from './version';
import { runtimeMetadata } from './runtime';
import {
  openSigningKey,
  SIGNATURE_THREAT_MODEL,
  signObject,
  unsignedPayload,
  verifySignedObject,
  type SigningKey,
  type TrustedKey,
} from './signing';
import { BASELINE_PATH, CATALOG_PATH, GUIDANCE_PATH, PATHS_PATH } from './catalog';

export const JOB_ARTIFACT_FILES = [
  'job.json',
  'findings.md',
  'report.md',
  'request-log.jsonl',
  'manifest.json',
  'fix-prompts.md',
  'SHA256SUMS',
  'verify-manifest.mjs',
] as const;

export const VERIFICATION_DIR = 'verification';
export const VERIFICATION_README = `${VERIFICATION_DIR}/README.md`;
export const VERIFICATION_PUBLIC_KEY = `${VERIFICATION_DIR}/public-key.pem`;
export const VERIFICATION_KEY_ID = `${VERIFICATION_DIR}/key-id.txt`;

export const TREE_HASH_DIRS = ['fix-prompts', 'catalog', VERIFICATION_DIR] as const;

export interface CatalogCopies {
  checks: Buffer;
  paths: Buffer;
  baseline: Buffer;
  guidance: Buffer;
}

export interface ArtifactWriteOptions {
  secrets?: string[];
  guidance?: GuidanceCatalog;
  guidanceSha256?: string;
  /** Pass null explicitly to write an unsigned manifest (for example after key loss). */
  signingKey?: SigningKey | null;
  stateDir?: string;
  catalogCopies?: CatalogCopies;
}

export interface BundleVerification {
  valid: boolean;
  signed: boolean;
  signatureValid: boolean;
  hashesValid: boolean;
  treesValid: boolean;
  sumsValid: boolean;
  trusted: boolean;
  keyId: string | null;
  manifestVersion: number | null;
  appVersion: string | null;
  missing: string[];
  mismatched: string[];
  unlisted: string[];
  treeMismatch: string[];
  reason?: string;
}

export interface VerifyOptions {
  /**
   * Keys trusted by the local app trust store. When provided, the manifest key
   * must match one of these public keys, so re-signing with an unknown key fails
   * even if the bundle's own verification folder was replaced.
   */
  trustedKeys?: TrustedKey[];
}

function assertSafeJobId(jobId: string): void {
  if (!/^job-[a-z0-9-]+$/.test(jobId)) {
    throw new Error('Invalid job id');
  }
}

// All artifacts for one job live only under <outputDir>/<jobId>. The relative
// path is checked after resolving so the job can never escape the chosen folder.
export function ensureJobDir(outputDir: string, jobId: string): string {
  assertSafeJobId(jobId);
  if (!path.isAbsolute(outputDir)) throw new Error('Output folder must be an absolute path');
  const root = path.resolve(outputDir);
  const jobDir = path.join(root, jobId);
  const relative = path.relative(root, jobDir);
  if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) {
    throw new Error('Job folder escapes the chosen output folder');
  }
  fs.mkdirSync(jobDir, { recursive: true });
  return jobDir;
}

function guidanceMapOf(guidance?: GuidanceCatalog | Record<string, GuidanceEntry>): Record<string, GuidanceEntry> {
  if (!guidance) return {};
  return 'checks' in guidance ? (guidance as GuidanceCatalog).checks : (guidance as Record<string, GuidanceEntry>);
}

function writeFileAtomic(file: string, body: string | Buffer): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temp = `${file}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`;
  fs.writeFileSync(temp, body);
  fs.renameSync(temp, file);
}

function hashFile(file: string): string {
  return sha256Hex(fs.readFileSync(file));
}

function listRelativeFiles(root: string, dir = root, out: string[] = []): string[] {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    const relative = path.relative(root, full).split(path.sep).join('/');
    if (entry.isDirectory()) listRelativeFiles(root, full, out);
    else if (entry.isFile()) out.push(relative);
  }
  return out;
}

export function treeHashFor(hashes: Record<string, string>, dir: string): string {
  const prefix = `${dir}/`;
  const lines = Object.entries(hashes)
    .filter(([key]) => key.startsWith(prefix))
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([key, value]) => `${key}:${value}`);
  return sha256Hex(Buffer.from(lines.length > 0 ? `${lines.join('\n')}\n` : '', 'utf8'));
}

function computeHashTrees(hashes: Record<string, string>): Record<string, string> {
  const trees: Record<string, string> = {};
  for (const dir of TREE_HASH_DIRS) trees[dir] = treeHashFor(hashes, dir);
  return trees;
}

function localCatalogCopies(): CatalogCopies {
  return {
    checks: fs.readFileSync(CATALOG_PATH),
    paths: fs.readFileSync(PATHS_PATH),
    baseline: fs.readFileSync(BASELINE_PATH),
    guidance: fs.existsSync(GUIDANCE_PATH) ? fs.readFileSync(GUIDANCE_PATH) : Buffer.from('{"checks":{}}'),
  };
}

function standaloneVerifierSource(): Buffer | undefined {
  const file = path.join(import.meta.dir, '..', 'tools', 'verify-manifest.mjs');
  return fs.existsSync(file) ? fs.readFileSync(file) : undefined;
}

function manualProcedureText(): string {
  return [
    'Manual sha256 check without the verifier script:',
    '  Linux/macOS/Git Bash (from the bundle folder): sha256sum -c SHA256SUMS',
    '  PowerShell (from the bundle folder): Get-Content SHA256SUMS | ForEach-Object { $h,$f = $_ -split "  ",2; $a = (Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash.ToLower(); if ($a -ne $h) { Write-Output "MISMATCH $f" } }',
    '  Then compare each manifest.json hashes entry with the computed sha256 of that file. manifest.json is covered by the Ed25519 signature, not by its own hashes map.',
  ].join('\n');
}

function verificationReadme(signingKey: SigningKey | null): string {
  const signed = Boolean(signingKey);
  const lines: string[] = [];
  lines.push('# Evidence bundle verification');
  lines.push('');
  lines.push(`App version: ${APP_VERSION}`);
  lines.push(`Manifest signature: ${signed ? `Ed25519 signed (key id ${signingKey!.keyId})` : 'UNSIGNED (no signing key was available when this manifest was written)'}`);
  lines.push('');
  lines.push('This folder can be verified without the app, without the repository, and without Bun. You only need Node.js 18 or newer for the verifier script.');
  lines.push('');
  lines.push('## 1. Standalone verifier (Node.js built-ins only)');
  lines.push('');
  lines.push('Copy this whole bundle folder to any clean folder, open a terminal there, then run:');
  lines.push('');
  lines.push('  node verify-manifest.mjs');
  lines.push('');
  lines.push('Or from another directory:');
  lines.push('');
  lines.push('  node verify-manifest.mjs <bundle folder>');
  lines.push('');
  lines.push('Exit code 0 and "RESULT: VALID" mean the Ed25519 signature is valid, every hash matches, hash trees match, SHA256SUMS matches, and no unlisted file exists. The verifier uses verification/public-key.pem as its trust anchor when that file exists, so a manifest re-signed with a different key is rejected.');
  lines.push('');
  lines.push('## 2. Manual sha256sum procedure');
  lines.push('');
  lines.push(manualProcedureText());
  lines.push('');
  lines.push('## 3. What the signature proves');
  lines.push('');
  lines.push(SIGNATURE_THREAT_MODEL);
  lines.push('');
  lines.push('The private key stays in a user-writable keys/ directory and is never copied into this bundle.');
  lines.push('');
  return lines.join('\n');
}

interface VerificationMetaOptions {
  signingKey: SigningKey | null;
  signedAt: string;
}

function verificationMeta(options: VerificationMetaOptions): Record<string, unknown> {
  const { signingKey, signedAt } = options;
  return {
    package: `${VERIFICATION_DIR}/`,
    readme: VERIFICATION_README,
    publicKey: signingKey ? VERIFICATION_PUBLIC_KEY : null,
    keyId: signingKey?.keyId ?? null,
    signed: Boolean(signingKey),
    signedAt: signingKey ? signedAt : null,
    standaloneCommand: 'node verify-manifest.mjs',
    standaloneVerifier: 'verify-manifest.mjs',
    manualProcedure: manualProcedureText(),
    threatModel: SIGNATURE_THREAT_MODEL,
  };
}

function writeVerificationPackage(jobDir: string, signingKey: SigningKey | null): void {
  const dir = path.join(jobDir, VERIFICATION_DIR);
  fs.mkdirSync(dir, { recursive: true });
  if (signingKey) {
    writeFileAtomic(path.join(jobDir, VERIFICATION_PUBLIC_KEY), signingKey.publicKeyPem);
    writeFileAtomic(path.join(jobDir, VERIFICATION_KEY_ID), `${signingKey.keyId}\n`);
  } else {
    for (const relative of [VERIFICATION_PUBLIC_KEY, VERIFICATION_KEY_ID]) {
      const file = path.join(jobDir, relative);
      if (fs.existsSync(file)) fs.unlinkSync(file);
    }
  }
  writeFileAtomic(path.join(jobDir, VERIFICATION_README), verificationReadme(signingKey));
}

// Writes every job artifact. All content passes through central redaction
// before it reaches disk; evidence-level redaction also removes third-party
// personal-data patterns. The manifest hashes every file in the job folder
// (including per-finding fix prompts, catalog copies, verification package,
// and the standalone verifier) and is signed with Ed25519 when a signing key is
// available. Without a key the manifest is still written, marked unsigned.
export function writeJobArtifacts(job: Job, catalog: Catalog, options: ArtifactWriteOptions = {}): void {
  const secrets = options.secrets ?? [];
  const guidance = options.guidance ?? { checks: {} };
  const guideMap = guidanceMapOf(guidance);

  if (!job.jobDir) {
    job.jobDir = ensureJobDir(job.scope.outputDir, job.id);
  }
  const jobDir = job.jobDir;
  job.findingsPath = path.join(jobDir, 'findings.md');
  job.reportPath = path.join(jobDir, 'report.md');
  job.manifestPath = path.join(jobDir, 'manifest.json');
  job.fixPromptsPath = path.join(jobDir, 'fix-prompts.md');
  const fixDir = path.join(jobDir, 'fix-prompts');

  // findings.md: incremental progress log.
  const findingsMarkdown = redactEvidenceText(renderMarkdown(job, catalog, 'progress', guidance), secrets);
  writeFileAtomic(job.findingsPath, findingsMarkdown);

  // report.md: full report with coverage and finding blocks.
  const reportMarkdown = redactEvidenceText(renderMarkdown(job, catalog, 'report', guidance), secrets);
  writeFileAtomic(job.reportPath, reportMarkdown);

  // request-log.jsonl: one JSON line per request or redirect hop.
  const logBody = job.logs
    .map((entry) => redactEvidenceText(JSON.stringify(entry), secrets))
    .join('\n');
  writeFileAtomic(path.join(jobDir, 'request-log.jsonl'), logBody ? `${logBody}\n` : '');

  // Fix prompts: one .md per confirmed finding plus one combined file.
  const findings = buildFindings(job, catalog, guidance);
  const prompts = buildFixPromptMap(job, findings, catalog, guideMap);
  fs.mkdirSync(fixDir, { recursive: true });
  const safePrompts: Record<string, string> = {};
  for (const [id, prompt] of Object.entries(prompts)) {
    const safeId = id.replace(/[^A-Za-z0-9-]/g, '_');
    const safe = redactEvidenceText(prompt, secrets);
    safePrompts[safeId] = safe;
    writeFileAtomic(path.join(fixDir, `${safeId}.md`), `${safe}\n`);
  }
  // Remove only stale files previously generated by this app in this job's
  // own fix-prompts folder (pattern <check_id>-<8 hex>.md).
  try {
    for (const name of fs.readdirSync(fixDir)) {
      if (!/^[A-Z]\d+-[0-9a-f]{8}\.md$/.test(name)) continue;
      if (!(name.slice(0, -3) in safePrompts)) {
        fs.unlinkSync(path.join(fixDir, name));
      }
    }
  } catch {
    // Cleanup is best effort; current prompt files were already written.
  }
  writeFileAtomic(job.fixPromptsPath, redactEvidenceText(renderCombinedFixPrompts(safePrompts), secrets));

  // job.json: full structured state, no secrets.
  const safeJob = redactEvidenceDeep(job, secrets);
  writeFileAtomic(path.join(jobDir, 'job.json'), `${JSON.stringify(safeJob, null, 2)}\n`);

  // Catalog copies: the exact raw catalog files used for this job, so the
  // bundle can be re-checked later without the original repo.
  const copies = options.catalogCopies ?? localCatalogCopies();
  const catalogDir = path.join(jobDir, 'catalog');
  writeFileAtomic(path.join(catalogDir, 'checks.json'), copies.checks);
  writeFileAtomic(path.join(catalogDir, 'paths.json'), copies.paths);
  writeFileAtomic(path.join(catalogDir, 'dependency-baseline.json'), copies.baseline);
  writeFileAtomic(path.join(catalogDir, 'guidance.json'), copies.guidance);

  // Standalone verifier (Node built-ins only) copied next to the evidence.
  const verifier = standaloneVerifierSource();
  if (verifier) writeFileAtomic(path.join(jobDir, 'verify-manifest.mjs'), verifier);

  const signingKey =
    options.signingKey !== undefined ? options.signingKey : openSigningKey(options.stateDir);

  // Verification package: instructions, public key (when signed), key id.
  writeVerificationPackage(jobDir, signingKey);

  // SHA256SUMS covers every content file except manifest.json and itself.
  const contentFiles = listRelativeFiles(jobDir)
    .filter((relative) => relative !== 'manifest.json' && relative !== 'SHA256SUMS')
    .sort();
  const contentHashes: Record<string, string> = {};
  for (const relative of contentFiles) contentHashes[relative] = hashFile(path.join(jobDir, relative));
  const sumsBody = contentFiles.map((relative) => `${contentHashes[relative]}  ${relative}`).join('\n');
  writeFileAtomic(path.join(jobDir, 'SHA256SUMS'), sumsBody ? `${sumsBody}\n` : '');

  // manifest.json last, hashing every file in the job folder and signing the
  // result with Ed25519 when a key is available.
  const coverage = buildCoverage(job, catalog);
  const checksRun = catalog.checks
    .filter((check) => check.otomasi === 'otomatis' && job.results[check.id])
    .map((check) => {
      const result = job.results[check.id];
      return {
        id: check.id,
        status: result.status,
        ranAt: result.ranAt,
        ...(result.reason ? { reason: result.reason } : {}),
      };
    });
  const tidakBisa = coverage
    .filter((row) => row.status === 'TIDAK BISA DIUJI')
    .map((row) => ({ id: row.id, otomasi: row.otomasi, alasan: row.alasan }));
  const manualPending = coverage.filter((row) => row.status === 'Belum').map((row) => row.id);
  const fileHashes: Record<string, string> = {
    ...contentHashes,
    SHA256SUMS: hashFile(path.join(jobDir, 'SHA256SUMS')),
  };
  const wafObservations = job.wafObservations ?? [];
  const signedAt = new Date().toISOString();
  const runtime = runtimeMetadata();
  const payload: Record<string, unknown> = {
    manifestVersion: 2,
    appVersion: assertAppVersion(APP_VERSION, 'manifest appVersion'),
    jobId: job.id,
    generatedAt: signedAt,
    startedAt: job.startedAt ?? null,
    finishedAt: job.finishedAt ?? null,
    jobStatus: job.status,
    runtime,
    authorization: job.authorization ?? null,
    retention: job.retention ?? null,
    hashes: fileHashes,
    hashTrees: computeHashTrees(fileHashes),
    checksRun,
    tidakBisa,
    manualPending,
    waf: {
      observationCount: wafObservations.length,
      blockedCount: wafObservations.filter((item) => item.blocked).length,
      partialRenderCount: wafObservations.filter((item) => item.classification === 'challenge_partial_render').length,
      classifications: Array.from(new Set(wafObservations.map((item) => item.classification))),
    },
    verification: verificationMeta({ signingKey, signedAt }),
    signed: Boolean(signingKey),
    note: `Evidence manifest hashed over every bundle file. ${SIGNATURE_THREAT_MODEL}`,
  };
  const manifest = signingKey ? signObject(payload, signingKey, signedAt) : payload;
  // The manifest is written without post-signing redaction so the signature
  // covers the exact bytes that verifiers read back.
  writeFileAtomic(job.manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
}

function parseSums(text: string): Map<string, string> | null {
  const map = new Map<string, string>();
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const match = /^([0-9a-f]{64})  (.+)$/.exec(line);
    if (!match) return null;
    map.set(match[2], match[1]);
  }
  return map;
}

// Re-verifies a job bundle on disk: Ed25519 signature, every listed sha256,
// hash trees, SHA256SUMS, and unlisted files. Used by the verify API and tests.
export function verifyJobArtifacts(jobDir: string, options: VerifyOptions = {}): BundleVerification {
  const result: BundleVerification = {
    valid: false,
    signed: false,
    signatureValid: false,
    hashesValid: false,
    treesValid: false,
    sumsValid: false,
    trusted: false,
    keyId: null,
    manifestVersion: null,
    appVersion: null,
    missing: [],
    mismatched: [],
    unlisted: [],
    treeMismatch: [],
  };
  const manifestFile = path.join(jobDir, 'manifest.json');
  if (!fs.existsSync(manifestFile)) {
    result.reason = 'manifest.json is missing';
    return result;
  }
  let manifest: Record<string, unknown>;
  try {
    manifest = JSON.parse(fs.readFileSync(manifestFile, 'utf8')) as Record<string, unknown>;
  } catch (error) {
    result.reason = `manifest.json is not valid JSON: ${error instanceof Error ? error.message : String(error)}`;
    return result;
  }
  if (typeof manifest.manifestVersion === 'number') result.manifestVersion = manifest.manifestVersion;
  if (typeof manifest.appVersion === 'string') result.appVersion = manifest.appVersion;
  if (typeof manifest.keyId === 'string') result.keyId = manifest.keyId;
  result.signed =
    manifest.signatureAlgorithm === 'ed25519' &&
    typeof manifest.signature === 'string' &&
    manifest.signature.length > 0;

  const packageKeyFile = path.join(jobDir, VERIFICATION_PUBLIC_KEY);
  let trustedPublicKey: string | undefined;
  if (fs.existsSync(packageKeyFile)) {
    trustedPublicKey = fs.readFileSync(packageKeyFile, 'utf8');
  }
  if (options.trustedKeys) {
    const keyId = typeof manifest.keyId === 'string' ? manifest.keyId : '';
    const trusted = options.trustedKeys.find((entry) => entry.keyId === keyId);
    if (!trusted) {
      result.reason = 'manifest signing key is not in the local trust store';
      return result;
    }
    trustedPublicKey = trusted.publicKeyPem;
    result.trusted = true;
  }
  const signature = verifySignedObject(manifest, trustedPublicKey);
  result.signatureValid = signature.valid;
  if (!trustedPublicKey && result.signed) {
    // No package key and no trust store: the embedded key is self-consistent only.
    result.trusted = false;
  } else if (result.signed && trustedPublicKey) {
    result.trusted = true;
  }
  if (!signature.valid) {
    result.reason = signature.reason || 'manifest signature is invalid';
    return result;
  }

  const hashes = manifest.hashes;
  if (!hashes || typeof hashes !== 'object' || Array.isArray(hashes)) {
    result.reason = 'manifest.hashes is missing';
    return result;
  }
  const hashMap = hashes as Record<string, unknown>;
  const listed = new Set<string>();
  for (const [relative, expected] of Object.entries(hashMap)) {
    listed.add(relative);
    if (typeof expected !== 'string') {
      result.mismatched.push(relative);
      continue;
    }
    const full = path.join(jobDir, relative);
    if (!fs.existsSync(full) || !fs.statSync(full).isFile()) {
      result.missing.push(relative);
      continue;
    }
    if (hashFile(full) !== expected) result.mismatched.push(relative);
  }
  for (const relative of listRelativeFiles(jobDir)) {
    if (relative === 'manifest.json' || listed.has(relative)) continue;
    result.unlisted.push(relative);
  }
  result.missing.sort();
  result.mismatched.sort();
  result.unlisted.sort();
  result.hashesValid = result.missing.length === 0 && result.mismatched.length === 0 && result.unlisted.length === 0;

  // Hash trees: recompute each directory tree from the signed hashes map and
  // compare with the signed hashTrees entry.
  const stringHashes: Record<string, string> = {};
  for (const [key, value] of Object.entries(hashMap)) {
    if (typeof value === 'string') stringHashes[key] = value;
  }
  const trees = manifest.hashTrees;
  if (trees && typeof trees === 'object' && !Array.isArray(trees)) {
    for (const [dir, expected] of Object.entries(trees as Record<string, unknown>)) {
      if (typeof expected !== 'string' || treeHashFor(stringHashes, dir) !== expected) {
        result.treeMismatch.push(dir);
      }
    }
    if (Object.keys(trees).length === 0) result.treeMismatch.push('missing-hashTrees');
  } else {
    result.treeMismatch.push('missing-hashTrees');
  }
  result.treeMismatch.sort();
  result.treesValid = result.treeMismatch.length === 0;

  // SHA256SUMS must mirror the signed hashes map (minus itself).
  const sumsFile = path.join(jobDir, 'SHA256SUMS');
  if (fs.existsSync(sumsFile)) {
    const sums = parseSums(fs.readFileSync(sumsFile, 'utf8'));
    if (!sums) {
      result.sumsValid = false;
    } else {
      const expectedEntries = Object.entries(hashMap).filter(([key]) => key !== 'SHA256SUMS');
      result.sumsValid =
        sums.size === expectedEntries.length &&
        expectedEntries.every(([key, value]) => typeof value === 'string' && sums.get(key) === value);
    }
  } else {
    result.sumsValid = false;
  }

  result.valid = result.signatureValid && result.hashesValid && result.treesValid && result.sumsValid;
  if (!result.valid) {
    if (result.missing.length > 0 || result.mismatched.length > 0) {
      result.reason = 'one or more listed files are missing or do not match their sha256 hash';
    } else if (result.unlisted.length > 0) {
      result.reason = 'job folder contains files that are not listed in the signed manifest';
    } else if (!result.treesValid) {
      result.reason = 'one or more hash trees do not match the signed manifest';
    } else {
      result.reason = 'SHA256SUMS does not match the signed manifest hashes';
    }
  }
  return result;
}

// Signs an existing bundle without rewriting its report, findings, or job.json.
// Used when a bundle was written unsigned (key lost) and a new signing key was
// explicitly created afterwards, or when an operator explicitly re-signs the
// current bundle with the active key. Files must still match the manifest
// hashes; any tampering rejects the operation.
export function signJobBundleArtifacts(jobDir: string, signingKey: SigningKey): Record<string, unknown> {
  const manifestFile = path.join(jobDir, 'manifest.json');
  if (!fs.existsSync(manifestFile)) throw new Error('manifest.json is missing');
  const manifest = JSON.parse(fs.readFileSync(manifestFile, 'utf8')) as Record<string, unknown>;
  const hashes = manifest.hashes;
  if (!hashes || typeof hashes !== 'object' || Array.isArray(hashes)) {
    throw new Error('manifest.hashes is missing');
  }
  for (const [relative, expected] of Object.entries(hashes as Record<string, unknown>)) {
    if (relative === 'SHA256SUMS' || typeof expected !== 'string') continue;
    const full = path.join(jobDir, relative);
    if (!fs.existsSync(full) || !fs.statSync(full).isFile() || hashFile(full) !== expected) {
      throw new Error(`cannot sign: ${relative} is missing or changed since the manifest was generated`);
    }
  }
  const listed = new Set(Object.keys(hashes as Record<string, unknown>));
  for (const relative of listRelativeFiles(jobDir)) {
    if (relative === 'manifest.json' || listed.has(relative)) continue;
    throw new Error(`cannot sign: unlisted file ${relative} is present in the bundle`);
  }
  const signedAt = new Date().toISOString();
  writeVerificationPackage(jobDir, signingKey);
  const contentFiles = listRelativeFiles(jobDir)
    .filter((relative) => relative !== 'manifest.json' && relative !== 'SHA256SUMS')
    .sort();
  const contentHashes: Record<string, string> = {};
  for (const relative of contentFiles) contentHashes[relative] = hashFile(path.join(jobDir, relative));
  const sumsBody = contentFiles.map((relative) => `${contentHashes[relative]}  ${relative}`).join('\n');
  writeFileAtomic(path.join(jobDir, 'SHA256SUMS'), sumsBody ? `${sumsBody}\n` : '');
  const fileHashes: Record<string, string> = {
    ...contentHashes,
    SHA256SUMS: hashFile(path.join(jobDir, 'SHA256SUMS')),
  };
  const base = unsignedPayload(manifest);
  const payload: Record<string, unknown> = {
    ...base,
    hashes: fileHashes,
    hashTrees: computeHashTrees(fileHashes),
    verification: verificationMeta({ signingKey, signedAt }),
    signed: true,
    note: `Evidence manifest hashed over every bundle file. ${SIGNATURE_THREAT_MODEL}`,
  };
  const signed = signObject(payload, signingKey, signedAt);
  writeFileAtomic(manifestFile, `${JSON.stringify(signed, null, 2)}\n`);
  return signed;
}
