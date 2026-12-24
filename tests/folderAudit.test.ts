import { afterEach, describe, expect, test } from 'bun:test';
import fs from 'node:fs';
import path from 'node:path';
import { buildCoverage, buildFindings } from '../src/coverage';
import { JobManager } from '../src/jobManager';
import { J2_REASON } from '../src/scope';
import { FOLDER_MAX_CANDIDATES } from '../src/checks/folderAudit';
import { CATALOG, makeTempDir, readAllJobText, removeDir, runJob } from './helpers';

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) removeDir(tempDirs.pop());
});

function tempDir(prefix = 'pentest-folder-'): string {
  const dir = makeTempDir(prefix);
  tempDirs.push(dir);
  return dir;
}

function write(root: string, relative: string, content: string | Buffer): void {
  const full = path.join(root, relative);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content);
}

describe('read-only folder audit v2', () => {
  test('bounded candidates map to catalog checks, never store matched values, and never close manual checks as BERSIH', async () => {
    const target = tempDir('pentest-folder-target-');
    const secret = 'SECRET_VALUE_DO_NOT_PRINT_123456';
    const envBody = 'FILE_BODY_ONLY_MARKER_ABC=1';
    const outsideMarker = 'OUTSIDE_TARGET_MARKER_XYZ';
    write(target, 'package.json', JSON.stringify({ name: 'synthetic-target', scripts: { test: 'echo ok' } }, null, 2));
    write(
      target,
      'src/app.js',
      [
        `const API_KEY = "${secret}";`,
        'eval(userInput);',
        'const query = "SELECT * FROM users WHERE name = \'" + name + "\'";',
        'const greeting = "hello";',
      ].join('\n'),
    );
    write(target, 'settings.py', 'DEBUG = True\n');
    write(target, '.env', envBody);
    write(target, 'node_modules/pkg/index.js', 'eval(skippedNodeModules);\n');
    write(target, 'dist/bundle.js', 'eval(skippedBuild);\n');
    write(target, 'public/logo.png', Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01, 0x02, 0x03]));
    write(target, 'huge.txt', `eval(huge);\n${'x'.repeat(300 * 1024)}`);

    const outside = tempDir('pentest-folder-outside-');
    write(outside, 'outside.js', `eval(${outsideMarker});\n`);
    let linked = false;
    try {
      fs.symlinkSync(outside, path.join(target, 'linked-outside'), 'junction');
      linked = true;
    } catch {
      linked = false;
    }

    const manager = new JobManager(CATALOG);
    const outputDir = tempDir('pentest-folder-output-');
    const job = await runJob(manager, { target, outputDir, ratePerSecond: 2, maxRequests: 500 });

    expect(job.status).toBe('completed');
    expect(job.kind).toBe('folder');
    expect(job.stats.requestsMade).toBe(0);
    expect(job.logs).toEqual([]);
    expect(job.folder).toBeDefined();
    const folder = job.folder!;

    expect(folder.truncated).toBe(false);
    expect(folder.manifests).toEqual(['package.json']);
    expect(folder.scannedFiles).toBeGreaterThanOrEqual(4);
    expect(folder.scannedBytes).toBeGreaterThan(0);
    expect(folder.skipped.binary).toBeGreaterThanOrEqual(1);
    expect(folder.skipped.tooLarge).toBeGreaterThanOrEqual(1);
    expect(folder.skipped.dirs).toBeGreaterThanOrEqual(2);
    if (linked) expect(folder.skipped.symlinks).toBeGreaterThanOrEqual(1);

    const mapped = new Map<string, string[]>();
    for (const candidate of folder.candidates) {
      expect(path.isAbsolute(candidate.path)).toBe(false);
      expect(candidate.path).not.toContain('..');
      expect(candidate.reason.toLowerCase()).toContain('candidate');
      const list = mapped.get(candidate.mappedCheck) ?? [];
      list.push(candidate.patternId);
      mapped.set(candidate.mappedCheck, list);
    }
    expect(mapped.get('J3')).toContain('L-SECRET');
    expect(mapped.get('F7')).toContain('L-EVAL');
    expect(mapped.get('F1')).toContain('L-SQL');
    expect(mapped.get('B6')).toContain('L-DEBUG');
    expect(mapped.get('A3')).toContain('A3-SENSITIVE-FILE');
    expect(folder.candidates.some((candidate) => candidate.path === '.env' && candidate.line === 0)).toBe(true);

    const jobText = readAllJobText(job.jobDir as string);
    for (const forbidden of [secret, envBody, outsideMarker, 'skippedNodeModules', 'skippedBuild']) {
      expect(jobText).not.toContain(forbidden);
    }
    expect(jobText).toContain('Belum terbukti');
    expect(jobText).toContain('Candidate only, not a confirmed finding.');

    expect(buildFindings(job, CATALOG)).toEqual([]);
    const coverage = buildCoverage(job, CATALOG);
    expect(coverage.length).toBe(76);
    const byId = new Map(coverage.map((row) => [row.id, row]));
    const folderRows = coverage.filter((row) => row.source === 'folder').map((row) => row.id).sort();
    expect(folderRows).toEqual(['A3', 'B6', 'F1', 'F7', 'J3']);
    for (const id of folderRows) {
      expect(byId.get(id)?.status).toBe('TEMUAN');
      expect(byId.get(id)?.hasil).toContain('Kandidat audit folder');
      expect(byId.get(id)?.alasan).toContain('Kandidat audit folder');
    }
    expect(byId.get('A2')?.status).toBe('TIDAK BISA DIUJI');
    expect(byId.get('A2')?.source).toBe('auto');
    expect(byId.get('A1')?.status).toBe('Belum');
    expect(byId.get('J2')).toMatchObject({ status: 'TIDAK BISA DIUJI', alasan: J2_REASON });
    expect(coverage.some((row) => row.status === 'BERSIH')).toBe(false);

    const manifest = JSON.parse(fs.readFileSync(path.join(job.jobDir as string, 'manifest.json'), 'utf8'));
    expect(manifest.checksRun).toEqual([]);
    expect(manifest.manualPending).not.toContain('F1');
    expect(manifest.manualPending).not.toContain('F7');
    expect(manifest.manualPending).toContain('A1');
    expect(manifest.manualPending).toContain('E1');
    expect(manifest.signatureAlgorithm).toBe('ed25519');
    expect(typeof manifest.signature).toBe('string');
    expect(manifest.signature.length).toBeGreaterThan(0);
  }, 20000);

  test('candidate output is capped at 500 with truncation recorded', async () => {
    const target = tempDir('pentest-folder-many-');
    write(target, 'many.js', Array.from({ length: 600 }, (_, index) => `eval(input${index});`).join('\n'));
    const manager = new JobManager(CATALOG);
    const outputDir = tempDir('pentest-folder-many-out-');
    const job = await runJob(manager, { target, outputDir });

    expect(job.status).toBe('completed');
    const folder = job.folder!;
    expect(folder.truncated).toBe(true);
    expect(folder.candidates.length).toBe(FOLDER_MAX_CANDIDATES);
    expect(folder.skipped.limited).toBeGreaterThanOrEqual(1);
    expect(folder.scannedFiles).toBe(1);
  }, 20000);

  test('output folder inside the target is excluded from scanning', async () => {
    const target = tempDir('pentest-folder-inside-');
    const outputDir = path.join(target, 'out');
    write(target, 'src/main.js', 'eval(userInput);\n');
    write(outputDir, 'old.js', 'eval(shouldNotBeScanned);\n');
    const manager = new JobManager(CATALOG);
    const job = await runJob(manager, { target, outputDir });

    expect(job.status).toBe('completed');
    const folder = job.folder!;
    expect(folder.candidates.some((candidate) => candidate.path.startsWith('out/'))).toBe(false);
    expect(folder.skipped.dirs).toBeGreaterThanOrEqual(1);
    expect(folder.manifests).toEqual([]);
    expect(readAllJobText(job.jobDir as string)).not.toContain('shouldNotBeScanned');
  }, 20000);
});
