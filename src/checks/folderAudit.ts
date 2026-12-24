import fs from 'node:fs/promises';
import path from 'node:path';
import type { AuditContext } from '../auditContext';
import type { FolderAuditResult, FolderCandidate } from '../types';
import { StopError } from '../rateLimiter';

export const FOLDER_MAX_FILES = 2000;
export const FOLDER_MAX_FILE_BYTES = 256 * 1024;
export const FOLDER_MAX_DEPTH = 12;
export const FOLDER_MAX_CANDIDATES = 500;

const SKIP_DIRS = new Set([
  'node_modules', '.git', '.svn', '.hg', 'dist', 'build', 'out', '.next', '.nuxt',
  'coverage', '__pycache__', '.venv', 'venv', 'bin', 'obj',
]);

const MANIFESTS = new Set([
  'package.json', 'requirements.txt', 'pyproject.toml', 'Pipfile', 'go.mod',
  'Cargo.toml', 'composer.json', 'Gemfile', 'pom.xml', 'build.gradle',
  'build.gradle.kts', 'mix.exs', 'pubspec.yaml', 'Package.swift',
]);

const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.ico', '.webp', '.bmp', '.pdf', '.zip', '.gz',
  '.tgz', '.7z', '.rar', '.exe', '.dll', '.so', '.dylib', '.bin', '.class', '.jar',
  '.wasm', '.mp4', '.mov', '.mp3', '.wav', '.woff', '.woff2', '.ttf', '.eot', '.otf',
  '.db', '.sqlite', '.sqlite3', '.pyc', '.pyo', '.o', '.a', '.lib', '.pdb', '.map',
]);

interface PatternGroup {
  patternId: string;
  pattern: string;
  mappedCheck: string;
  reason: string;
  tests: RegExp[];
}

const PATTERN_GROUPS: PatternGroup[] = [
  {
    patternId: 'L-SECRET',
    pattern: 'hardcoded secret pattern',
    mappedCheck: 'J3',
    reason: 'Candidate hardcoded credential or secret; review manually. Matched value is never stored or printed.',
    tests: [
      /\bAKIA[0-9A-Z]{16}\b/,
      /\bgh[pousr]_[A-Za-z0-9]{30,}\b/,
      /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/,
      /\b(?:api[_-]?key|secret|password|passwd|token|private[_-]?key)\b\s*[:=]\s*["'][^"'\s]{8,}["']/i,
      /\bbearer\s+[A-Za-z0-9\-._~+/]{20,}/i,
    ],
  },
  {
    patternId: 'L-EVAL',
    pattern: 'eval or equivalent',
    mappedCheck: 'F7',
    reason: 'Candidate dynamic code or command execution primitive; review whether untrusted input can reach it.',
    tests: [
      /(?<![.\w])(?:eval|exec)\s*\(/,
      /\bnew\s+Function\s*\(/,
      /\b(?:child_process\.)?(?:execSync|execFileSync|spawnSync)\s*\(/,
      /\bos\.system\s*\(/,
      /\bsubprocess\.(?:run|call|Popen)\s*\(/,
    ],
  },
  {
    patternId: 'L-SQL',
    pattern: 'SQL built with string concatenation',
    mappedCheck: 'F1',
    reason: 'Candidate SQL statement built with concatenation or interpolation; review for injection.',
    tests: [
      /\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n]*(?:\+\s*[A-Za-z_$]|\$\{|%s|%d|\.format\s*\()/i,
      /[`'"][^`'"\n]*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`'"\n]*[`'"]\s*\+/i,
      /\bf["'][^"'\n]*(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n]*\{[^}]+\}/i,
    ],
  },
  {
    patternId: 'L-DEBUG',
    pattern: 'debug flag enabled',
    mappedCheck: 'B6',
    reason: 'Candidate debug flag enabled; review whether it is safe outside development.',
    tests: [
      /\bDEBUG\s*=\s*(?:True|true|1)\b/,
      /\.debug\s*=\s*true\b/i,
      /\bapp\.run\([^)]*debug\s*=\s*True/,
      /\bdebug\s*:\s*true\b/,
    ],
  },
];

// Sensitive file names are candidates that map to A3. Content is never stored.
const SENSITIVE_FILE_NAMES: RegExp[] = [
  /^\.env(?:\..+)?$/i,
  /^\.DS_Store$/,
  /^\.git$/i,
  /^backup\.sql$/i,
  /^config\.json$/i,
  /^id_rsa(?:\.pub)?$/i,
  /^\.npmrc$/i,
];

function isBinaryBuffer(buffer: Buffer): boolean {
  const sniffLength = Math.min(buffer.length, 8192);
  for (let i = 0; i < sniffLength; i += 1) {
    if (buffer[i] === 0) return true;
  }
  return false;
}

function isLikelyBinaryByName(name: string): boolean {
  return BINARY_EXTENSIONS.has(path.extname(name).toLowerCase());
}

function isSensitiveFileName(name: string): boolean {
  return SENSITIVE_FILE_NAMES.some((pattern) => pattern.test(name));
}

export async function runFolderAudit(ctx: AuditContext): Promise<void> {
  const root = path.resolve(ctx.job.scope.target);
  const jobDir = ctx.job.jobDir ? path.resolve(ctx.job.jobDir) : null;
  const outputRoot = path.resolve(ctx.job.scope.outputDir);
  const outputInsideTarget = outputRoot !== root && outputRoot.startsWith(`${root}${path.sep}`);

  let rootStat;
  try {
    rootStat = await fs.stat(root);
  } catch {
    throw new Error('Target folder is not accessible');
  }
  if (!rootStat.isDirectory()) throw new Error('Target path is not a folder');

  const result: FolderAuditResult = {
    ranAt: new Date().toISOString(),
    scannedFiles: 0,
    scannedBytes: 0,
    truncated: false,
    skipped: { dirs: 0, symlinks: 0, binary: 0, tooLarge: 0, limited: 0 },
    manifests: [],
    candidates: [],
  };

  const addCandidate = (candidate: Omit<FolderCandidate, 'line'> & { line: number }): boolean => {
    if (result.candidates.length >= FOLDER_MAX_CANDIDATES) {
      result.truncated = true;
      result.skipped.limited += 1;
      return false;
    }
    result.candidates.push(candidate);
    return true;
  };

  const stack: Array<{ dir: string; depth: number }> = [{ dir: root, depth: 0 }];
  let outOfSpace = false;

  outer:
  while (stack.length > 0) {
    if (ctx.signal.aborted) throw new StopError();
    const current = stack.pop() as { dir: string; depth: number };
    if (current.depth > FOLDER_MAX_DEPTH) {
      result.skipped.limited += 1;
      result.truncated = true;
      continue;
    }
    let entries;
    try {
      entries = await fs.readdir(current.dir, { withFileTypes: true });
    } catch {
      continue;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      const full = path.join(current.dir, entry.name);
      if (
        (jobDir && (full === jobDir || full.startsWith(`${jobDir}${path.sep}`)))
        || (outputInsideTarget && (full === outputRoot || full.startsWith(`${outputRoot}${path.sep}`)))
      ) {
        result.skipped.dirs += 1;
        continue;
      }
      if (entry.isSymbolicLink()) {
        result.skipped.symlinks += 1;
        continue;
      }
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) {
          result.skipped.dirs += 1;
          continue;
        }
        stack.push({ dir: full, depth: current.depth + 1 });
        continue;
      }
      if (!entry.isFile()) continue;

      if (result.scannedFiles + result.skipped.binary + result.skipped.tooLarge >= FOLDER_MAX_FILES) {
        result.truncated = true;
        result.skipped.limited += 1;
        break outer;
      }

      const relativePath = path.relative(root, full).split(path.sep).join('/');
      if (MANIFESTS.has(entry.name) && !result.manifests.includes(relativePath)) {
        result.manifests.push(relativePath);
      }

      if (isSensitiveFileName(entry.name)) {
        const ok = addCandidate({
          patternId: 'A3-SENSITIVE-FILE',
          pattern: 'sensitive file name in target folder',
          mappedCheck: 'A3',
          path: relativePath,
          line: 0,
          reason: 'Candidate sensitive file present in the selected folder; review whether it is tracked, shipped, or contains credentials. Content is not stored.',
        });
        if (!ok) break outer;
      }

      if (isLikelyBinaryByName(entry.name)) {
        result.skipped.binary += 1;
        continue;
      }
      let stat;
      try {
        stat = await fs.lstat(full);
      } catch {
        continue;
      }
      if (!stat.isFile()) {
        if (stat.isSymbolicLink()) result.skipped.symlinks += 1;
        continue;
      }
      if (stat.size > FOLDER_MAX_FILE_BYTES) {
        result.skipped.tooLarge += 1;
        continue;
      }
      let buffer: Buffer;
      try {
        buffer = await fs.readFile(full);
      } catch {
        continue;
      }
      if (isBinaryBuffer(buffer)) {
        result.skipped.binary += 1;
        continue;
      }

      result.scannedFiles += 1;
      result.scannedBytes += buffer.length;
      const lines = buffer.toString('utf8').split(/\r?\n/);

      for (const group of PATTERN_GROUPS) {
        for (let index = 0; index < lines.length; index += 1) {
          if (ctx.signal.aborted) throw new StopError();
          const line = lines[index];
          if (!line || line.length > 20000) continue;
          if (!group.tests.some((pattern) => pattern.test(line))) continue;
          const ok = addCandidate({
            patternId: group.patternId,
            pattern: group.pattern,
            mappedCheck: group.mappedCheck,
            path: relativePath,
            line: index + 1,
            reason: group.reason,
          });
          if (!ok) {
            outOfSpace = true;
            break outer;
          }
        }
      }
    }
  }

  if (outOfSpace) result.truncated = true;
  ctx.job.folder = result;
  await ctx.persist();
}
