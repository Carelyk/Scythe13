import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { isBrowserAvailable, resolveBrowserExecutable } from './browser';
import { APP_VERSION } from './version';

export interface BrowserRuntimeInfo {
  available: boolean;
  name: string | null;
  version: string | null;
}

export interface RuntimeMetadata {
  appVersion: string;
  appBuildSha256: string;
  bunVersion: string | null;
  nodeVersion: string | null;
  browser: BrowserRuntimeInfo;
  os: {
    platform: string;
    type: string;
    release: string;
    arch: string;
  };
}

let cachedBuildSha: string | undefined;
let cachedBrowser: BrowserRuntimeInfo | undefined;

function walkFiles(root: string, dir: string, out: string[]): void {
  if (!fs.existsSync(dir)) return;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkFiles(root, full, out);
    else if (entry.isFile()) out.push(path.relative(root, full).split(path.sep).join('/'));
  }
}

// Deterministic hash of the application build inputs. It gives every report a
// single build identifier without shipping the source tree.
export function appBuildSha256(): string {
  if (cachedBuildSha) return cachedBuildSha;
  const root = path.join(import.meta.dir, '..');
  const files: string[] = [];
  for (const dir of ['src', 'public', 'catalog', 'tools']) walkFiles(root, path.join(root, dir), files);
  if (fs.existsSync(path.join(root, 'package.json'))) files.push('package.json');
  const unique = Array.from(new Set(files)).sort();
  const hash = crypto.createHash('sha256');
  for (const relative of unique) {
    const full = path.join(root, relative);
    const fileHash = crypto.createHash('sha256').update(fs.readFileSync(full)).digest('hex');
    hash.update(`${relative}:${fileHash}\n`);
  }
  cachedBuildSha = hash.digest('hex');
  return cachedBuildSha;
}

function browserName(executablePath: string): string {
  const name = path.basename(executablePath).toLowerCase();
  if (name.includes('brave')) return 'Brave';
  if (name.includes('edge')) return 'Edge';
  if (name.includes('chrome') || name.includes('chromium')) return 'Chromium';
  return path.basename(executablePath);
}

export function probeBrowserRuntime(): BrowserRuntimeInfo {
  if (cachedBrowser) return cachedBrowser;
  try {
    if (!isBrowserAvailable()) {
      cachedBrowser = { available: false, name: null, version: null };
      return cachedBrowser;
    }
    const executable = resolveBrowserExecutable();
    const result = spawnSync(executable, ['--version'], { encoding: 'utf8', timeout: 4000, windowsHide: true });
    const line = `${result.stdout || ''}${result.stderr || ''}`.trim().split(/\r?\n/)[0]?.trim() || null;
    cachedBrowser = {
      available: true,
      name: browserName(executable),
      version: line ? line.slice(0, 160) : null,
    };
  } catch {
    cachedBrowser = { available: false, name: null, version: null };
  }
  return cachedBrowser;
}

export function runtimeMetadata(): RuntimeMetadata {
  return {
    appVersion: APP_VERSION,
    appBuildSha256: appBuildSha256(),
    bunVersion: (globalThis as { Bun?: { version?: string } }).Bun?.version ?? null,
    nodeVersion: process.versions.node ?? null,
    browser: probeBrowserRuntime(),
    os: {
      platform: process.platform,
      type: os.type(),
      release: os.release(),
      arch: process.arch,
    },
  };
}
