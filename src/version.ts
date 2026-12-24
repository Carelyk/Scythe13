import fs from 'node:fs';
import path from 'node:path';

// package.json is the single source of truth for the app version. Every
// generated artifact, report, API response, and UI label reads this value.
function readPackageVersion(): string {
  const file = path.join(import.meta.dir, '..', 'package.json');
  const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as { version?: unknown };
  if (typeof parsed.version !== 'string' || !/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(parsed.version)) {
    throw new Error('package.json version must be a valid semver string');
  }
  return parsed.version;
}

export const APP_VERSION = readPackageVersion();
export const APP_VERSION_TAG = `v${APP_VERSION.split('.').slice(0, 2).join('.')}`;

function assertSemver(value: string, label: string): void {
  if (!/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(value)) {
    throw new Error(`${label} is not a valid semver version: ${value}`);
  }
}

// Outgoing artifacts or reports that carry a different version are rejected
// instead of shipping inconsistent metadata.
export function assertAppVersion(value: unknown, label = 'app version'): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error(`${label} is missing`);
  }
  assertSemver(value, label);
  if (value !== APP_VERSION) {
    throw new Error(`${label} ${value} does not match package.json version ${APP_VERSION}`);
  }
  return value;
}
