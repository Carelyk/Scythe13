import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { Catalog, CatalogPaths, DependencyBaseline, GuidanceCatalog } from './types';

const CATALOG_DIR = path.resolve(import.meta.dir, '..', 'catalog');

export const CATALOG_PATH = path.join(CATALOG_DIR, 'checks.json');
export const PATHS_PATH = path.join(CATALOG_DIR, 'paths.json');
export const BASELINE_PATH = path.join(CATALOG_DIR, 'dependency-baseline.json');
export const GUIDANCE_PATH = path.join(CATALOG_DIR, 'guidance.json');

export const EXPECTED_TOTAL = 76;
export const EXPECTED_AUTO = 33;
export const EXPECTED_MANUAL = 42;
export const EXPECTED_IMPOSSIBLE = 1;

export const IMPOSSIBLE_CHECK_ID = 'J2';

const CATEGORIES = new Set(['A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L']);
const OTOMASI = new Set(['otomatis', 'manual', 'tidak_bisa']);
const LEVELS = new Set(['Low', 'Medium', 'High', 'Critical']);

export class CatalogError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CatalogError';
  }
}

export function sha256Hex(data: string | Buffer): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function requireArray(value: unknown, label: string): string[] {
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string' || !item.startsWith('/'))) {
    throw new CatalogError(`${label} must be an array of paths starting with /`);
  }
  return value as string[];
}

export function parseCatalog(raw: string): Catalog {
  let parsed: Catalog;
  try {
    parsed = JSON.parse(raw) as Catalog;
  } catch {
    throw new CatalogError('catalog/checks.json is not valid JSON');
  }
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.checks)) {
    throw new CatalogError('catalog/checks.json must contain a checks array');
  }
  const seen = new Set<string>();
  for (const check of parsed.checks) {
    if (!check || typeof check.id !== 'string' || check.id.length === 0) {
      throw new CatalogError('catalog check is missing id');
    }
    if (seen.has(check.id)) throw new CatalogError(`duplicate catalog check id ${check.id}`);
    seen.add(check.id);
    if (!CATEGORIES.has(check.kategori)) throw new CatalogError(`catalog check ${check.id} has invalid kategori`);
    if (!OTOMASI.has(check.otomasi)) throw new CatalogError(`catalog check ${check.id} has invalid otomasi`);
    for (const field of ['titik_uji', 'metode', 'prasyarat', 'kriteria_temuan', 'kriteria_bersih'] as const) {
      if (typeof check[field] !== 'string' || check[field].trim() === '') {
        throw new CatalogError(`catalog check ${check.id} is missing field ${field}`);
      }
    }
    if (check.severity_default !== null) {
      const sev = check.severity_default;
      if (!sev || typeof sev !== 'object' || !LEVELS.has(sev.level) || typeof sev.cvss_score !== 'number') {
        throw new CatalogError(`catalog check ${check.id} has invalid severity_default`);
      }
    } else if (typeof check.catatan_severity !== 'string' || check.catatan_severity.trim() === '') {
      throw new CatalogError(`catalog check ${check.id} has null severity_default without catatan_severity`);
    }
  }
  const auto = parsed.checks.filter((check) => check.otomasi === 'otomatis').length;
  const manual = parsed.checks.filter((check) => check.otomasi === 'manual').length;
  const impossible = parsed.checks.filter((check) => check.otomasi === 'tidak_bisa').length;
  if (parsed.checks.length !== EXPECTED_TOTAL || auto !== EXPECTED_AUTO || manual !== EXPECTED_MANUAL || impossible !== EXPECTED_IMPOSSIBLE) {
    throw new CatalogError(
      `catalog counts mismatch: total=${parsed.checks.length} otomatis=${auto} manual=${manual} tidak_bisa=${impossible}; expected ${EXPECTED_TOTAL}/${EXPECTED_AUTO}/${EXPECTED_MANUAL}/${EXPECTED_IMPOSSIBLE}`,
    );
  }
  if (!seen.has(IMPOSSIBLE_CHECK_ID)) throw new CatalogError('catalog must contain J2 as the tidak_bisa entry');
  const impossibleEntry = parsed.checks.find((check) => check.otomasi === 'tidak_bisa');
  if (impossibleEntry?.id !== IMPOSSIBLE_CHECK_ID) throw new CatalogError('J2 must be the single tidak_bisa catalog entry');
  return parsed;
}

export function parsePaths(raw: string): CatalogPaths {
  let parsed: CatalogPaths;
  try {
    parsed = JSON.parse(raw) as CatalogPaths;
  } catch {
    throw new CatalogError('catalog/paths.json is not valid JSON');
  }
  for (const key of ['versi_lama', 'file_sensitif', 'direktori', 'probe_error', 'api', 'robots', 'endpoint_lama', 'dokumen'] as const) {
    requireArray(parsed[key], `catalog/paths.json ${key}`);
  }
  return parsed;
}

export function parseBaseline(raw: string): DependencyBaseline {
  let parsed: DependencyBaseline;
  try {
    parsed = JSON.parse(raw) as DependencyBaseline;
  } catch {
    throw new CatalogError('catalog/dependency-baseline.json is not valid JSON');
  }
  if (!parsed || typeof parsed !== 'object' || !parsed.library || typeof parsed.library !== 'object') {
    throw new CatalogError('catalog/dependency-baseline.json must contain a library map');
  }
  for (const [name, version] of Object.entries(parsed.library)) {
    if (typeof version !== 'string' || !/^\d+(\.\d+){1,2}$/.test(version)) {
      throw new CatalogError(`dependency baseline ${name} has invalid version`);
    }
  }
  return parsed;
}

export function loadCatalog(catalogPath: string = CATALOG_PATH): Catalog {
  return parseCatalog(fs.readFileSync(catalogPath, 'utf8'));
}

export function loadPaths(pathsPath: string = PATHS_PATH): CatalogPaths {
  return parsePaths(fs.readFileSync(pathsPath, 'utf8'));
}

export function loadBaseline(baselinePath: string = BASELINE_PATH): DependencyBaseline {
  return parseBaseline(fs.readFileSync(baselinePath, 'utf8'));
}

export function parseGuidance(raw: string): GuidanceCatalog {
  let parsed: GuidanceCatalog;
  try {
    parsed = JSON.parse(raw) as GuidanceCatalog;
  } catch {
    throw new CatalogError('catalog/guidance.json is not valid JSON');
  }
  if (!parsed || typeof parsed !== 'object' || !parsed.checks || typeof parsed.checks !== 'object') {
    throw new CatalogError('catalog/guidance.json must contain a checks map');
  }
  return parsed;
}

export function loadGuidance(guidancePath: string = GUIDANCE_PATH): GuidanceCatalog {
  if (!fs.existsSync(guidancePath)) return { checks: {} };
  return parseGuidance(fs.readFileSync(guidancePath, 'utf8'));
}

export function loadCatalogBundle() {
  const catalogRaw = fs.readFileSync(CATALOG_PATH);
  const pathsRaw = fs.readFileSync(PATHS_PATH);
  const baselineRaw = fs.readFileSync(BASELINE_PATH);
  const guidanceRaw = fs.existsSync(GUIDANCE_PATH) ? fs.readFileSync(GUIDANCE_PATH) : Buffer.from('{"checks":{}}');
  return {
    catalog: parseCatalog(catalogRaw.toString('utf8')),
    paths: parsePaths(pathsRaw.toString('utf8')),
    baseline: parseBaseline(baselineRaw.toString('utf8')),
    guidance: parseGuidance(guidanceRaw.toString('utf8')),
    catalogSha256: sha256Hex(catalogRaw),
    pathsSha256: sha256Hex(pathsRaw),
    baselineSha256: sha256Hex(baselineRaw),
    guidanceSha256: sha256Hex(guidanceRaw),
    raw: {
      checks: catalogRaw,
      paths: pathsRaw,
      baseline: baselineRaw,
      guidance: guidanceRaw,
    },
  };
}
