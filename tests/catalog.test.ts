import { describe, expect, test } from 'bun:test';
import { loadGuidance, parseBaseline, parseCatalog, parsePaths } from '../src/catalog';
import { ALL_MODULES } from '../src/checks/index';
import { buildCategorySummaries, buildCoverage } from '../src/coverage';
import { buildRegistry, expandRegistrations, RegistryError } from '../src/registry';
import { JobManager } from '../src/jobManager';
import { J2_REASON } from '../src/scope';
import type { Catalog, CoverageRow, ScopeInput } from '../src/types';
import { CATALOG, scopeInput } from './helpers';

const EXPECTED_ORDER = [
  'A1', 'A2', 'A3', 'A4', 'A5', 'A6', 'A7',
  'B1', 'B2', 'B3', 'B4', 'B5', 'B6', 'B7', 'B8',
  'C1', 'C2', 'C3', 'C4', 'C5', 'C6', 'C7',
  'D1', 'D2', 'D3', 'D4', 'D5',
  'E1', 'E2', 'E3', 'E4', 'E5', 'E6',
  'F1', 'F2', 'F3', 'F4', 'F5', 'F6', 'F7', 'F8', 'F9', 'F10', 'F11', 'F12', 'F13', 'F14',
  'G1', 'G2', 'G3', 'G4', 'G5', 'G6',
  'H1', 'H2', 'H3', 'H4', 'H5', 'H6',
  'I1', 'I2', 'I3',
  'J1', 'J2', 'J3', 'J4',
  'K1', 'K2', 'K3', 'K4', 'K5',
  'L1', 'L2', 'L3', 'L4', 'L5',
];

const EXPECTED_AUTO = [
  'A2', 'A3', 'A4', 'A5', 'A6', 'A7',
  'B1', 'B2', 'B3', 'B5', 'B6', 'B7',
  'C1', 'C2',
  'D1', 'D4',
  'F5',
  'G1', 'G2', 'G5', 'G6',
  'I1', 'I2', 'I3',
  'J1', 'J3', 'J4',
  'K1', 'K2', 'K3', 'K4', 'K5',
  'L5',
];

describe('76-check catalog gate', () => {
  test('loads exactly 76 checks in order with 33 automatic, 42 manual, 1 impossible (J2)', () => {
    expect(CATALOG.checks.map((check) => check.id)).toEqual(EXPECTED_ORDER);
    expect(CATALOG.checks.length).toBe(76);
    const auto = CATALOG.checks.filter((check) => check.otomasi === 'otomatis').map((check) => check.id);
    const manual = CATALOG.checks.filter((check) => check.otomasi === 'manual');
    const impossible = CATALOG.checks.filter((check) => check.otomasi === 'tidak_bisa');
    expect(auto).toEqual(EXPECTED_AUTO);
    expect(auto.length).toBe(33);
    expect(manual.length).toBe(42);
    expect(impossible.map((check) => check.id)).toEqual(['J2']);
    // J2 is the single tidak_bisa entry and has a catalog reason field for severity at triage.
    expect(impossible[0].severity_default).toBeNull();
    expect(impossible[0].catatan_severity).toBeTruthy();
  });

  test('every catalog check carries the fields needed by manual and automatic flows', () => {
    for (const check of CATALOG.checks) {
      for (const field of ['titik_uji', 'metode', 'prasyarat', 'kriteria_temuan', 'kriteria_bersih'] as const) {
        expect(check[field].trim().length).toBeGreaterThan(0);
      }
      if (check.severity_default !== null) {
        expect(['Low', 'Medium', 'High', 'Critical']).toContain(check.severity_default.level);
        expect(typeof check.severity_default.cvss_score).toBe('number');
      } else {
        expect(check.catatan_severity.trim().length).toBeGreaterThan(0);
      }
    }
  });

  test('guidance.json has remediation entries with suggestedFix for all 33 automatic checks', () => {
    const guidance = loadGuidance();
    for (const id of EXPECTED_AUTO) {
      const entry = guidance.checks[id];
      expect(entry).toBeDefined();
      expect(typeof entry.rootCause).toBe('string');
      expect(typeof entry.suggestedFix).toBe('string');
      expect(typeof entry.whereToLook).toBe('string');
      expect(entry.suggestedFix!.trim().length).toBeGreaterThan(0);
    }
  });

  test('parseCatalog rejects wrong counts, duplicates, and missing fields', () => {
    const base = JSON.parse(JSON.stringify(CATALOG)) as Catalog;
    const shorter = { ...base, checks: base.checks.slice(0, 75) };
    expect(() => parseCatalog(JSON.stringify(shorter))).toThrow(/counts mismatch/);
    const duplicate = { ...base, checks: base.checks.map((check, index) => (index === 1 ? { ...check, id: 'A1' } : check)) };
    expect(() => parseCatalog(JSON.stringify(duplicate))).toThrow(/duplicate catalog check id/);
    const missingField = JSON.parse(JSON.stringify(CATALOG)) as Catalog;
    missingField.checks[0].metode = '';
    expect(() => parseCatalog(JSON.stringify(missingField))).toThrow(/missing field metode/);
    const relabeledJ2 = JSON.parse(JSON.stringify(CATALOG)) as Catalog;
    const j2 = relabeledJ2.checks.find((check) => check.id === 'J2')!;
    j2.otomasi = 'manual';
    const other = relabeledJ2.checks.find((check) => check.id === 'F1')!;
    other.otomasi = 'tidak_bisa';
    expect(() => parseCatalog(JSON.stringify(relabeledJ2))).toThrow(/J2 must be the single tidak_bisa/);
  });

  test('parsePaths requires path arrays and parseBaseline requires semver-like versions', () => {
    const base = JSON.parse(JSON.stringify(require('../catalog/paths.json')));
    base.file_sensitif = ['no-leading-slash'];
    expect(() => parsePaths(JSON.stringify(base))).toThrow(/must be an array of paths starting with/);
    const baseline = JSON.parse(JSON.stringify(require('../catalog/dependency-baseline.json')));
    baseline.library.jquery = 'latest';
    expect(() => parseBaseline(JSON.stringify(baseline))).toThrow(/invalid version/);
  });
});

describe('startup registry gate', () => {
  test('all 33 automatic catalog IDs have a real registered module and F5/K1 share one implementation', () => {
    const registry = buildRegistry(CATALOG, ALL_MODULES);
    expect(Array.from(registry.keys()).sort()).toEqual([...EXPECTED_AUTO].sort());
    expect(registry.size).toBe(33);
    const flat = expandRegistrations(ALL_MODULES).expanded;
    expect(flat.length).toBe(33);
    expect(ALL_MODULES.length).toBe(32);
    expect(registry.get('F5')!.run).toBe(registry.get('K1')!.run);
    expect(registry.get('F5')!.prasyarat).toBe(registry.get('K1')!.prasyarat);
    for (const id of EXPECTED_AUTO) {
      const mod = registry.get(id)!;
      expect(mod.id).toBe(id);
      expect(typeof mod.prasyarat).toBe('function');
      expect(typeof mod.run).toBe('function');
    }
    // K2 and K3 expose the catalog prerequisite wording the UI and reason use.
    expect(CATALOG.checks.find((check) => check.id === 'K2')!.prasyarat).toBe('Ada handler postMessage');
    expect(CATALOG.checks.find((check) => check.id === 'K3')!.prasyarat).toBe('Ada akun uji');
  });

  test('registry validation counts check ids so a missing shared module reports both F5 and K1', () => {
    const withoutShared = ALL_MODULES.filter((mod) => !('ids' in mod));
    expect(() => new JobManager(CATALOG, { modules: withoutShared })).toThrow(/missing modules: F5, K1/);
    const shared = ALL_MODULES.find((mod) => 'ids' in mod && mod.ids.includes('F5'))!;
    expect(() => new JobManager(CATALOG, { modules: [...ALL_MODULES, shared] })).toThrow(/duplicate modules: F5, K1/);
    expect(() => new JobManager(CATALOG, { modules: [...ALL_MODULES, { ids: [], prasyarat: () => false, run: async () => ({ status: 'BERSIH', evidence: [], detail: '' }) }] })).toThrow(/no check ids/);
  });

  test('JobManager startup rejects a missing module, extra module, duplicate, or invalid shape', () => {
    const flat = expandRegistrations(ALL_MODULES).expanded;
    expect(() => new JobManager(CATALOG, { modules: flat.slice(1) })).toThrow(RegistryError);
    expect(() => new JobManager(CATALOG, { modules: flat.slice(1) })).toThrow(/missing modules: A2/);
    const extra = [{ ...flat[0], id: 'Z9' }, ...flat.slice(1)];
    expect(() => new JobManager(CATALOG, { modules: extra })).toThrow(/modules without automatic catalog entry: Z9/);
    expect(() => new JobManager(CATALOG, { modules: [...flat, flat[0]] })).toThrow(/duplicate modules: A2/);
    const badShape = flat.map((mod, index) => (index === 0 ? ({ ...mod, run: undefined } as unknown as typeof mod) : mod));
    expect(() => new JobManager(CATALOG, { modules: badShape })).toThrow(/invalid shape/);
  });
});

describe('coverage and category summaries', () => {
  test('draft job: automatic and manual rows are Belum, J2 is TIDAK BISA DIUJI with the fixed reason', () => {
    const manager = new JobManager(CATALOG);
    const draft = manager.createDraft(scopeInput() as ScopeInput);
    expect(draft.errors).toEqual([]);
    const job = draft.job!;
    expect(job.schemaVersion).toBe(2);
    expect(job.status).toBe('draft');
    expect(job.results).toEqual({});
    expect(job.logs).toEqual([]);

    const rows = buildCoverage(job, CATALOG);
    expect(rows.map((row) => row.id)).toEqual(EXPECTED_ORDER);
    expect(rows.filter((row) => row.status === 'Belum').length).toBe(75);
    const j2 = rows.find((row) => row.id === 'J2')!;
    expect(j2.status).toBe('TIDAK BISA DIUJI');
    expect(j2.source).toBe('tidak_bisa');
    expect(j2.alasan).toBe(J2_REASON);
    expect(rows.some((row) => row.status === 'BERSIH')).toBe(false);
    expect(rows.some((row) => row.status === 'TEMUAN')).toBe(false);

    const categories = buildCategorySummaries(rows, CATALOG);
    const byCat = new Map(categories.map((cat) => [cat.kategori, cat]));
    expect(byCat.get('A')).toMatchObject({ total: 7, otomatis: 6, manual: 1, belum: 7, status: 'belum dikerjakan' });
    expect(byCat.get('F')).toMatchObject({ total: 14, otomatis: 1, manual: 13, belum: 14, status: 'belum dikerjakan' });
    expect(byCat.get('C')).toMatchObject({ total: 7, otomatis: 2, manual: 5, belum: 7, status: 'belum dikerjakan' });
    expect(byCat.get('J')).toMatchObject({ total: 4, otomatis: 3, manual: 0, belum: 3, tidakBisa: 1, status: 'sebagian' });
    expect(byCat.get('K')).toMatchObject({ total: 5, otomatis: 5, manual: 0, belum: 5, status: 'belum dikerjakan' });
  });

  test('category summary distinguishes belum dikerjakan, sebagian, and selesai', () => {
    const rows: CoverageRow[] = CATALOG.checks
      .filter((check) => check.kategori === 'A')
      .map((check) => ({
        id: check.id,
        kategori: check.kategori,
        titik_uji: check.titik_uji,
        metode: check.metode,
        otomasi: check.otomasi,
        hasil: '',
        status: 'Belum',
        source: 'manual',
        alasan: '',
      }));
    expect(buildCategorySummaries(rows, CATALOG)[0].status).toBe('belum dikerjakan');
    const partial = rows.map((row, index) => (index === 0 ? { ...row, status: 'TEMUAN' as const } : row));
    expect(buildCategorySummaries(partial, CATALOG)[0]).toMatchObject({ status: 'sebagian', belum: 6, temuan: 1 });
    const done = rows.map((row) => ({ ...row, status: 'BERSIH' as const }));
    expect(buildCategorySummaries(done, CATALOG)[0]).toMatchObject({ status: 'selesai', belum: 0, bersih: 7 });
  });
});
