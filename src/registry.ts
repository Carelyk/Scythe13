import type { AuditContext } from './auditContext';
import type { Catalog, CoverageStatus, EvidenceItem } from './types';

export interface ModuleResult {
  status: CoverageStatus;
  evidence: EvidenceItem[];
  detail: string;
  notes?: string[];
  reason?: string;
  finding?: {
    cwe: string;
    cweReason: string;
    summary: string;
    impact: string;
    fix: string;
    notTested: string;
  };
}

// Every automatic check is a module with this exact shape. prasyarat must be
// pure and synchronous; when it returns false the runner records
// TIDAK BISA DIUJI with the catalog prerequisite text and never calls run.
export interface CheckModule {
  id: string;
  prasyarat(ctx: AuditContext): boolean;
  run(ctx: AuditContext): Promise<ModuleResult>;
  prasyaratDetail?(ctx: AuditContext): string | undefined;
}

// One implementation may serve more than one catalog row (for example F5 and
// K1 are both DOM XSS). Registry validation counts registered check ids, not
// module definitions or files, so shared implementations are first-class.
export interface SharedCheckModule {
  ids: string[];
  prasyarat(ctx: AuditContext): boolean;
  run(ctx: AuditContext): Promise<ModuleResult>;
  prasyaratDetail?(ctx: AuditContext): string | undefined;
}

export type ModuleRegistration = CheckModule | SharedCheckModule;

export class RegistryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RegistryError';
  }
}

function isShared(module: ModuleRegistration): module is SharedCheckModule {
  return Array.isArray((module as SharedCheckModule).ids);
}

export function expandRegistrations(modules: ModuleRegistration[]): { expanded: CheckModule[]; duplicates: string[] } {
  const expanded: CheckModule[] = [];
  const seen = new Set<string>();
  const duplicates: string[] = [];
  const register = (id: string, mod: { prasyarat: CheckModule['prasyarat']; run: CheckModule['run']; prasyaratDetail?: CheckModule['prasyaratDetail'] }) => {
    if (seen.has(id)) duplicates.push(id);
    seen.add(id);
    expanded.push({
      id,
      prasyarat: mod.prasyarat,
      run: mod.run,
      ...(mod.prasyaratDetail ? { prasyaratDetail: mod.prasyaratDetail } : {}),
    });
  };
  for (const mod of modules) {
    if (isShared(mod)) {
      if (mod.ids.length === 0) {
        throw new RegistryError('Registry validation failed: shared module has no check ids');
      }
      for (const id of mod.ids) register(id, mod);
    } else {
      if (typeof mod.id !== 'string' || mod.id.length === 0) {
        throw new RegistryError('Registry validation failed: module is missing an id');
      }
      register(mod.id, mod);
    }
  }
  return { expanded, duplicates };
}

export function buildRegistry(catalog: Catalog, modules: ModuleRegistration[]): Map<string, CheckModule> {
  const automatic = catalog.checks.filter((check) => check.otomasi === 'otomatis');
  const expectedIds = automatic.map((check) => check.id);
  const expectedSet = new Set(expectedIds);
  const { expanded, duplicates } = expandRegistrations(modules);
  const seen = new Map<string, CheckModule>();
  for (const mod of expanded) seen.set(mod.id, mod);
  const missing = expectedIds.filter((id) => !seen.has(id));
  const extra = Array.from(seen.keys()).filter((id) => !expectedSet.has(id));
  if (duplicates.length > 0 || missing.length > 0 || extra.length > 0 || seen.size !== expectedIds.length) {
    const parts = [
      `catalog declares ${expectedIds.length} automatic check ids but registry implements ${seen.size} check ids from ${modules.length} module definition(s)`,
    ];
    if (missing.length > 0) parts.push(`missing modules: ${missing.join(', ')}`);
    if (extra.length > 0) parts.push(`modules without automatic catalog entry: ${extra.join(', ')}`);
    if (duplicates.length > 0) parts.push(`duplicate modules: ${duplicates.join(', ')}`);
    throw new RegistryError(`Registry validation failed: ${parts.join('; ')}`);
  }
  for (const id of expectedIds) {
    const mod = seen.get(id) as CheckModule;
    if (mod.id !== id || typeof mod.prasyarat !== 'function' || typeof mod.run !== 'function') {
      throw new RegistryError(`Registry validation failed: module ${id} has an invalid shape`);
    }
  }
  return seen;
}
