import type { CheckModule, ModuleResult } from '../registry';
import type { EvidenceItem } from '../types';
import { bodyText, compareSemver, evidenceFromResult, scriptTags } from './helpers';
import { getBaseline, getBundleInfo } from './shared';

function res(status: ModuleResult['status'], detail: string, evidence: EvidenceItem[], notes?: string[], reason?: string): ModuleResult {
  return { status, detail, evidence, ...(notes && notes.length > 0 ? { notes } : {}), ...(reason ? { reason } : {}) };
}

const LIBRARY_PATTERNS: Array<{ name: string; patterns: RegExp[] }> = [
  { name: 'jquery', patterns: [/jQuery(?:\.fn\.jquery)?\s*(?:v|\/|=|:)\s*["']?(\d+\.\d+(?:\.\d+)?)/gi] },
  { name: 'bootstrap', patterns: [/Bootstrap\s*(?:v|\/|=|:)\s*["']?(\d+\.\d+(?:\.\d+)?)/gi, /bootstrap(?:\.min)?\.js[^"'\s]*?[?&v=](\d+\.\d+(?:\.\d+)?)/gi] },
  { name: 'react', patterns: [/React(?:\.version)?\s*(?:v|\/|=|:)\s*["']?(\d+\.\d+(?:\.\d+)?)/gi] },
  { name: 'vue', patterns: [/Vue(?:\.js)?\s*(?:v|\/|=|:)\s*["']?(\d+\.\d+(?:\.\d+)?)/gi] },
  { name: 'angular', patterns: [/Angular(?:JS)?\s*(?:v|\/|=|:)\s*["']?(\d+\.\d+(?:\.\d+)?)/gi] },
  { name: 'lodash', patterns: [/lodash\s*(?:v|\/|=|:)\s*["']?(\d+\.\d+(?:\.\d+)?)/gi] },
  { name: 'moment', patterns: [/moment(?:\.js)?\s*(?:v|\/|=|:)\s*["']?(\d+\.\d+(?:\.\d+)?)/gi] },
  { name: 'axios', patterns: [/axios\s*(?:v|\/|=|:)\s*["']?(\d+\.\d+(?:\.\d+)?)/gi] },
];

function detectLibraries(text: string): Map<string, string[]> {
  const found = new Map<string, string[]>();
  for (const lib of LIBRARY_PATTERNS) {
    for (const pattern of lib.patterns) {
      pattern.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = pattern.exec(text)) !== null) {
        const version = match[1];
        if (!version) continue;
        const list = found.get(lib.name) || [];
        if (!list.includes(version)) list.push(version);
        found.set(lib.name, list);
      }
    }
  }
  return found;
}

const K4: CheckModule = {
  id: 'K4',
  prasyarat: (ctx) => Boolean(ctx.allowed),
  async run(ctx) {
    const info = await getBundleInfo(ctx);
    if (!info.index) {
      return res('TIDAK BISA DIUJI', `Base page could not be fetched for bundle analysis: ${info.indexError || 'unknown error'}`, [], undefined, 'Bundle bisa diakses');
    }
    const evidence: EvidenceItem[] = [];
    let accessibleBundles = 0;
    const detected = new Map<string, Array<{ version: string; bundlePath: string; fetch: import('../auditContext').AuditRequestResult }>>();
    const notes: string[] = [];
    for (const script of info.scripts) {
      if (!script.sameOriginPath) continue;
      if (!script.fetch || script.fetch.response.status !== 200) continue;
      accessibleBundles += 1;
      const text = bodyText(script.fetch.response);
      const libs = detectLibraries(text);
      for (const [name, versions] of libs) {
        const list = detected.get(name) || [];
        for (const version of versions) list.push({ version, bundlePath: script.sameOriginPath, fetch: script.fetch });
        detected.set(name, list);
      }
    }
    if (accessibleBundles === 0) {
      return res('TIDAK BISA DIUJI', 'No accessible same-origin JavaScript bundle was fetched for version detection', evidence, undefined, 'Bundle bisa diakses');
    }
    if (detected.size === 0) {
      evidence.push({
        label: 'Bundle version markers',
        request: { method: 'ANALYZE', url: ctx.allowed?.rawUrl || ctx.job.scope.target, headers: {} },
        response: { status: 0, headers: [], note: `accessible bundles=${accessibleBundles}; version markers detected=none` },
      });
      return res('TIDAK BISA DIUJI', `${accessibleBundles} bundle(s) were accessible but no known library version marker was detected; K4 is not marked BERSIH`, evidence, ['No npm registry or external service was called.']);
    }
    const outdated: string[] = [];
    const seenReport = new Set<string>();
    for (const [name, entries] of detected) {
      const baseline = ctx.baseline.library[name];
      for (const entry of entries) {
        const key = `${name}@${entry.version}|${entry.bundlePath}`;
        if (seenReport.has(key)) continue;
        seenReport.add(key);
        const baselineVersion = baseline || null;
        const status = baselineVersion ? compareSemver(entry.version, baselineVersion) < 0 : false;
        if (status) outdated.push(`${name} ${entry.version} < baseline ${baselineVersion}`);
        evidence.push(evidenceFromResult(`Bundle ${entry.bundlePath}`, entry.fetch, {
          note: `library=${name}; detected=${entry.version}; baseline=${baselineVersion ?? 'not listed'}; status=${baselineVersion ? (status ? 'outdated' : 'at-or-above-baseline') : 'no baseline entry'}`,
        }));
      }
    }
    notes.push('Comparison uses the local catalog/dependency-baseline.json only; no external registry or advisory service was called.');
    if (outdated.length > 0) {
      return res('TEMUAN', `Outdated JavaScript libraries detected against the local baseline: ${outdated.join('; ')}`, evidence, notes);
    }
    const summary = Array.from(detected.entries()).map(([name, entries]) => `${name} ${Array.from(new Set(entries.map((e) => e.version))).join('/')}`).join(', ');
    return res('BERSIH', `Detected library versions meet or exceed the local baseline: ${summary}`, evidence, notes);
  },
};

const K5: CheckModule = {
  id: 'K5',
  prasyarat: (ctx) => Boolean(ctx.allowed),
  async run(ctx) {
    const base = await getBaseline(ctx);
    if (!base.ok) {
      return res('TIDAK BISA DIUJI', `Base page could not be fetched: ${base.error}`, [], undefined, 'Probe request failed');
    }
    const allowed = ctx.allowed;
    if (!allowed) return res('TIDAK BISA DIUJI', 'HTTP target is not configured', [], undefined, 'Probe request failed');
    const html = bodyText(base.result.response);
    const tags = scriptTags(html);
    const external: Array<{ src: string; resolved: string; integrity?: string; crossorigin?: string }> = [];
    for (const tag of tags) {
      let resolved: URL;
      try {
        resolved = new URL(tag.src, allowed.origin);
      } catch {
        continue;
      }
      if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') continue;
      if (resolved.origin === allowed.origin) continue;
      external.push({ src: tag.src, resolved: resolved.toString(), integrity: tag.integrity, crossorigin: tag.crossorigin });
    }
    const evidence: EvidenceItem[] = [];
    const hits: string[] = [];
    for (const script of external) {
      const hasIntegrity = Boolean(script.integrity && script.integrity.trim().length > 0);
      const hasCrossorigin = Boolean(script.crossorigin && script.crossorigin.trim().length > 0);
      const missing: string[] = [];
      if (!hasIntegrity) missing.push('integrity');
      if (!hasCrossorigin) missing.push('crossorigin');
      if (missing.length > 0) hits.push(`${script.resolved} missing ${missing.join(' and ')}`);
      if (evidence.length < 12) {
        evidence.push({
          label: `External script ${script.resolved}`,
          request: { method: 'HTML PARSE', url: script.resolved, headers: {} },
          response: {
            status: 0,
            headers: [],
            note: `integrity=${hasIntegrity ? 'present' : 'absent'}; crossorigin=${hasCrossorigin ? 'present' : 'absent'}`,
          },
          observation: 'External scripts are not fetched by this check; only HTML attributes are inspected.',
        });
      }
    }
    if (hits.length > 0) {
      return res('TEMUAN', `External script(s) lack Subresource Integrity protection: ${hits.join('; ')}`, evidence);
    }
    if (external.length === 0) {
      return res('BERSIH', 'No external script tags were present; same-origin scripts are not counted', evidence);
    }
    return res('BERSIH', `All ${external.length} external script(s) carry integrity and crossorigin attributes`, evidence);
  },
};

export const modulesK: CheckModule[] = [K4, K5];
