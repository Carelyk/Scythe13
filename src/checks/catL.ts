import type { CheckModule, ModuleResult } from '../registry';
import type { EvidenceItem } from '../types';
import { bodyText, evidenceFromResult, safeExcerpt } from './helpers';
import { tryRequest } from './shared';

function res(status: ModuleResult['status'], detail: string, evidence: EvidenceItem[], notes?: string[], reason?: string): ModuleResult {
  return { status, detail, evidence, ...(notes && notes.length > 0 ? { notes } : {}), ...(reason ? { reason } : {}) };
}

function looksLikeGenericError(text: string): boolean {
  const trimmed = text.trim();
  if (trimmed.length === 0) return true;
  return trimmed.length < 600 && /\b(404|not found|page not found|generic error|cannot get)\b/i.test(trimmed);
}

const L5: CheckModule = {
  id: 'L5',
  prasyarat: (ctx) => Boolean(ctx.allowed) && ctx.paths.endpoint_lama.length > 0,
  async run(ctx) {
    const evidence: EvidenceItem[] = [];
    const hits: string[] = [];
    const errors: string[] = [];
    for (const path of ctx.paths.endpoint_lama) {
      const probe = await tryRequest(ctx, { path, method: 'GET', follow: false, label: `legacy feature probe ${path}`, checkId: 'L5' });
      if (!probe.ok) {
        errors.push(`${path}: ${probe.error}`);
        continue;
      }
      const text = bodyText(probe.result.response);
      const status = probe.result.response.status;
      const hit = status === 200 && !looksLikeGenericError(text);
      if (hit) hits.push(path);
      evidence.push(evidenceFromResult(`GET ${path}`, probe.result, {
        note: `status=${status}; legacy feature content=${hit ? 'yes' : 'no'}`,
        bodyExcerpt: safeExcerpt(text, 160),
      }));
    }
    if (hits.length > 0) {
      return res('TEMUAN', `Legacy feature endpoints returned 200 with application content: ${hits.join(', ')}`, evidence);
    }
    if (errors.length > 0 || evidence.length === 0) {
      return res('TIDAK BISA DIUJI', `Legacy feature probes failed: ${errors.join('; ') || 'no responses'}`, evidence, errors, 'Probe request failed');
    }
    return res('BERSIH', `All ${evidence.length} legacy feature paths returned 404, 403, empty, or generic error content`, evidence);
  },
};

export const modulesL: CheckModule[] = [L5];
