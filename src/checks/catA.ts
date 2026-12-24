import type { AuditContext } from '../auditContext';
import type { CheckModule, ModuleResult } from '../registry';
import type { EvidenceItem } from '../types';
import { bodyText, evidenceFromResult, headers, htmlComments, safeExcerpt, scriptTags } from './helpers';
import { getBundleInfo, getRobotsSitemap, tryRequest, disallowedPaths, sitemapPaths } from './shared';
import { scanBundleText } from './scan';

function res(status: ModuleResult['status'], detail: string, evidence: EvidenceItem[], notes?: string[], reason?: string): ModuleResult {
  return { status, detail, evidence, ...(notes && notes.length > 0 ? { notes } : {}), ...(reason ? { reason } : {}) };
}

function isGenericErrorBody(text: string): boolean {
  const trimmed = text.trim();
  if (trimmed.length === 0) return true;
  return trimmed.length < 600 && /\b(404|not found|page not found|generic error|cannot get)\b/i.test(trimmed);
}

const A2: CheckModule = {
  id: 'A2',
  prasyarat: (ctx) => Boolean(ctx.allowed) && ctx.paths.versi_lama.length > 0,
  async run(ctx) {
    const evidence: EvidenceItem[] = [];
    const hits: string[] = [];
    const errors: string[] = [];
    for (const path of ctx.paths.versi_lama) {
      const probe = await tryRequest(ctx, { path, method: 'GET', follow: false, label: `legacy version probe ${path}`, checkId: 'A2' });
      if (!probe.ok) {
        errors.push(`${path}: ${probe.error}`);
        continue;
      }
      const text = bodyText(probe.result.response);
      const status = probe.result.response.status;
      if (status === 200 && !isGenericErrorBody(text)) hits.push(path);
      evidence.push(evidenceFromResult(`GET ${path}`, probe.result, { bodyExcerpt: safeExcerpt(text, 160) }));
    }
    if (hits.length > 0) {
      return res('TEMUAN', `Legacy endpoints returned 200 with non-error content: ${hits.join(', ')}`, evidence);
    }
    if (errors.length > 0 || evidence.length === 0) {
      return res('TIDAK BISA DIUJI', `Legacy endpoint probes failed: ${errors.join('; ') || 'no responses'}`, evidence, errors, 'Probe request failed');
    }
    return res('BERSIH', `All ${evidence.length} legacy paths returned 404, 403, or generic errors`, evidence);
  },
};

interface SensitiveSignature {
  name: string;
  matches: (body: Buffer, text: string) => boolean;
}

const SIGNATURES: SensitiveSignature[] = [
  {
    name: 'git-ref',
    matches: (_body, text) => /^ref:\s+refs\//.test(text.trimStart()) || /^[0-9a-f]{40}\s/.test(text.trimStart()),
  },
  {
    name: 'env-assignment',
    matches: (_body, text) => /(^|\n)\s*[A-Z][A-Z0-9_]{2,}\s*=\s*[^\s#][^\n]*/.test(text),
  },
  {
    name: 'dsstore-header',
    matches: (body) => body.length >= 4 && body[0] === 0x00 && body[1] === 0x00 && body[2] === 0x00 && body[3] === 0x01,
  },
  {
    name: 'sql-dump',
    matches: (_body, text) => /^\s*(--|\/\*|CREATE\s+TABLE|INSERT\s+INTO|DROP\s+TABLE|ALTER\s+TABLE)/i.test(text),
  },
  {
    name: 'config-secret-key',
    matches: (_body, text) => {
      try {
        const parsed = JSON.parse(text);
        const walk = (value: unknown): boolean => {
          if (!value || typeof value !== 'object') return false;
          for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
            if (/password|passwd|secret|api[_-]?key|token/i.test(key)) return true;
            if (walk(child)) return true;
          }
          return false;
        };
        return walk(parsed);
      } catch {
        return false;
      }
    },
  },
];

const A3: CheckModule = {
  id: 'A3',
  prasyarat: (ctx) => Boolean(ctx.allowed) && ctx.paths.file_sensitif.length > 0,
  async run(ctx) {
    const evidence: EvidenceItem[] = [];
    const hits: Array<{ path: string; status: number; bytes: number; signature: string }> = [];
    const errors: string[] = [];
    for (const path of ctx.paths.file_sensitif) {
      const probe = await tryRequest(ctx, { path, method: 'GET', follow: false, label: `sensitive file probe ${path}`, checkId: 'A3' });
      if (!probe.ok) {
        errors.push(`${path}: ${probe.error}`);
        continue;
      }
      const response = probe.result.response;
      const text = response.body.toString('utf8');
      let signature: string | undefined;
      if (response.status === 200) {
        signature = SIGNATURES.find((candidate) => candidate.matches(response.body, text))?.name;
      }
      // Never copy file content into evidence. Only status, size, and signature name.
      const note = signature
        ? `signature=${signature}; bytes=${response.body.length}`
        : `status=${response.status}; bytes=${response.body.length}`;
      const item = evidenceFromResult(`GET ${path}`, probe.result, { note, signature });
      if (item.response) delete item.response.bodyExcerpt;
      evidence.push(item);
      if (signature) hits.push({ path, status: response.status, bytes: response.body.length, signature });
    }
    if (hits.length > 0) {
      return res(
        'TEMUAN',
        `Sensitive file signatures matched at ${hits.map((hit) => `${hit.path} (${hit.signature})`).join(', ')}; file content is not stored or printed`,
        evidence,
      );
    }
    if (errors.length > 0 || evidence.length === 0) {
      return res('TIDAK BISA DIUJI', `Sensitive file probes failed: ${errors.join('; ') || 'no responses'}`, evidence, errors, 'Probe request failed');
    }
    return res('BERSIH', `No sensitive file signature matched across ${evidence.length} catalog paths`, evidence);
  },
};

function isPublicSourceMap(text: string): boolean {
  try {
    const parsed = JSON.parse(text) as { version?: number; mappings?: string; sourcesContent?: unknown };
    return typeof parsed.version === 'number' && (typeof parsed.mappings === 'string' || Array.isArray(parsed.sourcesContent));
  } catch {
    return false;
  }
}

const A4: CheckModule = {
  id: 'A4',
  prasyarat: (ctx) => Boolean(ctx.allowed),
  async run(ctx) {
    const info = await getBundleInfo(ctx);
    const evidence: EvidenceItem[] = [];
    const hits: string[] = [];
    const errors: string[] = [];
    if (!info.index) {
      return res('TIDAK BISA DIUJI', `Base page could not be fetched: ${info.indexError || 'unknown error'}`, [], [info.indexError || ''], 'Bundle bisa diakses');
    }
    const html = bodyText(info.index.response);
    evidence.push(evidenceFromResult('GET / (bundle references)', info.index, { bodyExcerpt: safeExcerpt(html, 160) }));
    let accessibleBundles = 0;
    for (const script of info.scripts) {
      if (!script.sameOriginPath) continue;
      if (!script.fetch) {
        errors.push(`${script.sameOriginPath}: ${script.fetchError || 'fetch failed'}`);
        continue;
      }
      const status = script.fetch.response.status;
      if (status !== 200) {
        evidence.push(evidenceFromResult(`GET ${script.sameOriginPath}`, script.fetch, { note: `status ${status}` }));
        continue;
      }
      accessibleBundles += 1;
      const bundleText = bodyText(script.fetch.response);
      const matches = scanBundleText(bundleText);
      const mapOk = script.map && script.map.response.status === 200 ? isPublicSourceMap(bodyText(script.map.response)) : false;
      if (mapOk) hits.push(`public source map at ${script.sameOriginPath}.map`);
      if (matches.total > 0) hits.push(`${script.sameOriginPath} matched ${matches.total} sensitive pattern hits (${matches.patterns.join(', ')})`);
      evidence.push(
        evidenceFromResult(`GET ${script.sameOriginPath}`, script.fetch, {
          note: `bytes=${script.fetch.response.bodyBytes}; sensitive patterns: ${matches.patterns.length > 0 ? matches.patterns.join(', ') : 'none'}; hits=${matches.total}`,
        }),
      );
      if (script.map) {
        const mapText = script.map.response.status === 200 ? bodyText(script.map.response) : '';
        const mapMatches = mapText ? scanBundleText(mapText) : { total: 0, patterns: [] as string[] };
        evidence.push(
          evidenceFromResult(`GET ${script.sameOriginPath}.map`, script.map, {
            note: script.map.response.status === 200
              ? `public source map: ${mapOk ? 'yes' : 'no'}; sensitive patterns: ${mapMatches.patterns.length > 0 ? mapMatches.patterns.join(', ') : 'none'}`
              : `status ${script.map.response.status}`,
          }),
        );
      } else if (script.mapError) {
        errors.push(`${script.sameOriginPath}.map: ${script.mapError}`);
      }
    }
    if (hits.length > 0) {
      return res('TEMUAN', `Client bundle exposure: ${hits.join('; ')}. Matched values are not stored.`, evidence, errors);
    }
    if (accessibleBundles === 0) {
      return res('TIDAK BISA DIUJI', 'No same-origin JavaScript bundle could be fetched', evidence, errors, 'Bundle bisa diakses');
    }
    if (errors.length > 0) {
      return res('TIDAK BISA DIUJI', `Some bundle or source map requests failed: ${errors.join('; ')}`, evidence, errors, 'Probe request failed');
    }
    return res('BERSIH', `${accessibleBundles} same-origin bundle(s) examined; no public source map and no sensitive pattern matched`, evidence);
  },
};

interface DocumentMetadata {
  fields: Array<{ name: string; value: string }>;
}

function parsePdfMetadata(buffer: Buffer): DocumentMetadata {
  const text = buffer.toString('latin1');
  const fields: Array<{ name: string; value: string }> = [];
  const re = /\/(Author|Creator|Producer|CreationDate)\s*\(([^)]*)\)/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(text)) !== null) {
    fields.push({ name: match[1], value: match[2].trim() });
  }
  return { fields };
}

function parseImageMetadata(buffer: Buffer, ext: string): DocumentMetadata {
  const fields: Array<{ name: string; value: string }> = [];
  if (ext === '.png') {
    const text = buffer.toString('latin1');
    const re = /tEXt([A-Za-z0-9 _-]+)\0([^\0]{1,200})/g;
    let match: RegExpExecArray | null;
    while ((match = re.exec(text)) !== null) fields.push({ name: match[1], value: match[2].trim() });
    return { fields };
  }
  const text = buffer.toString('latin1');
  const exifIndex = text.indexOf('Exif');
  if (exifIndex < 0) return { fields };
  const tail = text.slice(exifIndex, exifIndex + 8192);
  for (const key of ['Artist', 'Software', 'Copyright', 'Make', 'Model', 'ImageDescription']) {
    const re = new RegExp(`${key}[^A-Za-z0-9]{1,8}([\\x20-\\x7e]{3,80})`, 'i');
    const match = re.exec(tail);
    if (match) fields.push({ name: key, value: match[1].trim() });
  }
  return { fields };
}

function metadataLooksGeneric(fields: Array<{ name: string; value: string }>): boolean {
  const meaningful = fields.filter((field) => field.value.length >= 3);
  if (meaningful.length === 0) return true;
  return meaningful.every((field) => {
    if (field.name === 'CreationDate') return true;
    return /\b(generic|anonymous|unknown|public|standard|default)\b/i.test(field.value);
  });
}

const A5: CheckModule = {
  id: 'A5',
  prasyarat: (ctx) => Boolean(ctx.allowed),
  async run(ctx) {
    const evidence: EvidenceItem[] = [];
    const hits: string[] = [];
    const errors: string[] = [];
    const docLinks: string[] = [];
    for (const dir of ctx.paths.dokumen) {
      const listing = await tryRequest(ctx, { path: dir, method: 'GET', follow: false, label: `document directory ${dir}`, checkId: 'A5' });
      if (!listing.ok) {
        errors.push(`${dir}: ${listing.error}`);
        continue;
      }
      if (listing.result.response.status !== 200) continue;
      const html = bodyText(listing.result.response);
      const links = html.match(/href\s*=\s*["']([^"']+\.(?:pdf|jpe?g|png))["']/gi) || [];
      for (const raw of links) {
        const value = /["']([^"']+)["']/.exec(raw)?.[1] || '';
        if (!value) continue;
        let resolved: string;
        try {
          resolved = new URL(value, `http://127.0.0.1${dir}`).pathname;
        } catch {
          continue;
        }
        if (!docLinks.includes(resolved)) docLinks.push(resolved);
      }
    }
    let documentsFetched = 0;
    for (const docPath of docLinks.slice(0, 8)) {
      const doc = await tryRequest(ctx, { path: docPath, method: 'GET', follow: false, label: `document ${docPath}`, checkId: 'A5' });
      if (!doc.ok) {
        errors.push(`${docPath}: ${doc.error}`);
        continue;
      }
      if (doc.result.response.status !== 200) continue;
      documentsFetched += 1;
      const ext = (docPath.match(/\.(pdf|jpe?g|png)$/i)?.[1] || '').toLowerCase();
      const meta = ext === 'pdf' ? parsePdfMetadata(doc.result.response.body) : parseImageMetadata(doc.result.response.body, `.${ext}`);
      const generic = metadataLooksGeneric(meta.fields);
      const summary = meta.fields.length > 0
        ? `metadata fields observed: ${meta.fields.map((field) => field.name).join(', ')}; values withheld`
        : 'no metadata fields observed';
      if (!generic) hits.push(`${docPath} metadata (${meta.fields.map((field) => field.name).join(', ')})`);
      evidence.push(
        evidenceFromResult(`GET ${docPath}`, doc.result, {
          note: `metadata fields=${meta.fields.length}; non-generic=${generic ? 'no' : 'yes'}`,
          observation: summary,
        }),
      );
    }
    if (hits.length > 0) {
      return res('TEMUAN', `Document metadata exposes non-generic details at ${hits.join('; ')}`, evidence);
    }
    if (documentsFetched === 0) {
      return res('TIDAK BISA DIUJI', `No document file was accessible from catalog document paths${errors.length > 0 ? `: ${errors.join('; ')}` : ''}`, evidence, errors, 'Ada file dokumen yang bisa diakses');
    }
    return res('BERSIH', `${documentsFetched} document(s) examined; metadata is empty or generic`, evidence);
  },
};

const A6: CheckModule = {
  id: 'A6',
  prasyarat: (ctx) => Boolean(ctx.allowed),
  async run(ctx) {
    const info = await getBundleInfo(ctx);
    if (!info.index) {
      return res('TIDAK BISA DIUJI', `Base page could not be fetched: ${info.indexError || 'unknown error'}`, [], [info.indexError || ''], 'Probe request failed');
    }
    const evidence: EvidenceItem[] = [];
    const pages: Array<{ path: string; html: string }> = [{ path: '/', html: bodyText(info.index.response) }];
    const sitemap = await getRobotsSitemap(ctx);
    const errors: string[] = [];
    if (sitemap.sitemap && sitemap.sitemap.response.status === 200) {
      const robotList = sitemap.robots && sitemap.robots.response.status === 200 ? disallowedPaths(bodyText(sitemap.robots.response)) : [];
      for (const path of sitemapPaths(bodyText(sitemap.sitemap.response), ctx).slice(0, 4)) {
        if (robotList.some((disallowed) => path.startsWith(disallowed))) continue;
        if (path === '/' || path === '/robots.txt' || path === '/sitemap.xml') continue;
        const page = await tryRequest(ctx, { path, method: 'GET', follow: false, label: `sitemap page ${path}`, checkId: 'A6' });
        if (!page.ok) {
          errors.push(`${path}: ${page.error}`);
          continue;
        }
        if (page.result.response.status === 200) pages.push({ path, html: bodyText(page.result.response) });
        evidence.push(evidenceFromResult(`GET ${path} (sitemap page)`, page.result, { note: `status ${page.result.response.status}` }));
      }
    }
    evidence.unshift(evidenceFromResult('GET / (HTML comments)', info.index, { note: `bytes=${info.index.response.bodyBytes}` }));
    const pattern = /\b(TODO|FIXME|password|staging|internal|localhost|127\.0\.0\.1|dev\.)/i;
    let commentsChecked = 0;
    const matches: Array<{ path: string; snippet: string }> = [];
    for (const page of pages) {
      for (const comment of htmlComments(page.html)) {
        commentsChecked += 1;
        if (pattern.test(comment)) matches.push({ path: page.path, snippet: safeExcerpt(comment, 120) });
      }
    }
    if (matches.length > 0) {
      for (const match of matches.slice(0, 10)) {
        evidence.push({
          label: `HTML comment match at ${match.path}`,
          request: { method: 'HTML parse', url: match.path, headers: {} },
          observation: match.snippet,
        });
      }
      return res('TEMUAN', `${commentsChecked} HTML comment(s) checked; ${matches.length} matched sensitive markers`, evidence);
    }
    if (errors.length > 0) {
      return res('TIDAK BISA DIUJI', `Some sitemap pages failed to load: ${errors.join('; ')}`, evidence, errors, 'Probe request failed');
    }
    return res('BERSIH', `${commentsChecked} HTML comment(s) checked across ${pages.length} page(s); no sensitive marker matched`, evidence);
  },
};

const A7: CheckModule = {
  id: 'A7',
  prasyarat: (ctx) => Boolean(ctx.allowed),
  async run(ctx) {
    const info = await getRobotsSitemap(ctx);
    const evidence: EvidenceItem[] = [];
    const errors: string[] = [];
    const robotsOk = Boolean(info.robots && info.robots.response.status === 200);
    const sitemapOk = Boolean(info.sitemap && info.sitemap.response.status === 200);
    if (!robotsOk && !sitemapOk) {
      if (info.robotsError || info.sitemapError) errors.push([info.robotsError, info.sitemapError].filter(Boolean).join('; '));
      return res('TIDAK BISA DIUJI', 'robots.txt and sitemap.xml could not be fetched', evidence, errors, 'Probe request failed');
    }
    const sensitive = /^\/(admin|internal|backup|api\/private)(\/|$)/i;
    const flagged: string[] = [];
    const mentioned: string[] = [];
    if (info.robots) {
      const text = info.robots.response.status === 200 ? bodyText(info.robots.response) : '';
      const paths = disallowedPaths(text);
      mentioned.push(...paths);
      for (const path of paths) if (sensitive.test(path)) flagged.push(path);
      evidence.push(evidenceFromResult('GET robots.txt', info.robots, { note: `status ${info.robots.response.status}; paths mentioned=${paths.length}`, ...(text ? { bodyExcerpt: safeExcerpt(text, 200) } : {}) }));
    } else if (info.robotsError) errors.push(`robots.txt: ${info.robotsError}`);
    if (info.sitemap) {
      const text = info.sitemap.response.status === 200 ? bodyText(info.sitemap.response) : '';
      const paths = sitemapPaths(text, ctx);
      mentioned.push(...paths);
      evidence.push(evidenceFromResult('GET sitemap.xml', info.sitemap, { note: `status ${info.sitemap.response.status}; paths mentioned=${paths.length}` }));
    } else if (info.sitemapError) errors.push(`sitemap.xml: ${info.sitemapError}`);
    if (flagged.length > 0) {
      return res('TEMUAN', `robots.txt Disallow exposes sensitive paths: ${flagged.join(', ')} (paths were not visited)`, evidence);
    }
    if (errors.length > 0 && !robotsOk) {
      return res('TIDAK BISA DIUJI', `robots.txt probe failed: ${errors.join('; ')}`, evidence, errors, 'Probe request failed');
    }
    return res('BERSIH', `robots.txt and sitemap.xml mention ${mentioned.length} path(s); no sensitive Disallow entry`, evidence);
  },
};

export const modulesA: CheckModule[] = [A2, A3, A4, A5, A6, A7];
