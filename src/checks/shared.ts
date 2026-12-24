import type { AuditContext, AuditRequestResult } from '../auditContext';
import { errorMessage, isControlError } from '../auditContext';
import { hrefValues, htmlComments, isSameOriginPath, scriptTags, type ScriptTag } from './helpers';

export type TryResult = { ok: true; result: AuditRequestResult } | { ok: false; error: string };

export async function tryRequest(
  ctx: AuditContext,
  options: Parameters<AuditContext['request']>[0],
): Promise<TryResult> {
  try {
    return { ok: true, result: await ctx.request(options) };
  } catch (error) {
    if (isControlError(error)) throw error;
    return { ok: false, error: errorMessage(error) };
  }
}

export async function getBaseline(ctx: AuditContext): Promise<TryResult> {
  return ctx.getCached('baseline', () => tryRequest(ctx, { path: '/', method: 'GET', follow: false, label: 'baseline', checkId: 'baseline' }));
}

export interface BundleScriptInfo {
  tag: ScriptTag;
  sameOriginPath?: string;
  fetch?: AuditRequestResult;
  fetchError?: string;
  map?: AuditRequestResult;
  mapError?: string;
  mapStatus?: number;
}

export interface BundleInfo {
  index?: AuditRequestResult;
  indexError?: string;
  scripts: BundleScriptInfo[];
}

export async function getBundleInfo(ctx: AuditContext): Promise<BundleInfo> {
  return ctx.getCached('bundle-info', async (): Promise<BundleInfo> => {
    const base = await getBaseline(ctx);
    if (!base.ok) return { indexError: base.error, scripts: [] };
    const allowed = ctx.allowed;
    if (!allowed) return { indexError: 'HTTP target is not configured', scripts: [] };
    const html = base.result.response.body.toString('utf8');
    const tags = scriptTags(html);
    const scripts: BundleScriptInfo[] = [];
    for (const tag of tags.slice(0, 12)) {
      const sameOriginPath = isSameOriginPath(allowed.origin, allowed.hostname, allowed.port, allowed.scheme, tag.src);
      if (!sameOriginPath) {
        scripts.push({ tag });
        continue;
      }
      const fetched = await tryRequest(ctx, {
        path: sameOriginPath,
        method: 'GET',
        follow: false,
        label: `bundle ${sameOriginPath}`,
        checkId: 'A4',
      });
      const info: BundleScriptInfo = { tag, sameOriginPath };
      if (!fetched.ok) {
        info.fetchError = fetched.error;
        scripts.push(info);
        continue;
      }
      info.fetch = fetched.result;
      if (fetched.result.response.status === 200) {
        const mapPath = `${sameOriginPath.split('?')[0]}.map`;
        const map = await tryRequest(ctx, {
          path: mapPath,
          method: 'GET',
          follow: false,
          label: `source map ${mapPath}`,
          checkId: 'A4',
        });
        if (map.ok) {
          info.map = map.result;
          info.mapStatus = map.result.response.status;
        } else {
          info.mapError = map.error;
        }
      }
      scripts.push(info);
    }
    return { index: base.result, scripts };
  });
}

export interface RobotsSitemapInfo {
  robots?: AuditRequestResult;
  robotsError?: string;
  sitemap?: AuditRequestResult;
  sitemapError?: string;
}

export async function getRobotsSitemap(ctx: AuditContext): Promise<RobotsSitemapInfo> {
  return ctx.getCached('robots-sitemap', async () => {
    const robotsPath = ctx.paths.robots.find((item) => /robots/i.test(item)) ?? ctx.paths.robots[0] ?? '/robots.txt';
    const sitemapPath = ctx.paths.robots.find((item) => /sitemap/i.test(item)) ?? ctx.paths.robots[1] ?? '/sitemap.xml';
    const info: RobotsSitemapInfo = {};
    const robots = await tryRequest(ctx, { path: robotsPath, method: 'GET', follow: false, label: 'robots.txt', checkId: 'A7' });
    if (robots.ok) info.robots = robots.result;
    else info.robotsError = robots.error;
    const sitemap = await tryRequest(ctx, { path: sitemapPath, method: 'GET', follow: false, label: 'sitemap.xml', checkId: 'A7' });
    if (sitemap.ok) info.sitemap = sitemap.result;
    else info.sitemapError = sitemap.error;
    return info;
  });
}

export function sitemapPaths(sitemapText: string, ctx: AuditContext): string[] {
  const allowed = ctx.allowed;
  if (!allowed) return [];
  const paths: string[] = [];
  const re = /<loc>\s*([^<]+?)\s*<\/loc>/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(sitemapText)) !== null) {
    const sameOrigin = isSameOriginPath(allowed.origin, allowed.hostname, allowed.port, allowed.scheme, match[1]);
    if (sameOrigin && !paths.includes(sameOrigin)) paths.push(sameOrigin);
  }
  return paths;
}

export function disallowedPaths(robotsText: string): string[] {
  const out: string[] = [];
  for (const line of robotsText.split(/\r?\n/)) {
    const match = /^\s*Disallow\s*:\s*(\S+)/i.exec(line);
    if (match && match[1] && !out.includes(match[1])) out.push(match[1]);
  }
  return out;
}

export async function getProbeErrors(ctx: AuditContext): Promise<{ results: Array<{ path: string; result: AuditRequestResult }>; errors: Array<{ path: string; error: string }> }> {
  return ctx.getCached('probe-errors', async () => {
    const results: Array<{ path: string; result: AuditRequestResult }> = [];
    const errors: Array<{ path: string; error: string }> = [];
    for (const path of ctx.paths.probe_error) {
      const probe = await tryRequest(ctx, { path, method: 'GET', follow: false, label: `error probe ${path}`, checkId: 'B6' });
      if (probe.ok) results.push({ path, result: probe.result });
      else errors.push({ path, error: probe.error });
    }
    return { results, errors };
  });
}

export async function getApiProbes(ctx: AuditContext): Promise<{ results: Array<{ path: string; result: AuditRequestResult }>; errors: Array<{ path: string; error: string }> }> {
  return ctx.getCached('api-probes', async () => {
    const results: Array<{ path: string; result: AuditRequestResult }> = [];
    const errors: Array<{ path: string; error: string }> = [];
    const paths = [...ctx.paths.api, ...ctx.job.scope.extraPaths];
    for (const path of paths) {
      const probe = await tryRequest(ctx, { path, method: 'GET', follow: false, label: `API probe ${path}`, checkId: 'G6' });
      if (probe.ok) results.push({ path, result: probe.result });
      else errors.push({ path, error: probe.error });
    }
    return { results, errors };
  });
}

export function sameOriginLinks(ctx: AuditContext, html: string): string[] {
  const allowed = ctx.allowed;
  if (!allowed) return [];
  const out: string[] = [];
  for (const href of hrefValues(html)) {
    const sameOrigin = isSameOriginPath(allowed.origin, allowed.hostname, allowed.port, allowed.scheme, href);
    if (sameOrigin && !out.includes(sameOrigin)) out.push(sameOrigin);
  }
  return out;
}

export function htmlExcerptComments(html: string): string[] {
  return htmlComments(html).slice(0, 20);
}
