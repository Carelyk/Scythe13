export type WafClassification =
  | 'none'
  | 'waf_block_403'
  | 'challenge_cloudflare'
  | 'challenge_generic'
  | 'challenge_partial_render'
  | 'rate_limited_429';

export interface WafAssessment {
  blocked: boolean;
  classification: WafClassification;
  provider: 'cloudflare' | 'generic' | null;
  status: number;
  reason: string;
  retryAfter?: string;
}

export interface WafObservation {
  checkId: string;
  url: string;
  status: number;
  classification: WafClassification;
  blocked: boolean;
  reason: string;
  at: string;
  contentType?: string;
}

export interface WafResponseInput {
  status: number;
  headers: Array<[string, string]> | Record<string, string | string[] | undefined>;
  bodyText?: string;
}

function headerMap(headers: WafResponseInput['headers']): Map<string, string> {
  const out = new Map<string, string>();
  if (Array.isArray(headers)) {
    for (const [key, value] of headers) {
      const lower = key.toLowerCase();
      if (!out.has(lower)) out.set(lower, value);
    }
    return out;
  }
  for (const [key, value] of Object.entries(headers || {})) {
    if (Array.isArray(value)) out.set(key.toLowerCase(), value.join(', '));
    else if (typeof value === 'string') out.set(key.toLowerCase(), value);
  }
  return out;
}

const CLOUDFLARE_BODY_MARKERS = [
  /just a moment\.\.\./i,
  /attention required!?\s*\|\s*cloudflare/i,
  /checking your browser before accessing/i,
  /cf-browser-verification/i,
  /cf-challenge/i,
  /cf_chl_opt/i,
  /challenge-platform/i,
  /enable javascript and cookies to continue/i,
  /ray id:/i,
];

const GENERIC_CHALLENGE_BODY_MARKERS = [
  /captcha/i,
  /hcaptcha/i,
  /recaptcha/i,
  /turnstile/i,
  /verify you are human/i,
  /challenge required/i,
  /browser check/i,
  /bot verification/i,
];

function looksLikeChallengeBody(text: string): boolean {
  return CLOUDFLARE_BODY_MARKERS.some((re) => re.test(text)) || GENERIC_CHALLENGE_BODY_MARKERS.some((re) => re.test(text));
}

// Classifies a response as a WAF/challenge/rate-limit block. A 403 is always
// treated as blocked, a 429 is blocked unless it is a plain JSON API error
// (application rate limiting), and 200/503 pages containing challenge markers
// are blocked so partial-render challenge pages are never reported as BERSIH.
export function classifyWafResponse(input: WafResponseInput): WafAssessment {
  const headers = headerMap(input.headers);
  const body = input.bodyText ?? '';
  const contentType = (headers.get('content-type') || '').toLowerCase();
  const retryAfter = headers.get('retry-after');
  const cfMitigated = headers.get('cf-mitigated');
  const server = (headers.get('server') || '').toLowerCase();
  const cfRay = headers.get('cf-ray');
  const hasCfHeader = Boolean(cfMitigated) || Boolean(cfRay) || server.includes('cloudflare');
  const cfBody = CLOUDFLARE_BODY_MARKERS.some((re) => re.test(body));
  const genericBody = GENERIC_CHALLENGE_BODY_MARKERS.some((re) => re.test(body));
  const provider: WafAssessment['provider'] = hasCfHeader || cfBody ? 'cloudflare' : genericBody ? 'generic' : null;

  if (input.status === 403) {
    if (provider === 'cloudflare' || cfBody || cfMitigated) {
      return {
        blocked: true,
        classification: 'challenge_cloudflare',
        provider: 'cloudflare',
        status: 403,
        reason: 'Cloudflare-style challenge/block at HTTP 403',
        ...(retryAfter ? { retryAfter } : {}),
      };
    }
    return {
      blocked: true,
      classification: 'waf_block_403',
      provider: provider ?? 'generic',
      status: 403,
      reason: 'HTTP 403 WAF/access block; response cannot support a BERSIH conclusion',
      ...(retryAfter ? { retryAfter } : {}),
    };
  }

  if (input.status === 429) {
    // Plain JSON 429 responses are application rate limits (for example G1's
    // controlled rate-limit probe); treat only challenge-like or HTML 429
    // pages as WAF blocks for check downgrade purposes.
    const isJson = contentType.includes('application/json') && !hasCfHeader && !cfBody && !genericBody;
    if (hasCfHeader || cfBody || cfMitigated) {
      return {
        blocked: true,
        classification: 'challenge_cloudflare',
        provider: 'cloudflare',
        status: 429,
        reason: 'Cloudflare-style rate-limit/challenge response at HTTP 429',
        ...(retryAfter ? { retryAfter } : {}),
      };
    }
    if (isJson) {
      return {
        blocked: false,
        classification: 'rate_limited_429',
        provider: null,
        status: 429,
        reason: 'Application JSON rate limit at HTTP 429 (not a WAF block)',
        ...(retryAfter ? { retryAfter } : {}),
      };
    }
    return {
      blocked: true,
      classification: 'rate_limited_429',
      provider: provider ?? 'generic',
      status: 429,
      reason: 'HTTP 429 rate-limit/WAF page; response cannot support a BERSIH conclusion',
      ...(retryAfter ? { retryAfter } : {}),
    };
  }

  if (cfMitigated || (cfBody && input.status >= 200)) {
    const partial = !/<\/html>/i.test(body) && body.length < 4000;
    return {
      blocked: true,
      classification: partial ? 'challenge_partial_render' : 'challenge_cloudflare',
      provider: 'cloudflare',
      status: input.status,
      reason: partial
        ? 'Cloudflare-style challenge page returned without a complete HTML document (partial render)'
        : 'Cloudflare-style challenge page detected',
      ...(retryAfter ? { retryAfter } : {}),
    };
  }

  if (genericBody && input.status >= 200) {
    const partial = !/<\/html>/i.test(body) && body.length < 4000 && input.status === 200;
    return {
      blocked: true,
      classification: partial ? 'challenge_partial_render' : 'challenge_generic',
      provider: provider ?? 'generic',
      status: input.status,
      reason: 'Generic WAF/CAPTCHA challenge markers detected in response body',
      ...(retryAfter ? { retryAfter } : {}),
    };
  }

  if (input.status === 503 && hasCfHeader) {
    return {
      blocked: true,
      classification: 'challenge_cloudflare',
      provider: 'cloudflare',
      status: 503,
      reason: 'Cloudflare challenge/unavailable response at HTTP 503',
      ...(retryAfter ? { retryAfter } : {}),
    };
  }

  return {
    blocked: false,
    classification: 'none',
    provider: null,
    status: input.status,
    reason: 'No WAF or challenge markers detected',
  };
}

// Browser partial-render detector: a rendered DOM that is only a challenge
// interstitial must not be treated as a clean application page.
export function classifyRenderedPage(input: { status?: number; headers?: Array<[string, string]> | Record<string, string | string[] | undefined>; html: string }): WafAssessment {
  const assessment = classifyWafResponse({ status: input.status ?? 200, headers: input.headers ?? [], bodyText: input.html });
  if (assessment.blocked) return assessment;
  const titleMatch = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(input.html);
  const title = titleMatch ? titleMatch[1].replace(/\s+/g, ' ').trim() : '';
  if (looksLikeChallengeBody(input.html) || /just a moment|attention required|access denied|challenge/i.test(title)) {
    return {
      blocked: true,
      classification: 'challenge_partial_render',
      provider: null,
      status: input.status ?? 200,
      reason: 'Rendered page contains only a challenge/blocked interstitial',
    };
  }
  return assessment;
}
