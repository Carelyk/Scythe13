export interface BundleScanResult {
  total: number;
  patterns: string[];
  counts: Record<string, number>;
}

const PATTERNS: Array<{ name: string; re: RegExp }> = [
  { name: 'api_key', re: /api[_-]?key/gi },
  { name: 'apikey', re: /apikey/gi },
  { name: 'secret', re: /\bsecret\b/gi },
  { name: 'token', re: /\btoken\b/gi },
  { name: 'password', re: /\bpassword\b/gi },
  { name: 'bearer', re: /\bBearer\s+/g },
];

export function scanBundleText(text: string): BundleScanResult {
  const counts: Record<string, number> = {};
  let total = 0;
  for (const pattern of PATTERNS) {
    pattern.re.lastIndex = 0;
    const matches = text.match(pattern.re);
    const count = matches ? matches.length : 0;
    if (count > 0) {
      counts[pattern.name] = count;
      total += count;
    }
  }
  return { total, patterns: Object.keys(counts), counts };
}
