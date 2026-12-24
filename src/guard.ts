import net from 'node:net';
import dns from 'node:dns/promises';

export class ScopeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ScopeError';
  }
}

export interface AllowedTarget {
  rawUrl: string;
  scheme: 'http' | 'https';
  hostname: string;
  port: number;
  basePath: string;
  origin: string;
}

export interface ResolvedAddress {
  address: string;
  family: number;
}

export type ResolveFn = (hostname: string) => Promise<ResolvedAddress[]>;

export const defaultResolve: ResolveFn = async (hostname: string) => {
  const rows = await dns.lookup(hostname, { all: true, verbatim: true });
  return rows.map((row) => ({ address: row.address, family: row.family }));
};

function stripBrackets(host: string): string {
  const lowered = host.trim().toLowerCase();
  if (lowered.startsWith('[') && lowered.endsWith(']')) return lowered.slice(1, -1);
  return lowered;
}

function ipv4Octets(ip: string): number[] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const octets = parts.map((part) => Number(part));
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return octets;
}

function isNonPublicIPv4(octets: number[]): boolean {
  const [a, b, c] = octets;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10
  if (a === 127) return true; // loopback
  if (a === 169 && b === 254) return true; // link-local
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && c === 2) return true; // TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 6to4 relay anycast
  if (a === 192 && b === 168) return true; // private
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast and reserved
  return false;
}

function mappedIPv4FromIPv6(ip: string): string | null {
  if (!ip.startsWith('::ffff:')) return null;
  const tail = ip.slice('::ffff:'.length);
  if (net.isIP(tail) === 4) return tail;
  const groups = tail.split(':');
  if (groups.length === 2) {
    const hi = Number.parseInt(groups[0], 16);
    const lo = Number.parseInt(groups[1], 16);
    if (Number.isFinite(hi) && Number.isFinite(lo) && hi >= 0 && hi <= 0xffff && lo >= 0 && lo <= 0xffff) {
      return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    }
  }
  return null;
}

function isNonPublicIPv6(rawIp: string): boolean {
  const ip = rawIp.toLowerCase().split('%')[0];
  const mapped = mappedIPv4FromIPv6(ip);
  if (mapped) {
    const octets = ipv4Octets(mapped);
    return octets ? isNonPublicIPv4(octets) : true;
  }
  if (ip === '::' || ip === '::1') return true;
  const groups = ip.split(':');
  const h0 = Number.parseInt(groups[0] || '0', 16);
  const h1 = Number.parseInt(groups[1] || '0', 16);
  if (!Number.isFinite(h0) || !Number.isFinite(h1)) return true;
  if ((h0 & 0xfe00) === 0xfc00) return true; // unique local fc00::/7
  if ((h0 & 0xffc0) === 0xfe80) return true; // link-local fe80::/10
  if ((h0 & 0xffc0) === 0xfec0) return true; // site-local fec0::/10
  if ((h0 & 0xff00) === 0xff00) return true; // multicast ff00::/8
  if (h0 === 0x0100 && h1 === 0) return true; // discard-only 100::/64
  if (h0 === 0x0064 && h1 === 0xff9b) return true; // NAT64 64:ff9b::/96
  if (h0 === 0x2001 && h1 === 0x0db8) return true; // documentation
  if (h0 === 0x2001 && h1 === 0x0000) return true; // Teredo
  if (h0 === 0x2002) return true; // 6to4
  return false;
}

export function isIPAddress(value: string): boolean {
  return net.isIP(stripBrackets(value)) !== 0;
}

export function isLoopbackAddress(address: string): boolean {
  const ip = stripBrackets(address).toLowerCase().split('%')[0];
  const family = net.isIP(ip);
  if (family === 4) {
    const octets = ipv4Octets(ip);
    return !!octets && octets[0] === 127;
  }
  if (family === 6) {
    const mapped = mappedIPv4FromIPv6(ip);
    if (mapped) {
      const octets = ipv4Octets(mapped);
      return !!octets && octets[0] === 127;
    }
    return ip === '::1';
  }
  return false;
}

// Returns true for loopback, private, link-local, multicast, metadata, and other
// special-use addresses that must never be reached through a public target.
export function isNonPublicAddress(address: string): boolean {
  const ip = stripBrackets(address).toLowerCase().split('%')[0];
  const family = net.isIP(ip);
  if (family === 4) {
    const octets = ipv4Octets(ip);
    if (!octets) return true;
    return isNonPublicIPv4(octets);
  }
  if (family === 6) return isNonPublicIPv6(ip);
  return true;
}

export function parseAllowedTarget(targetRaw: string): AllowedTarget {
  let url: URL;
  try {
    url = new URL(targetRaw);
  } catch {
    throw new ScopeError('Target is not a valid URL');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new ScopeError('Only http and https targets are supported');
  }
  if (url.username || url.password) {
    throw new ScopeError('Target URL must not contain embedded credentials');
  }
  const hostname = stripBrackets(url.hostname);
  if (!hostname) throw new ScopeError('Target URL has no hostname');
  const scheme = url.protocol === 'https:' ? 'https' : 'http';
  const port = url.port ? Number(url.port) : scheme === 'https' ? 443 : 80;
  const basePath = url.pathname.replace(/\/+$/, '');
  const allowed: AllowedTarget = {
    rawUrl: `${url.origin}${basePath || '/'}`,
    scheme,
    hostname,
    port,
    basePath,
    origin: url.origin,
  };
  return allowed;
}

function pathAllowed(allowed: AllowedTarget, pathname: string): boolean {
  if (!pathname.startsWith('/')) return false;
  if (pathname.includes('\\') || pathname.includes('\0')) return false;
  if (allowed.basePath === '') return true;
  let decoded: string;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return false;
  }
  if (decoded.includes('\\') || decoded.includes('\0')) return false;
  const segments = decoded.split('/');
  if (segments.some((segment) => segment === '..')) return false;
  return decoded === allowed.basePath || decoded.startsWith(`${allowed.basePath}/`);
}

export function validateUrlAgainstTarget(allowed: AllowedTarget, candidate: string): URL {
  let url: URL;
  try {
    url = new URL(candidate);
  } catch {
    throw new ScopeError('URL is invalid');
  }
  if (url.protocol !== `${allowed.scheme}:`) {
    throw new ScopeError('URL scheme is outside the approved target');
  }
  if (url.username || url.password) {
    throw new ScopeError('URL contains embedded credentials');
  }
  const hostname = stripBrackets(url.hostname);
  if (hostname !== allowed.hostname) {
    throw new ScopeError('URL host is outside the approved target');
  }
  const port = url.port ? Number(url.port) : allowed.scheme === 'https' ? 443 : 80;
  if (port !== allowed.port) {
    throw new ScopeError('URL port is outside the approved target');
  }
  if (!pathAllowed(allowed, url.pathname)) {
    throw new ScopeError('URL path is outside the approved target');
  }
  return url;
}

function hostForUrl(hostname: string): string {
  return net.isIP(hostname) === 6 ? `[${hostname}]` : hostname;
}

// Builds a URL under the approved target base path. checkPath is either '' for
// the baseline target or a path starting with '/'.
export function buildTargetUrl(allowed: AllowedTarget, checkPath: string): string {
  const suffix = checkPath.startsWith('/') || checkPath === '' ? checkPath : `/${checkPath}`;
  const path = `${allowed.basePath}${suffix}` || '/';
  return `${allowed.scheme}://${hostForUrl(allowed.hostname)}:${allowed.port}${path}`;
}

// Resolves the target hostname and returns a single validated address that must be
// used for the connection. Public targets reject any non-public resolved address.
// Loopback targets are accepted only when the approved target itself is localhost
// or a loopback literal (host and port come from the SCOPE declaration).
export async function resolveTargetAddress(allowed: AllowedTarget, resolver: ResolveFn = defaultResolve): Promise<ResolvedAddress> {
  const literalFamily = net.isIP(allowed.hostname);
  const isLocalName = allowed.hostname === 'localhost';
  const isLocalLiteral = literalFamily !== 0 && isLoopbackAddress(allowed.hostname);

  if (isLocalLiteral) {
    if (!isLoopbackAddress(allowed.hostname)) throw new ScopeError('Loopback target is invalid');
    return { address: allowed.hostname, family: literalFamily };
  }

  if (isLocalName) {
    const rows = await resolver(allowed.hostname);
    if (rows.length === 0) throw new ScopeError('Local target did not resolve');
    if (rows.some((row) => !isLoopbackAddress(row.address))) {
      throw new ScopeError('localhost resolved to a non-loopback address');
    }
    const ipv4 = rows.find((row) => row.family === 4 || (net.isIP(row.address) === 4));
    return ipv4 ?? rows[0];
  }

  if (literalFamily !== 0) {
    if (isNonPublicAddress(allowed.hostname)) {
      throw new ScopeError('Target IP is private, loopback, link-local, or otherwise special; declare it as an explicit localhost target instead');
    }
    return { address: allowed.hostname, family: literalFamily };
  }

  const rows = await resolver(allowed.hostname);
  if (rows.length === 0) throw new ScopeError('Target hostname did not resolve');
  for (const row of rows) {
    if (isNonPublicAddress(row.address)) {
      throw new ScopeError('Target resolved to a private, loopback, link-local, or special address');
    }
  }
  return rows[0];
}
