import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import {
  isLoopbackAddress,
  validateUrlAgainstTarget,
  resolveTargetAddress,
  type AllowedTarget,
  type ResolveFn,
} from './guard';
import { StopError } from './rateLimiter';

export interface PinnedRequestOptions {
  allowed: AllowedTarget;
  url: string;
  method: 'GET' | 'OPTIONS' | 'POST';
  headers?: Record<string, string>;
  body?: string;
  timeoutMs: number;
  maxBytes: number;
  signal?: AbortSignal;
  follow?: boolean;
  maxRedirects?: number;
  resolver?: ResolveFn;
}

export interface RedirectObservation {
  from: string;
  location: string;
  allowed: boolean;
}

export interface PinnedResponse {
  url: string;
  status: number;
  headerEntries: Array<[string, string]>;
  body: Buffer;
  bodyTruncated: boolean;
  bodyBytes: number;
  durationMs: number;
  redirects: RedirectObservation[];
  setCookies: string[];
}

export function getHeader(entries: Array<[string, string]>, name: string): string | undefined {
  const target = name.toLowerCase();
  for (const [key, value] of entries) {
    if (key === target) return value;
  }
  return undefined;
}

export function getHeaders(entries: Array<[string, string]>, name: string): string[] {
  const target = name.toLowerCase();
  return entries.filter(([key]) => key === target).map(([, value]) => value);
}

function rawRequest(opts: PinnedRequestOptions, url: URL, method: 'GET' | 'OPTIONS' | 'POST', body?: string): Promise<PinnedResponse> {
  const allowed = opts.allowed;
  const hostname = allowed.hostname;
  const addressInfo = resolveTargetAddress(allowed, opts.resolver);

  return addressInfo.then((resolved) => new Promise<PinnedResponse>((resolve, reject) => {
    const started = Date.now();
    const isHttps = allowed.scheme === 'https';
    const port = allowed.port;
    const address = resolved.address;
    const isIpLiteral = net.isIP(hostname) !== 0;

    const requestHeaders: Record<string, string> = {
      'User-Agent': 'pentest-app/2.0',
      Accept: '*/*',
      Connection: 'close',
      Host: url.host,
      ...(opts.headers || {}),
    };
    // Host is always derived from the validated URL, never from caller input.
    requestHeaders.Host = url.host;
    if (body !== undefined) {
      requestHeaders['Content-Length'] = String(Buffer.byteLength(body, 'utf8'));
    } else if (method === 'POST') {
      requestHeaders['Content-Length'] = '0';
    }

    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let req: http.ClientRequest;

    const cleanup = () => {
      if (timer) clearTimeout(timer);
      opts.signal?.removeEventListener('abort', onAbort);
    };
    const finishError = (error: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (opts.signal?.aborted) reject(new StopError());
      else reject(error);
    };
    const finish = (value: PinnedResponse) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(value);
    };
    const onAbort = () => {
      req.destroy(new StopError());
    };

    if (opts.signal?.aborted) {
      reject(new StopError());
      return;
    }

    const isLocalTarget = hostname === 'localhost' || isLoopbackAddress(hostname);
    const createConnection = () => {
      if (!isHttps) {
        return net.connect({ host: address, port });
      }
      const tlsOptions: tls.ConnectionOptions = {
        host: address,
        port,
        // Localhost lab targets often use self-signed certificates. Public
        // targets always require a valid certificate.
        rejectUnauthorized: !isLocalTarget,
        ALPNProtocols: ['http/1.1'],
      };
      if (!isIpLiteral) tlsOptions.servername = hostname;
      return tls.connect(tlsOptions);
    };

    const requestOptions: Record<string, unknown> = {
      host: address,
      port,
      path: `${url.pathname}${url.search}`,
      method,
      headers: requestHeaders,
      agent: false,
      createConnection,
      // Bun https.request also evaluates TLS verification at the request level,
      // so the local-certificate exemption must be repeated here.
      ...(isHttps ? { rejectUnauthorized: !isLocalTarget } : {}),
      ...(isHttps && !isIpLiteral ? { servername: hostname } : {}),
    };

    const onResponse = (res: http.IncomingMessage) => {
      const entries: Array<[string, string]> = [];
      for (let i = 0; i < res.rawHeaders.length; i += 2) {
        entries.push([res.rawHeaders[i].toLowerCase(), res.rawHeaders[i + 1] ?? '']);
      }
      const chunks: Buffer[] = [];
      let total = 0;
      let truncated = false;

      const complete = () => {
        finish({
          url: url.toString(),
          status: res.statusCode || 0,
          headerEntries: entries,
          body: Buffer.concat(chunks),
          bodyTruncated: truncated,
          bodyBytes: total,
          durationMs: Date.now() - started,
          redirects: [],
          setCookies: getHeaders(entries, 'set-cookie'),
        });
      };

      res.on('data', (chunk: Buffer) => {
        if (settled || truncated) return;
        const buf = Buffer.from(chunk);
        const room = opts.maxBytes - total;
        if (buf.length > room) {
          if (room > 0) chunks.push(buf.subarray(0, room));
          total += room;
          truncated = true;
          complete();
          res.destroy();
          return;
        }
        chunks.push(buf);
        total += buf.length;
      });
      res.on('end', complete);
      res.on('error', (error) => {
        if (!settled) finishError(error instanceof Error ? error : new Error(String(error)));
      });
      res.on('aborted', () => {
        if (!settled) finishError(new Error('Response aborted'));
      });
    };

    try {
      const client = isHttps ? https : http;
      req = client.request(requestOptions as unknown as http.RequestOptions, onResponse);
    } catch (error) {
      finishError(error instanceof Error ? error : new Error(String(error)));
      return;
    }

    req.on('error', (error: NodeJS.ErrnoException) => {
      if (error instanceof StopError || opts.signal?.aborted) {
        finishError(new StopError());
        return;
      }
      if (error.code) {
        finishError(new Error(`${error.code}: ${error.message}`));
      } else {
        finishError(error instanceof Error ? error : new Error(String(error)));
      }
    });
    timer = setTimeout(() => {
      req.destroy(new Error(`Request timed out after ${opts.timeoutMs} ms`));
    }, opts.timeoutMs);
    opts.signal?.addEventListener('abort', onAbort, { once: true });
    if (body !== undefined) req.write(body);
    req.end();
  }));
}

export async function sendPinnedRequest(opts: PinnedRequestOptions): Promise<PinnedResponse> {
  const maxRedirects = opts.maxRedirects ?? 3;
  const redirects: RedirectObservation[] = [];
  let current = validateUrlAgainstTarget(opts.allowed, opts.url).toString();
  let method: 'GET' | 'OPTIONS' | 'POST' = opts.method;
  let body = opts.body;

  for (let hop = 0; ; hop += 1) {
    const url = validateUrlAgainstTarget(opts.allowed, current);
    const response = await rawRequest(opts, url, method, body);
    response.redirects = [...redirects];
    const location = getHeader(response.headerEntries, 'location');
    const isRedirect = [301, 302, 303, 307, 308].includes(response.status) && !!location;
    if (!isRedirect) return response;

    let nextUrl: string;
    try {
      nextUrl = new URL(location as string, url.toString()).toString();
    } catch {
      redirects.push({ from: url.toString(), location: location as string, allowed: false });
      response.redirects = [...redirects];
      return response;
    }

    let allowed = false;
    try {
      validateUrlAgainstTarget(opts.allowed, nextUrl);
      allowed = true;
    } catch {
      allowed = false;
    }
    redirects.push({ from: url.toString(), location: nextUrl, allowed });
    response.redirects = [...redirects];

    if (!opts.follow || !allowed || hop >= maxRedirects) return response;
    if (response.status === 303 || ((response.status === 301 || response.status === 302) && method === 'POST')) {
      method = 'GET';
      body = undefined;
    }
    current = nextUrl;
  }
}
