import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { errorMessage } from './auditContext';
import {
  buildTargetUrl,
  isLoopbackAddress,
  isNonPublicAddress,
  resolveTargetAddress,
  validateUrlAgainstTarget,
  type AllowedTarget,
  type ResolveFn,
} from './guard';
import { StopError } from './rateLimiter';

// Headless browser transport. One dedicated headless Brave instance is
// launched per job with an isolated temporary profile, connected over the
// Chrome DevTools Protocol WebSocket directly (no Playwright or npm packages).
// The approved hostname is resolved once with the same address guard as the
// HTTP transport and pinned in Chromium with --host-resolver-rules, so the
// browser connects to the validated IP while preserving the original Host
// header and TLS SNI. Every HTTP(S) request is intercepted with Fetch, logged,
// charged to the shared job budget, and limited to the approved origin; blocked
// redirects or subresources are failed before any network connection is made.

export const DEFAULT_BROWSER_EXECUTABLE = 'C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\brave.exe';
export const DEFAULT_NAVIGATION_TIMEOUT_MS = 8000;
export const DEFAULT_EVALUATION_TIMEOUT_MS = 3000;
export const DEFAULT_LAUNCH_TIMEOUT_MS = 15000;

export function resolveBrowserExecutable(explicitPath?: string): string {
  return explicitPath || process.env.PENTEST_BROWSER_EXE || DEFAULT_BROWSER_EXECUTABLE;
}

function formatResolverTarget(address: string): string {
  return net.isIP(address) === 6 ? `[${address}]` : address;
}

// Pins the approved hostname to the already validated IP address. Every other
// hostname fails resolution with NOTFOUND, so the browser cannot resolve or
// contact any other host even if request interception were bypassed.
export function buildHostResolverRules(hostname: string, pinnedAddress: string): string {
  const rules: string[] = [];
  if (net.isIP(hostname) === 0) {
    rules.push(`MAP ${hostname} ${formatResolverTarget(pinnedAddress)}`);
  }
  rules.push('MAP * ~NOTFOUND');
  return rules.join(', ');
}

export function isBrowserAvailable(explicitPath?: string): boolean {
  try {
    return fs.existsSync(resolveBrowserExecutable(explicitPath));
  } catch {
    return false;
  }
}

export interface BrowserNavigation {
  url: string;
  finalUrl: string;
  errorText?: string;
  blocked: string[];
}

export interface BrowserCookieSummary {
  name: string;
  httpOnly: boolean;
  secure: boolean;
  sameSite: string | null;
}

export interface BrowserPage {
  navigate(url: string): Promise<BrowserNavigation>;
  evaluate<T = unknown>(expression: string): Promise<T>;
  evaluateHandle(expression: string): Promise<string>;
  getEventListeners(objectId: string): Promise<Array<{ type: string }>>;
  addScriptOnNewDocument(source: string): Promise<string>;
  removeScriptFromNewDocument(identifier: string): Promise<void>;
  clearState(origin: string): Promise<void>;
  getCookies(): Promise<BrowserCookieSummary[]>;
  insertText(text: string): Promise<void>;
  resetBlocked(): void;
  blockedUrls(): string[];
}

export interface BrowserPageOptions {
  /** K3 may submit the declared login form once to the declared login endpoint. */
  allowLoginPost?: boolean;
}

export interface BrowserTrafficRequest {
  method: string;
  url: string;
}

export interface BrowserTrafficPatch {
  status?: number;
  ms?: number;
  error?: string;
}

export interface BrowserTrafficHandle {
  update(patch: BrowserTrafficPatch): void;
  finish(patch?: BrowserTrafficPatch): void;
}

// Every browser navigation and subresource is charged to the same job limiter
// and request budget as HTTP modules, then recorded in request-log.jsonl with
// source "browser". Blocked requests are recorded without consuming budget.
export interface BrowserTraffic {
  acquire(request: BrowserTrafficRequest): Promise<void>;
  start(request: BrowserTrafficRequest): BrowserTrafficHandle;
}

export interface BrowserProvider {
  available(): boolean;
  /** Optional fail-closed reason shown when the browser cannot enforce pinning. */
  unavailableReason?(): string | undefined;
  withPage<T>(fn: (page: BrowserPage) => Promise<T>, options?: BrowserPageOptions): Promise<T>;
}

export interface BrowserManagerOptions {
  allowed: AllowedTarget;
  environment: 'lab' | 'staging' | 'production';
  signal: AbortSignal;
  loginEndpoint?: string;
  executablePath?: string;
  navigationTimeoutMs?: number;
  evaluationTimeoutMs?: number;
  launchTimeoutMs?: number;
  /** Test-only override for the scratch base directory. */
  profileBaseDir?: string;
  /** Shared DNS resolver used for browser IP pinning; defaults to system DNS. */
  resolver?: ResolveFn;
  /** Shared accounting and request-log sink owned by the job. */
  traffic?: BrowserTraffic;
}

interface LaunchOptions extends BrowserManagerOptions {
  loginUrl?: string;
  pinnedAddress: string;
}

interface PendingCall {
  resolve: (value: any) => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

interface PendingLoggedRequest {
  handle: BrowserTrafficHandle;
  startedAt: number;
  keys: string[];
  finished: boolean;
}

type CdpEventHandler = (message: any) => void;

class CdpConnection {
  private readonly ws: WebSocket;
  private nextId = 0;
  private readonly pending = new Map<number, PendingCall>();
  private readonly handlers = new Set<CdpEventHandler>();
  private closed = false;

  private constructor(ws: WebSocket) {
    this.ws = ws;
    ws.addEventListener('message', (event: MessageEvent) => {
      void this.handleMessage(event.data);
    });
    ws.addEventListener('close', () => {
      this.closed = true;
      for (const [, call] of this.pending) {
        clearTimeout(call.timer);
        call.reject(new Error('Browser connection closed'));
      }
      this.pending.clear();
    });
    ws.addEventListener('error', () => {
      // Pending calls are rejected by the close handler or their own timeouts.
    });
  }

  static async connect(url: string, timeoutMs: number): Promise<CdpConnection> {
    const ws = new WebSocket(url);
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        try {
          ws.close();
        } catch {
          // Ignore close failure on a socket that never opened.
        }
        reject(new Error(`Browser CDP WebSocket connection timed out after ${timeoutMs} ms`));
      }, timeoutMs);
      ws.addEventListener('open', () => {
        clearTimeout(timer);
        resolve();
      }, { once: true });
      ws.addEventListener('error', () => {
        clearTimeout(timer);
        reject(new Error('Browser CDP WebSocket connection failed'));
      }, { once: true });
    });
    return new CdpConnection(ws);
  }

  private async handleMessage(raw: unknown): Promise<void> {
    let text: string;
    if (typeof raw === 'string') text = raw;
    else if (raw instanceof ArrayBuffer) text = Buffer.from(raw).toString('utf8');
    else if (ArrayBuffer.isView(raw)) text = Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength).toString('utf8');
    else if (raw && typeof (raw as { text?: unknown }).text === 'function') text = await (raw as { text: () => Promise<string> }).text();
    else text = String(raw);
    let message: any;
    try {
      message = JSON.parse(text);
    } catch {
      return;
    }
    if (typeof message.id === 'number') {
      const call = this.pending.get(message.id);
      if (!call) return;
      this.pending.delete(message.id);
      clearTimeout(call.timer);
      if (message.error) call.reject(new Error(String(message.error.message || 'CDP error')));
      else call.resolve(message.result);
      return;
    }
    for (const handler of this.handlers) {
      try {
        handler(message);
      } catch {
        // An event listener must never break the CDP reader loop.
      }
    }
  }

  onEvent(handler: CdpEventHandler): () => void {
    this.handlers.add(handler);
    return () => this.handlers.delete(handler);
  }

  send(method: string, params: Record<string, unknown> = {}, sessionId?: string, timeoutMs = 5000): Promise<any> {
    if (this.closed || this.ws.readyState !== 1) {
      return Promise.reject(new Error('Browser connection is closed'));
    }
    return new Promise((resolve, reject) => {
      const id = ++this.nextId;
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP ${method} timed out after ${timeoutMs} ms`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      try {
        this.ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
      } catch (error) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(error instanceof Error ? error : new Error(String(error)));
      }
    });
  }

  close(): void {
    this.closed = true;
    try {
      this.ws.close();
    } catch {
      // Ignore close errors.
    }
    for (const [, call] of this.pending) {
      clearTimeout(call.timer);
      call.reject(new Error('Browser connection closed'));
    }
    this.pending.clear();
  }
}

class CdpPage implements BrowserPage {
  private readonly connection: CdpConnection;
  private readonly sessionId: string;
  private readonly allowed: AllowedTarget;
  private readonly navigationTimeoutMs: number;
  private readonly evaluationTimeoutMs: number;
  private readonly loginUrl?: string;
  private readonly traffic?: BrowserTraffic;
  private readonly pinnedAddress: string;
  private allowLoginPost = false;
  private loginPosts = 0;
  private readonly lifecycleEvents: Array<{ loaderId: string; frameId: string; name: string }> = [];
  private readonly lifecycleWaiters = new Set<() => void>();
  private readonly blocked: string[] = [];
  private readonly pendingRequests = new Map<string, PendingLoggedRequest>();
  private readonly pausedRequests = new Set<string>();
  private readonly unsubscribe: () => void;
  private closed = false;
  private fatalError: Error | null = null;

  constructor(options: {
    connection: CdpConnection;
    sessionId: string;
    allowed: AllowedTarget;
    navigationTimeoutMs: number;
    evaluationTimeoutMs: number;
    loginUrl?: string;
    pinnedAddress: string;
    traffic?: BrowserTraffic;
    signal: AbortSignal;
  }) {
    this.connection = options.connection;
    this.sessionId = options.sessionId;
    this.allowed = options.allowed;
    this.navigationTimeoutMs = options.navigationTimeoutMs;
    this.evaluationTimeoutMs = options.evaluationTimeoutMs;
    this.loginUrl = options.loginUrl;
    this.pinnedAddress = options.pinnedAddress;
    this.traffic = options.traffic;
    this.unsubscribe = this.connection.onEvent((message) => this.handleEvent(message));
    options.signal.addEventListener('abort', () => this.failWaiters(), { once: true });
  }

  fatal(): Error | null {
    return this.fatalError;
  }

  private setFatal(error: unknown): void {
    if (this.fatalError) return;
    this.fatalError = error instanceof Error ? error : new Error(String(error));
    // Fail every paused request now. Requests still waiting for a rate-limit
    // slot would otherwise stay paused until the browser tears down, and
    // Chromium can release them to the network while closing.
    this.failAllPausedRequests();
    this.notifyLifecycleWaiters();
  }

  private notifyLifecycleWaiters(): void {
    for (const notify of Array.from(this.lifecycleWaiters)) notify();
  }

  setCheckPolicy(options: BrowserPageOptions = {}): void {
    this.allowLoginPost = options.allowLoginPost === true;
    this.loginPosts = 0;
  }

  async init(ignoreCertificateErrors: boolean): Promise<void> {
    await this.send('Page.enable');
    await this.send('Runtime.enable');
    await this.send('Network.enable');
    await this.send('Page.setLifecycleEventsEnabled', { enabled: true });
    if (ignoreCertificateErrors) {
      await this.send('Security.setIgnoreCertificateErrors', { ignore: true });
    }
    await this.send('Fetch.enable', { patterns: [{ urlPattern: '*', requestStage: 'Request' }] });
  }

  private send(method: string, params: Record<string, unknown> = {}, timeoutMs = this.evaluationTimeoutMs): Promise<any> {
    return this.connection.send(method, params, this.sessionId, timeoutMs);
  }

  private handleEvent(message: any): void {
    if (message.sessionId !== this.sessionId) return;
    if (message.method === 'Page.lifecycleEvent') {
      const params = message.params || {};
      if (typeof params.loaderId === 'string' && typeof params.name === 'string') {
        this.lifecycleEvents.push({ loaderId: params.loaderId, frameId: String(params.frameId || ''), name: params.name });
        if (this.lifecycleEvents.length > 200) this.lifecycleEvents.splice(0, this.lifecycleEvents.length - 200);
        this.notifyLifecycleWaiters();
      }
      return;
    }
    if (message.method === 'Fetch.requestPaused') {
      void this.handlePausedRequest(message.params || {});
      return;
    }
    if (message.method === 'Network.responseReceived') {
      const params = message.params || {};
      const requestId = typeof params.requestId === 'string' ? params.requestId : '';
      const status = Number(params.response?.status);
      const record = requestId ? this.pendingRequests.get(requestId) : undefined;
      if (record && Number.isInteger(status) && status > 0) record.handle.update({ status });
      return;
    }
    if (message.method === 'Network.loadingFinished' || message.method === 'Network.loadingFailed') {
      const params = message.params || {};
      const requestId = typeof params.requestId === 'string' ? params.requestId : '';
      const errorText =
        message.method === 'Network.loadingFailed'
          ? typeof params.errorText === 'string' && params.errorText.length > 0
            ? params.errorText
            : 'network loading failed'
          : undefined;
      if (requestId) this.finishLogged(requestId, errorText);
    }
  }

  private finishLogged(key: string, errorText?: string): void {
    const record = this.pendingRequests.get(key);
    if (!record || record.finished) return;
    record.finished = true;
    for (const item of record.keys) this.pendingRequests.delete(item);
    record.handle.finish({
      ms: Date.now() - record.startedAt,
      ...(errorText ? { error: errorText } : {}),
    });
  }

  private requestPolicy(rawUrl: string, methodRaw: string): { allowed: boolean; inline: boolean; reason?: string } {
    const method = (methodRaw || 'GET').toUpperCase();
    let url: URL;
    try {
      url = new URL(rawUrl);
    } catch {
      return { allowed: false, inline: false, reason: 'invalid URL' };
    }
    if (url.protocol === 'about:' || url.protocol === 'data:' || url.protocol === 'blob:') {
      const ok = method === 'GET' || method === 'HEAD' || method === 'OPTIONS';
      return { allowed: ok, inline: true, ...(ok ? {} : { reason: `method ${method} is not allowed on ${url.protocol} URLs` }) };
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      return { allowed: false, inline: false, reason: `unsupported scheme ${url.protocol}` };
    }
    if (url.origin !== this.allowed.origin) {
      return { allowed: false, inline: false, reason: 'origin is outside the approved SCOPE target' };
    }
    try {
      validateUrlAgainstTarget(this.allowed, url.toString());
    } catch (error) {
      return { allowed: false, inline: false, reason: errorMessage(error) };
    }
    // The approved hostname is pinned to a validated address at browser launch.
    // Literal IP hosts are rechecked here so a redirect or subresource can never
    // reach a private, loopback, link-local, metadata, or special-use address
    // unless SCOPE itself declared that loopback target.
    const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    if (net.isIP(host) !== 0) {
      const localAllowed = this.allowed.hostname === 'localhost' || isLoopbackAddress(this.allowed.hostname);
      if (host !== this.allowed.hostname) {
        return { allowed: false, inline: false, reason: 'IP literal host is outside the approved SCOPE target' };
      }
      if (!localAllowed && isNonPublicAddress(host)) {
        return { allowed: false, inline: false, reason: 'private, loopback, link-local, metadata, or special-use address blocked' };
      }
    }
    if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
      return { allowed: true, inline: false };
    }
    if (method === 'POST' && this.allowLoginPost && this.loginUrl && this.loginPosts === 0) {
      let loginUrl: URL;
      try {
        loginUrl = new URL(this.loginUrl);
      } catch {
        return { allowed: false, inline: false, reason: 'login endpoint URL is invalid' };
      }
      if (url.origin === loginUrl.origin && url.pathname === loginUrl.pathname && url.search === loginUrl.search) {
        this.loginPosts += 1;
        return { allowed: true, inline: false };
      }
    }
    return { allowed: false, inline: false, reason: `method ${method} is not allowed by the browser request policy` };
  }

  private recordBlocked(rawUrl: string, method: string, reason: string): void {
    if (!this.traffic) return;
    if (!/^https?:/i.test(rawUrl)) return;
    try {
      const handle = this.traffic.start({ method, url: rawUrl });
      handle.finish({ error: `blocked: ${reason}` });
    } catch {
      // Accounting must never hide why the request was blocked.
    }
  }

  private async failPausedRequest(requestId: string): Promise<void> {
    this.pausedRequests.delete(requestId);
    try {
      await this.send('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' }, this.evaluationTimeoutMs);
    } catch {
      // Ignore requests that already ended.
    }
  }

  private failAllPausedRequests(): void {
    for (const requestId of Array.from(this.pausedRequests)) {
      void this.failPausedRequest(requestId);
    }
  }

  private async handlePausedRequest(params: any): Promise<void> {
    const requestId = params.requestId;
    const requestUrl = typeof params.request?.url === 'string' ? params.request.url : '';
    const method = typeof params.request?.method === 'string' ? params.request.method : 'GET';
    if (!requestId) return;
    this.pausedRequests.add(requestId);
    if (this.fatalError) {
      await this.failPausedRequest(requestId);
      return;
    }
    const policy = this.requestPolicy(requestUrl, method);
    if (policy.inline) {
      this.pausedRequests.delete(requestId);
      if (policy.allowed) {
        try {
          await this.send('Fetch.continueRequest', { requestId }, this.evaluationTimeoutMs);
        } catch {
          // Request may already be gone if the page closed or the check stopped.
        }
      } else {
        await this.failPausedRequest(requestId);
      }
      return;
    }
    if (!policy.allowed) {
      const reason = policy.reason || 'request rejected by browser request policy';
      this.blocked.push(requestUrl);
      if (this.blocked.length > 50) this.blocked.splice(0, this.blocked.length - 50);
      this.recordBlocked(requestUrl, method, reason);
      await this.failPausedRequest(requestId);
      return;
    }

    const networkId = typeof params.networkId === 'string' && params.networkId.length > 0 ? params.networkId : '';
    const keys = Array.from(new Set([requestId, networkId].filter((value) => typeof value === 'string' && value.length > 0)));
    // A redirect reuses the same request id. Close the logged hop before
    // charging and recording the next one.
    for (const key of keys) this.finishLogged(key);

    try {
      if (this.traffic) await this.traffic.acquire({ method, url: requestUrl });
    } catch (error) {
      this.setFatal(error);
      await this.failPausedRequest(requestId);
      return;
    }
    if (this.fatalError) {
      await this.failPausedRequest(requestId);
      return;
    }

    const handle = this.traffic?.start({ method, url: requestUrl });
    if (handle) {
      const record: PendingLoggedRequest = { handle, startedAt: Date.now(), keys, finished: false };
      for (const key of keys) this.pendingRequests.set(key, record);
    }
    this.pausedRequests.delete(requestId);
    try {
      await this.send('Fetch.continueRequest', { requestId }, this.evaluationTimeoutMs);
    } catch {
      if (handle) handle.finish({ error: 'request could not be continued' });
    }
  }

  private failWaiters(): void {
    this.closed = true;
    this.notifyLifecycleWaiters();
  }

  private async waitForLifecycle(loaderId: string, name: string, timeoutMs: number, signal?: AbortSignal): Promise<void> {
    const matches = () => this.lifecycleEvents.some((event) => event.loaderId === loaderId && event.name === name);
    if (matches()) return;
    await new Promise<void>((resolve, reject) => {
      let settled = false;
      const done = (error?: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        this.lifecycleWaiters.delete(check);
        signal?.removeEventListener('abort', onAbort);
        if (error) reject(error);
        else resolve();
      };
      const check = () => {
        if (matches()) done();
        else if (this.fatalError) done(this.fatalError);
        else if (this.closed) done(new Error('Browser page closed'));
        else if (signal?.aborted) done(new StopError());
      };
      const onAbort = () => done(new StopError());
      const timer = setTimeout(() => done(new Error(`Navigation load event timed out after ${timeoutMs} ms`)), timeoutMs);
      this.lifecycleWaiters.add(check);
      signal?.addEventListener('abort', onAbort, { once: true });
      check();
    });
  }

  async navigate(rawUrl: string): Promise<BrowserNavigation> {
    if (this.fatalError) throw this.fatalError;
    const safeUrl = validateUrlAgainstTarget(this.allowed, rawUrl).toString();
    const nav = await this.send('Page.navigate', { url: safeUrl }, this.navigationTimeoutMs + 1000);
    if (this.fatalError) throw this.fatalError;
    if (nav?.errorText) {
      throw new Error(`Navigation failed: ${nav.errorText}`);
    }
    if (typeof nav?.loaderId === 'string' && nav.loaderId.length > 0) {
      await this.waitForLifecycle(nav.loaderId, 'load', this.navigationTimeoutMs, this.currentSignal());
    } else {
      // Same-document navigations do not emit a new loaderId; allow a short settle.
      await Bun.sleep(100);
    }
    if (this.fatalError) throw this.fatalError;
    let finalUrl = safeUrl;
    try {
      finalUrl = await this.evaluate<string>('location.href');
    } catch {
      finalUrl = safeUrl;
    }
    let parsedFinal: URL | null = null;
    try {
      parsedFinal = new URL(finalUrl);
    } catch {
      parsedFinal = null;
    }
    if (!parsedFinal || parsedFinal.origin !== this.allowed.origin) {
      throw new Error(`Navigation ended outside the approved origin: ${finalUrl}`);
    }
    if (parsedFinal.protocol === 'http:' || parsedFinal.protocol === 'https:') {
      try {
        validateUrlAgainstTarget(this.allowed, finalUrl);
      } catch {
        throw new Error(`Navigation ended outside the approved base path: ${finalUrl}`);
      }
    }
    return { url: safeUrl, finalUrl, blocked: [...this.blocked] };
  }

  private signal?: AbortSignal;

  setSignal(signal: AbortSignal): void {
    this.signal = signal;
  }

  private currentSignal(): AbortSignal | undefined {
    return this.signal;
  }

  async evaluate<T = unknown>(expression: string): Promise<T> {
    if (this.fatalError) throw this.fatalError;
    const result = await this.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true }, this.evaluationTimeoutMs);
    if (this.fatalError) throw this.fatalError;
    if (result?.exceptionDetails) {
      const detail = result.exceptionDetails.exception?.description || result.exceptionDetails.text || 'evaluation error';
      throw new Error(`Runtime.evaluate failed: ${String(detail).slice(0, 200)}`);
    }
    return result?.result?.value as T;
  }

  async evaluateHandle(expression: string): Promise<string> {
    if (this.fatalError) throw this.fatalError;
    const result = await this.send('Runtime.evaluate', { expression, returnByValue: false, awaitPromise: true }, this.evaluationTimeoutMs);
    if (this.fatalError) throw this.fatalError;
    if (result?.exceptionDetails) throw new Error('Runtime.evaluate handle failed');
    const objectId = result?.result?.objectId;
    if (typeof objectId !== 'string' || objectId.length === 0) throw new Error('Runtime.evaluate did not return an object handle');
    return objectId;
  }

  async getEventListeners(objectId: string): Promise<Array<{ type: string }>> {
    const result = await this.send('DOMDebugger.getEventListeners', { objectId }, this.evaluationTimeoutMs);
    const listeners = Array.isArray(result?.listeners) ? result.listeners : [];
    return listeners.map((item: any) => ({ type: String(item?.type || '') }));
  }

  async addScriptOnNewDocument(source: string): Promise<string> {
    const result = await this.send('Page.addScriptToEvaluateOnNewDocument', { source }, this.evaluationTimeoutMs);
    const identifier = result?.identifier;
    if (typeof identifier !== 'string' || identifier.length === 0) throw new Error('Could not register marker script');
    return identifier;
  }

  async removeScriptFromNewDocument(identifier: string): Promise<void> {
    await this.send('Page.removeScriptToEvaluateOnNewDocument', { identifier }, this.evaluationTimeoutMs);
  }

  async clearState(origin: string): Promise<void> {
    await this.send('Storage.clearDataForOrigin', { origin, storageTypes: 'all' }, this.evaluationTimeoutMs);
    await this.send('Network.clearBrowserCookies', {}, this.evaluationTimeoutMs);
  }

  async getCookies(): Promise<BrowserCookieSummary[]> {
    const result = await this.send('Network.getCookies', {}, this.evaluationTimeoutMs);
    const cookies = Array.isArray(result?.cookies) ? result.cookies : [];
    return cookies.map((cookie: any) => ({
      name: String(cookie?.name || '(unknown)'),
      httpOnly: Boolean(cookie?.httpOnly),
      secure: Boolean(cookie?.secure),
      sameSite: typeof cookie?.sameSite === 'string' ? cookie.sameSite : null,
    }));
  }

  async insertText(text: string): Promise<void> {
    await this.send('Input.insertText', { text }, this.evaluationTimeoutMs);
  }

  resetBlocked(): void {
    this.blocked.length = 0;
  }

  blockedUrls(): string[] {
    return [...this.blocked];
  }

  detach(): void {
    this.closed = true;
    this.failAllPausedRequests();
    this.unsubscribe();
    this.failWaiters();
  }
}

class CdpBrowser {
  private readonly connection: CdpConnection;
  private readonly page: CdpPage;
  private readonly profileDirPath: string;
  private readonly proc: ReturnType<typeof Bun.spawn>;
  private closed = false;
  private readonly executablePath: string;

  private constructor(options: {
    connection: CdpConnection;
    page: CdpPage;
    profileDir: string;
    proc: ReturnType<typeof Bun.spawn>;
    executablePath: string;
  }) {
    this.connection = options.connection;
    this.page = options.page;
    this.profileDirPath = options.profileDir;
    this.proc = options.proc;
    this.executablePath = options.executablePath;
  }

  static async launch(options: LaunchOptions): Promise<CdpBrowser> {
    const executablePath = resolveBrowserExecutable(options.executablePath);
    if (!fs.existsSync(executablePath)) {
      throw new Error(`Headless browser executable not found at ${executablePath}`);
    }
    if (!options.pinnedAddress) {
      throw new Error('Browser DNS pinning failed: no validated target address was provided');
    }
    const baseDir = options.profileBaseDir || path.join(process.env.LOCALAPPDATA || os.tmpdir(), 'Temp', 'opencode');
    fs.mkdirSync(baseDir, { recursive: true });
    const profileDir = fs.mkdtempSync(path.join(baseDir, 'pentest-browser-'));
    const launchTimeoutMs = options.launchTimeoutMs ?? DEFAULT_LAUNCH_TIMEOUT_MS;
    const resolverRules = buildHostResolverRules(options.allowed.hostname, options.pinnedAddress);
    const proc = Bun.spawn(
      [
        executablePath,
        '--headless=new',
        '--disable-gpu',
        '--no-first-run',
        '--no-default-browser-check',
        '--disable-background-networking',
        '--disable-component-update',
        '--disable-sync',
        '--disable-extensions',
        '--metrics-recording-only',
        '--no-proxy-server',
        `--host-resolver-rules=${resolverRules}`,
        '--remote-debugging-address=127.0.0.1',
        '--remote-debugging-port=0',
        `--user-data-dir=${profileDir}`,
        'about:blank',
      ],
      { stdout: 'ignore', stderr: 'ignore' },
    );
    const onAbort = () => {
      try {
        proc.kill();
      } catch {
        // Process may already have exited.
      }
    };
    options.signal.addEventListener('abort', onAbort, { once: true });
    let connection: CdpConnection | undefined;
    let page: CdpPage | undefined;
    try {
      let port = 0;
      const deadline = Date.now() + launchTimeoutMs;
      while (Date.now() < deadline) {
        const portFile = path.join(profileDir, 'DevToolsActivePort');
        if (fs.existsSync(portFile)) {
          try {
            const firstLine = fs.readFileSync(portFile, 'utf8').split(/\r?\n/)[0]?.trim() || '';
            const parsed = Number(firstLine);
            if (Number.isInteger(parsed) && parsed > 0) {
              port = parsed;
              break;
            }
          } catch {
            // File may still be written; retry until the deadline.
          }
        }
        if (options.signal.aborted) throw new StopError();
        await Bun.sleep(100);
      }
      if (port <= 0) throw new Error(`Headless browser did not expose a CDP port within ${launchTimeoutMs} ms`);
      const versionResponse = await fetch(`http://127.0.0.1:${port}/json/version`, { signal: AbortSignal.timeout(launchTimeoutMs) });
      if (!versionResponse.ok) throw new Error(`CDP /json/version returned status ${versionResponse.status}`);
      const version = (await versionResponse.json()) as { webSocketDebuggerUrl?: string };
      if (!version.webSocketDebuggerUrl) throw new Error('CDP /json/version did not return a WebSocket URL');
      connection = await CdpConnection.connect(version.webSocketDebuggerUrl, launchTimeoutMs);
      const target = await connection.send('Target.createTarget', { url: 'about:blank' }, undefined, launchTimeoutMs);
      const targetId = target?.targetId;
      if (typeof targetId !== 'string') throw new Error('Could not create a browser page target');
      const attached = await connection.send('Target.attachToTarget', { targetId, flatten: true }, undefined, launchTimeoutMs);
      const sessionId = attached?.sessionId;
      if (typeof sessionId !== 'string') throw new Error('Could not attach to the browser page target');
      page = new CdpPage({
        connection,
        sessionId,
        allowed: options.allowed,
        navigationTimeoutMs: options.navigationTimeoutMs ?? DEFAULT_NAVIGATION_TIMEOUT_MS,
        evaluationTimeoutMs: options.evaluationTimeoutMs ?? DEFAULT_EVALUATION_TIMEOUT_MS,
        loginUrl: options.loginUrl,
        pinnedAddress: options.pinnedAddress,
        traffic: options.traffic,
        signal: options.signal,
      });
      page.setSignal(options.signal);
      await page.init(options.allowed.scheme === 'https' && options.environment === 'lab');
      options.signal.removeEventListener('abort', onAbort);
      return new CdpBrowser({ connection, page, profileDir, proc, executablePath });
    } catch (error) {
      options.signal.removeEventListener('abort', onAbort);
      try {
        page?.detach();
      } catch {
        // Ignore cleanup errors.
      }
      try {
        connection?.close();
      } catch {
        // Ignore cleanup errors.
      }
      try {
        proc.kill();
      } catch {
        // Ignore cleanup errors.
      }
      await Bun.sleep(200);
      try {
        fs.rmSync(profileDir, { recursive: true, force: true });
      } catch {
        // Best effort for a failed launch.
      }
      throw error;
    }
  }

  getPage(): CdpPage {
    return this.page;
  }

  profileDir(): string {
    return this.profileDirPath;
  }

  isRunning(): boolean {
    return !this.closed;
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    try {
      this.page.detach();
    } catch {
      // Ignore detach errors.
    }
    try {
      await this.connection.send('Browser.close', {}, undefined, 1000);
    } catch {
      // Browser.close may close the socket before replying.
    }
    try {
      this.connection.close();
    } catch {
      // Ignore close errors.
    }
    let exited = false;
    try {
      exited = await Promise.race([
        this.proc.exited.then(() => true),
        Bun.sleep(1200).then(() => false),
      ]);
    } catch {
      exited = false;
    }
    if (!exited) {
      try {
        this.proc.kill();
      } catch {
        // Ignore kill errors.
      }
    }
    for (let attempt = 0; attempt < 12; attempt += 1) {
      try {
        fs.rmSync(this.profileDirPath, { recursive: true, force: true });
        if (!fs.existsSync(this.profileDirPath)) break;
      } catch {
        // Windows may release profile handles shortly after process exit.
      }
      await Bun.sleep(100);
    }
  }
}

export class BrowserManager implements BrowserProvider {
  private readonly options: BrowserManagerOptions;
  private readonly loginUrl?: string;
  private browser?: CdpBrowser;
  private launchPromise?: Promise<CdpBrowser>;
  private launchFailure?: string;
  private closing = false;
  private closed = false;

  constructor(options: BrowserManagerOptions) {
    this.options = options;
    if (options.loginEndpoint) {
      try {
        this.loginUrl = validateUrlAgainstTarget(options.allowed, buildTargetUrl(options.allowed, options.loginEndpoint)).toString();
      } catch {
        this.loginUrl = undefined;
      }
    }
  }

  available(): boolean {
    return isBrowserAvailable(this.options.executablePath) && !this.launchFailure;
  }

  unavailableReason(): string | undefined {
    if (!isBrowserAvailable(this.options.executablePath)) return 'Headless browser is not available';
    if (this.launchFailure) return `Headless browser is not available: ${this.launchFailure}`;
    return undefined;
  }

  isRunning(): boolean {
    return Boolean(this.browser && this.browser.isRunning());
  }

  activeProfileDir(): string | undefined {
    return this.browser?.profileDir();
  }

  private async ensureBrowser(): Promise<CdpBrowser> {
    if (this.closing || this.closed) throw new StopError();
    if (this.options.signal.aborted) throw new StopError();
    if (this.browser && this.browser.isRunning()) return this.browser;
    if (this.launchFailure) throw new Error(this.launchFailure);
    if (!this.launchPromise) {
      const launch = async (): Promise<CdpBrowser> => {
        let pinnedAddress: string;
        try {
          // Resolve and validate the approved hostname before spawning the
          // browser, using the exact same guard as the HTTP transport.
          const resolved = await resolveTargetAddress(this.options.allowed, this.options.resolver);
          pinnedAddress = resolved.address;
        } catch (error) {
          throw new Error(`Browser DNS pinning failed: ${errorMessage(error)}`);
        }
        return CdpBrowser.launch({ ...this.options, loginUrl: this.loginUrl, pinnedAddress });
      };
      this.launchPromise = launch()
        .then((browser) => {
          this.browser = browser;
          return browser;
        })
        .catch((error) => {
          this.launchFailure = errorMessage(error);
          this.launchPromise = undefined;
          throw error;
        });
    }
    return this.launchPromise;
  }

  async withPage<T>(fn: (page: BrowserPage) => Promise<T>, options: BrowserPageOptions = {}): Promise<T> {
    if (this.closing || this.closed || this.options.signal.aborted) throw new StopError();
    const browser = await this.ensureBrowser();
    if (this.closing || this.options.signal.aborted) throw new StopError();
    const page = browser.getPage();
    const origin = this.options.allowed.origin;
    const onAbort = () => {
      void this.close();
    };
    this.options.signal.addEventListener('abort', onAbort, { once: true });
    try {
      page.resetBlocked();
      page.setCheckPolicy(options);
      await page.clearState(origin);
      const result = await fn(page);
      const fatal = page.fatal();
      if (fatal) throw fatal;
      return result;
    } catch (error) {
      const fatal = page.fatal();
      if (fatal) throw fatal;
      if (this.options.signal.aborted || this.closing || this.closed) throw new StopError();
      throw error;
    } finally {
      this.options.signal.removeEventListener('abort', onAbort);
      page.setCheckPolicy({});
      if (!this.options.signal.aborted && !this.closing && !this.closed && !page.fatal()) {
        try {
          await page.clearState(origin);
        } catch {
          // The next check clears state again before running.
        }
      }
    }
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closing = true;
    try {
      if (this.launchPromise) {
        try {
          await this.launchPromise;
        } catch {
          // Launch already failed; nothing to close.
        }
      }
      if (this.browser) {
        await this.browser.close();
        this.browser = undefined;
      }
    } finally {
      this.closed = true;
      this.closing = true;
    }
  }
}
