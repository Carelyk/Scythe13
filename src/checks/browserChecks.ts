import crypto from 'node:crypto';
import type { AuditContext } from '../auditContext';
import { errorMessage, isControlError } from '../auditContext';
import type { BrowserPage, BrowserProvider } from '../browser';
import { buildTargetUrl } from '../guard';
import type { CheckModule, ModuleResult, SharedCheckModule } from '../registry';
import type { EvidenceItem } from '../types';

function res(status: ModuleResult['status'], detail: string, evidence: EvidenceItem[], notes?: string[], reason?: string): ModuleResult {
  return { status, detail, evidence, ...(notes && notes.length > 0 ? { notes } : {}), ...(reason ? { reason } : {}) };
}

function tokenHex(): string {
  return crypto.randomBytes(6).toString('hex');
}

function browserEvidence(label: string, url: string, note: string, observation?: string): EvidenceItem {
  return {
    label,
    request: { method: 'BROWSER', url, headers: {} },
    response: { status: 0, headers: [], note },
    observation:
      observation ||
      'Ran in the per-job headless browser over CDP. The only injected script wrote or sent a random marker; no exploit payload, external request, or data exfiltration was used.',
  };
}

function browserPrereq(ctx: AuditContext): boolean {
  return Boolean(ctx.allowed && ctx.browser?.available());
}

function browserDetail(ctx: AuditContext): string | undefined {
  if (!ctx.allowed) return 'HTTP target is not configured';
  const specific = ctx.browser?.unavailableReason?.();
  if (specific) return specific;
  if (!ctx.browser?.available()) return 'Headless browser is not available';
  return undefined;
}

function browserUnavailable(ctx: AuditContext): { detail: string; reason: string } {
  const detail = browserDetail(ctx) || 'Headless browser is not available';
  return { detail, reason: detail === 'Headless browser is not available' ? 'Headless browser' : detail };
}

// Classifies the currently rendered DOM so a challenge interstitial or partial
// render downgrades the check instead of being read as a clean page.
async function noteRenderedWaf(ctx: AuditContext, page: BrowserPage, url: string): Promise<void> {
  if (!ctx.noteRenderedPage) return;
  try {
    const html = await page.evaluate<string>('document.documentElement ? document.documentElement.outerHTML : ""');
    if (typeof html === 'string' && html.length > 0) {
      ctx.noteRenderedPage({ checkId: ctx.currentCheckId || 'unknown', url, html });
    }
  } catch {
    // Navigation or page teardown may close the evaluation target; best effort.
  }
}

async function markerEquals(page: BrowserPage, variable: string, expected: string): Promise<boolean> {
  try {
    const value = await page.evaluate<unknown>(`window[${JSON.stringify(variable)}] ?? null`);
    return value === expected;
  } catch (error) {
    if (isControlError(error)) throw error;
    return false;
  }
}

async function waitForMarker(page: BrowserPage, variable: string, expected: string, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await markerEquals(page, variable, expected)) return true;
    await Bun.sleep(50);
  }
  return markerEquals(page, variable, expected);
}

export const DOM_XSS_PARAMS = ['q', 'search', 'name'];
export const DOM_XSS_MARKER_VAR = '__pentest_dom_marker';
export const POSTMESSAGE_MARKER_VAR = '__pentest_postmessage_marker';

async function runDomXss(ctx: AuditContext): Promise<ModuleResult> {
  const browser = ctx.browser;
  const allowed = ctx.allowed;
  if (!browser || !allowed || !browser.available()) {
    const unavailable = browserUnavailable(ctx);
    return res('TIDAK BISA DIUJI', unavailable.detail, [], undefined, unavailable.reason);
  }
  const token = tokenHex();
  const markerVar = DOM_XSS_MARKER_VAR;
  const payload = `<img src="/__pentest_marker_${token}__" onerror="window.${markerVar}='${token}'">`;
  const baseUrl = buildTargetUrl(allowed, '/');
  try {
    return await browser.withPage(async (page) => {
      const hits: string[] = [];
      const tested: string[] = [];
      const blockedSeen: string[] = [];
      for (const param of DOM_XSS_PARAMS) {
        const url = new URL(baseUrl);
        url.searchParams.set(param, payload);
        await page.navigate(url.toString());
        await noteRenderedWaf(ctx, page, url.toString());
        tested.push(param);
        if (await waitForMarker(page, markerVar, token, 700)) hits.push(param);
        blockedSeen.push(...page.blockedUrls());
      }
      const blockedSummary = blockedSeen.length > 0 ? `blocked out-of-scope subresources=${blockedSeen.length}` : 'blocked out-of-scope subresources=0';
      const evidence = [
        browserEvidence(
          `DOM marker render check for parameter(s): ${tested.join(', ')}`,
          baseUrl,
          `params tested=${tested.join(',')}; marker executed=${hits.length > 0 ? hits.join(',') : 'none'}; ${blockedSummary}`,
        ),
      ];
      if (hits.length > 0) {
        return res(
          'TEMUAN',
          `DOM XSS marker executed after render for query parameter(s): ${hits.join(', ')}`,
          evidence,
          ['The injected payload only wrote a random marker to a window variable. No cookie, DOM content, or data was read or sent.'],
        );
      }
      return res(
        'BERSIH',
        `No DOM XSS marker execution was observed after render for tested query parameter(s): ${tested.join(', ')}`,
        evidence,
        ['No marker executed; this result is limited to the tested parameters and the rendered lab fixture.'],
      );
    });
  } catch (error) {
    if (isControlError(error)) throw error;
    const message = errorMessage(error);
    return res('TIDAK BISA DIUJI', `Headless browser DOM XSS check could not complete: ${message}`, [], undefined, message);
  }
}

// F5 and K1 are separate catalog rows that share this one implementation.
// The shared registration carries two ids, and the registry counts check ids.
export const domXssModule: SharedCheckModule = {
  ids: ['F5', 'K1'],
  prasyarat: browserPrereq,
  prasyaratDetail: browserDetail,
  run: runDomXss,
};

const K2: CheckModule = {
  id: 'K2',
  prasyarat: browserPrereq,
  prasyaratDetail: browserDetail,
  async run(ctx) {
    const browser: BrowserProvider | undefined = ctx.browser;
    const allowed = ctx.allowed;
    if (!browser || !allowed || !browser.available()) {
      const unavailable = browserUnavailable(ctx);
      return res('TIDAK BISA DIUJI', unavailable.detail, [], undefined, unavailable.reason);
    }
    const token = tokenHex();
    const markerVar = POSTMESSAGE_MARKER_VAR;
    const payload = `<img src="/__pentest_marker_${token}__" onerror="window.${markerVar}='${token}'">`;
    const baseUrl = buildTargetUrl(allowed, '/');
    try {
      return await browser.withPage(async (page) => {
        await page.navigate(baseUrl);
        await noteRenderedWaf(ctx, page, baseUrl);
        const windowHandle = await page.evaluateHandle('window');
        const listeners = await page.getEventListeners(windowHandle);
        const hasMessageHandler = listeners.some((listener) => listener.type === 'message');
        if (!hasMessageHandler) {
          return res(
            'TIDAK BISA DIUJI',
            'No postMessage handler was detected on the page after render; K2 is not marked BERSIH',
            [browserEvidence('postMessage handler detection', baseUrl, 'window message listeners=0; handler=absent')],
            undefined,
            'Ada handler postMessage',
          );
        }

        let executed = false;
        let scriptIdentifier: string | undefined;
        try {
          scriptIdentifier = await page.addScriptOnNewDocument(
            `if (window.parent !== window) { try { window.parent.postMessage(${JSON.stringify(payload)}, '*'); } catch (error) {} }`,
          );
          await page.evaluate(`(() => {
            const frame = document.createElement('iframe');
            frame.id = 'pentest-postmessage-frame';
            frame.setAttribute('sandbox', 'allow-scripts');
            frame.src = 'about:blank';
            document.body.appendChild(frame);
            return true;
          })()`);
          executed = await waitForMarker(page, markerVar, token, 900);
        } finally {
          if (scriptIdentifier) {
            try {
              await page.removeScriptFromNewDocument(scriptIdentifier);
            } catch {
              // Page teardown or abort may close the CDP session first.
            }
          }
          try {
            await page.evaluate(`document.getElementById('pentest-postmessage-frame')?.remove()`);
          } catch {
            // Page teardown or abort may close the CDP session first.
          }
        }
        const evidence = [
          browserEvidence(
            'postMessage marker from a sandboxed opaque origin',
            baseUrl,
            `window message listeners>=1; handler=present; marker from opaque origin executed=${executed}`,
            'A sandboxed iframe sent one random marker string to the page. The message carried only a marker-bearing sink probe; no data was read or exfiltrated.',
          ),
        ];
        if (executed) {
          return res(
            'TEMUAN',
            'A postMessage handler processed a marker message from a sandboxed opaque origin (missing origin verification or unsafe sink)',
            evidence,
          );
        }
        return res(
          'BERSIH',
          'A postMessage handler was present; a marker message from a sandboxed opaque origin did not execute',
          evidence,
        );
      });
    } catch (error) {
      if (isControlError(error)) throw error;
      const message = errorMessage(error);
      return res('TIDAK BISA DIUJI', `Headless browser postMessage check could not complete: ${message}`, [], undefined, message);
    }
  },
};

const TOKEN_KEY_PATTERN = /token|jwt|session|auth|bearer/i;
const JWT_PATTERN = /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$/;

function tokenLikeEntries(entries: Array<[string, string]>): Array<[string, string]> {
  return entries.filter(([key, value]) => {
    if (typeof value !== 'string' || value.length === 0) return false;
    return TOKEN_KEY_PATTERN.test(key) || JWT_PATTERN.test(value) || /^bearer\s+/i.test(value);
  });
}

function k3Prereq(ctx: AuditContext): boolean {
  return Boolean(ctx.allowed && ctx.account && ctx.browser?.available());
}

function k3Detail(ctx: AuditContext): string | undefined {
  if (!ctx.allowed) return 'HTTP target is not configured';
  if (!ctx.account) return 'Test account is not provided in SCOPE';
  const specific = ctx.browser?.unavailableReason?.();
  if (specific) return specific;
  if (!ctx.browser?.available()) return 'Headless browser is not available';
  return undefined;
}

const K3: CheckModule = {
  id: 'K3',
  prasyarat: k3Prereq,
  prasyaratDetail: k3Detail,
  async run(ctx) {
    const browser = ctx.browser;
    const allowed = ctx.allowed;
    const account = ctx.account;
    if (!browser || !allowed || !browser.available()) {
      const unavailable = browserUnavailable(ctx);
      return res('TIDAK BISA DIUJI', unavailable.detail, [], undefined, unavailable.reason);
    }
    if (!account) {
      return res('TIDAK BISA DIUJI', 'Test account is not provided in SCOPE', [], undefined, 'Test account is not provided in SCOPE');
    }
    if (!ctx.job.scope.loginEndpoint) {
      return res('TIDAK BISA DIUJI', 'Login endpoint is not declared in SCOPE; browser login cannot be attempted', [], undefined, 'Login endpoint is not declared in SCOPE');
    }
    const baseUrl = buildTargetUrl(allowed, '/login');
    try {
      return await browser.withPage(
        async (page) => {
          await page.navigate(baseUrl);
          await noteRenderedWaf(ctx, page, baseUrl);
          const formReady = await page.evaluate<boolean>(`(() => {
            const pwd = document.querySelector('input[type="password"]');
            if (!pwd) return false;
            const scope = pwd.closest('form') || document;
            const user = Array.from(scope.querySelectorAll('input')).find((el) => el !== pwd && !['hidden','submit','button','checkbox','radio','file','image','reset'].includes(String(el.type || '').toLowerCase()));
            if (!user) return false;
            user.focus();
            user.value = '';
            pwd.value = '';
            return document.activeElement === user;
          })()`);
          if (!formReady) {
            return res(
              'TIDAK BISA DIUJI',
              'No login form with username and password inputs was found on the page; K3 is not marked BERSIH',
              [browserEvidence('login form detection', baseUrl, 'login form with username/password fields=absent')],
              undefined,
              'Login form not found',
            );
          }
          await page.insertText(account.username);
          const passwordFocused = await page.evaluate<boolean>(`(() => {
            const pwd = document.querySelector('input[type="password"]');
            if (!pwd) return false;
            pwd.focus();
            pwd.value = '';
            return document.activeElement === pwd;
          })()`);
          if (!passwordFocused) {
            return res('TIDAK BISA DIUJI', 'Could not focus the password input', [], undefined, 'Login form not usable');
          }
          await page.insertText(account.password);
          const submitted = await page.evaluate<boolean>(`(() => {
            const pwd = document.querySelector('input[type="password"]');
            const form = pwd && pwd.closest('form');
            if (!form || typeof form.requestSubmit !== 'function') return false;
            form.requestSubmit();
            return true;
          })()`);
          if (!submitted) {
            return res('TIDAK BISA DIUJI', 'Could not submit the login form', [], undefined, 'Login form not usable');
          }

          let authenticated = false;
          let entries: Array<[string, string]> = [];
          const deadline = Date.now() + 2500;
          while (Date.now() < deadline) {
            try {
              authenticated = await page.evaluate<boolean>(
                `document.body?.dataset?.authenticated === 'true' || document.getElementById('login-status')?.textContent === 'signed in'`,
              );
              entries = await page.evaluate<Array<[string, string]>>(`(() => {
                const out = [];
                try {
                  for (let i = 0; i < localStorage.length; i += 1) {
                    const key = localStorage.key(i);
                    if (key !== null) out.push([key, String(localStorage.getItem(key) ?? '')]);
                  }
                } catch (error) {}
                return out;
              })()`);
              if (tokenLikeEntries(entries).length > 0) break;
              if (authenticated) {
                const cookies = await page.getCookies();
                if (cookies.some((cookie) => cookie.httpOnly)) break;
              }
            } catch (error) {
              if (isControlError(error)) throw error;
              // The page may still be transitioning; keep polling until the deadline.
            }
            await Bun.sleep(100);
          }

          const tokenEntries = tokenLikeEntries(entries);
          if (tokenEntries.length > 0) {
            const keys = Array.from(new Set(tokenEntries.map(([key]) => key)));
            return res(
              'TEMUAN',
              `Session token stored in localStorage after login under key(s): ${keys.join(', ')}`,
              [
                browserEvidence(
                  'localStorage inspection after declared test-account login',
                  baseUrl,
                  `authenticated=${authenticated}; login POST attempted once to declared endpoint; token-like localStorage keys=${keys.join(',')}; values omitted`,
                ),
              ],
              ['Only localStorage key names were recorded; token values were not copied into evidence or artifacts.'],
            );
          }
          if (!authenticated) {
            return res(
              'TIDAK BISA DIUJI',
              'Login did not complete with the declared test account; localStorage token storage could not be evaluated',
              [browserEvidence('localStorage inspection after login attempt', baseUrl, 'authenticated=false; token-like localStorage keys=none')],
              undefined,
              'Login did not complete',
            );
          }
          const cookies = await page.getCookies();
          const httpOnlyNames = Array.from(new Set(cookies.filter((cookie) => cookie.httpOnly).map((cookie) => cookie.name)));
          if (httpOnlyNames.length > 0) {
            return res(
              'BERSIH',
              `No token-like entry was found in localStorage after login; HttpOnly cookie present: ${httpOnlyNames.join(', ')}`,
              [
                browserEvidence(
                  'localStorage and cookie flags after declared test-account login',
                  baseUrl,
                  `authenticated=true; token-like localStorage keys=none; HttpOnly cookie names=${httpOnlyNames.join(',')}`,
                ),
              ],
            );
          }
          return res(
            'TIDAK BISA DIUJI',
            'Login completed but no token-like localStorage entry and no HttpOnly cookie were observed; token storage location is not confirmed',
            [browserEvidence('localStorage and cookie flags after declared test-account login', baseUrl, 'authenticated=true; token-like localStorage keys=none; HttpOnly cookie names=none')],
            undefined,
            'Token storage location not confirmed',
          );
        },
        { allowLoginPost: true },
      );
    } catch (error) {
      if (isControlError(error)) throw error;
      const message = errorMessage(error);
      return res('TIDAK BISA DIUJI', `Headless browser localStorage check could not complete: ${message}`, [], undefined, message);
    }
  },
};

export const modulesBrowser: CheckModule[] = [K2, K3];

export { K2, K3 };
