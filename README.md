# pentest-app v2.3.0

Local, authorized, deterministic pentest helper built with Bun and TypeScript. It has zero npm dependencies, makes no AI or external model calls, and binds the UI and API to `127.0.0.1` only.

Version 2 implements the full 76-check catalog:

- 33 automatic checks with real modules, including 4 headless browser checks over CDP
- 42 manual checks recorded by a human reviewer
- 1 impossible check (`J2`) that stays `TIDAK BISA DIUJI` until F1 or F2 confirms a users-table dump

It also includes the OrcaPod v1 additions (domain ownership proof, finding lifecycle, per-finding fix prompts), plus the 2.1.0, 2.2.0, and 2.3.0 release features:

- **SCYTHE entry gate and pixel hero (2.3.0):** a landing screen with a 60x90 pixel-art reaper rendered from an inline SVG symbol, a one-time boot checklist driven by real `/api/health` results, and a compact loader. Entry and boot state live in `sessionStorage`, so a reload in the same browser session skips the gate; ESC skips the boot checklist. The existing job progress UI, element IDs, handlers, and CSP stay unchanged.
- **SCYTHE shell (2.2.0):** a 240px sidebar with the SCYTHE brand and numeric badges, a topbar with breadcrumb and version metadata, and a KPI bar on the Results tab. All existing element IDs, handlers, CSP, and behavior are preserved. The prototype state switcher is not included in production.
- **Four-tab UI:** Target, Plan (Rencana), Results (Hasil), and Schedules (Jadwal). The scope form lives on Target, the plan and explicit approval on Plan, job progress/coverage/manual checks/findings/artifacts on Results, and schedule management on Schedules. English and Indonesian labels are both available.
- **Ed25519 signed evidence:** every manifest, schedule index, schedule metadata file, and schedule restart registry is signed with the active local key. A trust store keeps old public keys verifiable after rotation.
- **Standalone verification bundle:** every job folder includes `verify-manifest.mjs`, `SHA256SUMS`, and `verification/` so a bundle can be verified without this app, this repository, or Bun installed.
- **Runtime and authorization metadata:** manifests record app version, build SHA-256, Bun/Node/browser/OS runtime details, the recorded authorization declaration, retention state, and WAF observations.
- **Signing key lifecycle:** `GET /api/signing`, `POST /api/signing/create`, and `POST /api/signing/rotate`, with `GET /api/jobs/<id>/verify`, `POST /api/jobs/<id>/sign`, and `GET /api/jobs/<id>/verification-package`.

`package.json` is the single version source. `src/version.ts` reads it at startup and rejects invalid or mismatched versions in outgoing artifacts.

Coverage statuses are only `TEMUAN`, `BERSIH`, and `TIDAK BISA DIUJI`. Manual checks that have not been reviewed yet use `Belum` and are counted separately. `BERSIH` means the listed check and method ran and did not meet the finding criterion at that time. It is not a claim that the asset is secure.

## Requirements and run

- Bun 1.4.5 verified (Bun 1.4 or newer expected)
- Windows PowerShell for the examples below
- No package installs are needed. The app has no dependencies.
- Headless Brave for F5, K1, K2, and K3. The default executable path is `C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe`. Set `PENTEST_BROWSER_EXE` to override it. When the executable is missing, those four checks return `TIDAK BISA DIUJI` and never `BERSIH`.

The browser checks speak the Chrome DevTools Protocol directly over a local WebSocket. They do not use Playwright or any npm package. Browser DNS resolution and IP pinning use the same guard as the HTTP transport; when pinning cannot be enforced, the browser checks fail closed as `TIDAK BISA DIUJI`.

Start the app (default `http://127.0.0.1:3002`):

```powershell
cd C:\Users\User\Downloads\.LOMBA\pentest-app
bun run src/server.ts
```

Choose another local port when needed:

```powershell
$env:PORT = '3002'
bun run start
```

Start the synthetic lab (default `http://localhost:3019`, vulnerable mode):

```powershell
cd C:\Users\User\Downloads\.LOMBA\pentest-app
bun run lab
```

Run the synthetic lab in hardened mode:

```powershell
$env:LAB_MODE = 'hardened'
bun run lab
```

For HTTPS lab fixtures, tests and local scripts call `createLabServer({ port: 0, vulnerable, tls: true })` from `lab/server.ts`. Vulnerable HTTPS negotiates TLS 1.2 with `AES128-SHA`; hardened HTTPS uses Bun defaults and negotiates TLS 1.3 with `TLS_AES_128_GCM_SHA256`. Both use the self-signed lab certificate in `lab/certs/`.

Run the full test suite:

```powershell
cd C:\Users\User\Downloads\.LOMBA\pentest-app
bun test
```

The current suite has 108 tests across 11 files. It covers the catalog and registry gate, scope, pinned transport and SSRF rules, every automatic check module, job flow, API and UI assets, ownership proof, folder audit, headless browser checks, sealed accounts, scheduling, signing, and standalone verification.

## Rollback checkpoint

A git checkpoint tag `pre-ui-v2` marks the baseline before the 2.1.0 UI restructure. To roll the tracked working tree and index back to that checkpoint with one command (this discards local tracked changes made after the tag):

```powershell
git restore --source=pre-ui-v2 --staged --worktree .
```

To move the whole checkout to the tagged commit instead of only restoring files:

```powershell
git switch --detach pre-ui-v2
```

Return from the detached checkout with `git switch -`. Rollback does not delete untracked scratch files outside the repository.

## Coverage model

| Group | Count | How it is handled |
|---|---|---|
| Automatic | 33 | Real deterministic modules in `src/checks/`. A startup registry gate counts registered check IDs, so shared implementations such as F5 and K1 remain two catalog rows. It rejects a catalog/module mismatch or a missing automatic check ID. |
| Manual | 42 | Cards showing every catalog field. The user chooses `Belum`, `TEMUAN`, `BERSIH`, or `TIDAK BISA DIUJI`. |
| Impossible | 1 (`J2`) | Shown as `TIDAK BISA DIUJI` with a fixed reason. Manually fillable only after F1 or F2 is recorded as `TEMUAN` with the users-table dump confirmed. |

Draft jobs and jobs that have not run show automatic checks as `TIDAK BISA DIUJI` until they actually execute; missing modules never render `BERSIH`. A category where every row is still `Belum` is shown as `belum dikerjakan`.

## Manual checks

- The 42 manual cards render all catalog fields from `catalog/checks.json`.
- The app never auto-fills, proposes, or bulk-sets manual results. Only the user selects the status and writes the evidence or notes.
- Evidence text is mandatory for `TEMUAN` and `BERSIH`.
- `Belum` removes the manual entry and counts separately from the three tested statuses.
- Manual `TEMUAN` entries become findings with a stable ID `<check_id>-<hash>` and enter the finding lifecycle.
- Optional `Suggested Fix` text is stored on the manual entry and used in the report and fix prompts.
- `J2` is shown with the fixed reason and remains gated until F1 or F2 confirms a users-table dump. When filled, J2 is recorded as a manual coverage row.

## Automatic modules (33)

F5 and K1 are both DOM XSS and share one implementation registered under two check IDs. The catalog still lists them as two separate rows with their own severity and guidance. The browser checks follow the limits in "Headless browser (CDP)" below.

Every module can return `TEMUAN`, `BERSIH`, or `TIDAK BISA DIUJI` depending on its prerequisites and live observations. The table marks checks that are effectively one-way: they can confirm a problem, while a `BERSIH` result only covers the bounded probe and never proves the whole asset is clean. All checks are bounded to catalog paths plus declared scope paths.

| ID | Check | What runs | Honest limit |
|---|---|---|---|
| A2 | Legacy version endpoints | GET fixed catalog paths such as `/api/v1`, `/old`, `/beta`, `/v1`; 200 with non-error content is `TEMUAN` | Bounded probe. `BERSIH` covers only the listed paths. |
| A3 | Sensitive files (`.git/HEAD`, `.env`, `.DS_Store`, backup files) | GET fixed catalog paths; match a minimum signature | One-way detection. Never stores or prints file content; evidence is status, size, and signature name only. |
| A4 | Source maps and JS bundles | Fetch same-origin bundles referenced by the page, then check source maps and sensitive string patterns | One-way detection. If no bundle can be fetched the result is `TIDAK BISA DIUJI`, never `BERSIH`. |
| A5 | Document metadata | Read metadata from PDF or image documents found on catalog paths | One-way detection. If no document is accessible the result is `TIDAK BISA DIUJI`. |
| A6 | HTML comments | Extract comments from fetched pages and look for TODO, password, staging, or internal markers | Bounded to fetched pages. |
| A7 | `robots.txt` and `sitemap.xml` | Fetch both, report mentioned paths, flag sensitive `Disallow` entries | Listed paths are never visited. |
| B1 | Security headers (CSP, HSTS, XFO, nosniff, Referrer-Policy) | Review headers on the base response; HSTS is checked only on HTTPS | Bounded to observed responses. |
| B2 | Reflective CORS with credentials | Two synthetic `Origin` probes; exact reflection with `Access-Control-Allow-Credentials: true` is `TEMUAN` | Bounded to two test origins. |
| B3 | HTTP methods | `OPTIONS` request, inspect `Allow` | Unsafe methods are never sent. `BERSIH` means `Allow` does not advertise PUT, DELETE, or TRACE (or no `Allow` is returned). |
| B5 | Directory listing | GET fixed catalog directory paths; match listing signatures | One-way detection on fixed directories only. |
| B6 | Debug mode and stack traces | Error probes on catalog paths; match debug markers | One-way detection. |
| B7 | Software version banners | Inspect `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Generator` for version numbers | Header based only. |
| C1 | Login rate limit | Default OFF. With explicit login-burst approval and a declared test account, sends at most 30 failed logins to the declared login endpoint | Stops immediately on lockout, 429, `Retry-After`, or consecutive 5xx. Never uses the user's own credentials. |
| C2 | User enumeration | Three rounds comparing the registered test account against an unknown account, POST only to the declared login endpoint | Requires a declared test account and login endpoint. |
| D1 | Cookie flags | Inspect observed `Set-Cookie` flags for Secure on HTTPS, HttpOnly, and SameSite | No observed cookie gives `TIDAK BISA DIUJI`. Cookie values are never stored. |
| D4 | JWT claims | Decode the user-supplied token and check `alg: none`, missing or expired `exp`, and future `nbf` | Does not verify signatures or brute-force secrets. `BERSIH` does not prove signature strength. |
| F5 | DOM XSS | Shared implementation with K1. Render the page in headless Brave and send a random marker through query parameters `q`, `search`, and `name` | No browser gives `TIDAK BISA DIUJI`. `BERSIH` covers only the tested parameters and the rendered page. |
| G1 | Rate limit per endpoint | Up to 30 repeated GETs to a fixed path, respecting the shared per-job rate limit and request budget | Bounded to one endpoint. `BERSIH` requires observing 429 or `Retry-After`. |
| G2 | Excessive data exposure | Scan JSON fields from unauthenticated catalog GET responses for sensitive field names | Heuristic by field name. |
| G5 | GraphQL introspection | Send the fixed introspection query to catalog paths | Bounded to detected endpoints; an undetected endpoint is `TIDAK BISA DIUJI`. |
| G6 | Endpoints without authentication | Call catalog API paths without a token | Bounded to catalog paths. |
| I1 | Stack trace in responses | Error probes on catalog paths; match stack trace markers | One-way detection. |
| I2 | Verbose error messages | Compare error responses across inputs and flag detailed framework or database messages | One-way detection. |
| I3 | Exposed server paths | Match absolute server path patterns in observed responses and headers | One-way detection. |
| J1 | TLS version and cipher | One real TLS handshake that reports the negotiated protocol and cipher | Handshake only. Never stores an empty-object success and never enumerates cipher suites. HTTP targets give `TIDAK BISA DIUJI`. |
| J3 | Sensitive data in plaintext responses | Regex checks for NIK, Luhn-valid card numbers, email, Indonesian phone numbers, and coordinates in observed response bodies | One-way detection with masked samples only. |
| J4 | Tokens in URLs or logs | Inspect recorded URLs and response links for token-like query parameters and JWTs | Does not prove absence outside observed traffic. |
| K1 | DOM XSS | Shared implementation with F5; two separate catalog rows and findings | Same limits as F5; no browser gives `TIDAK BISA DIUJI`. |
| K2 | postMessage without origin check | Prerequisite is "Ada handler postMessage". Detect `message` listeners on `window`; when absent the result is `TIDAK BISA DIUJI`. When present, a sandboxed iframe with an opaque origin posts a random marker | `BERSIH` means the handler existed and the opaque-origin marker did not execute. A handler can still be weak in ways this probe does not cover. |
| K3 | Token in localStorage | Prerequisite is "Ada akun uji". Requires the declared login endpoint too. Open `/login`, fill the username and password inputs in the browser, submit the form once, then inspect localStorage key names and cookie flags | `TEMUAN` if a token-like key appears in localStorage. `BERSIH` requires a completed login and an HttpOnly cookie with no token-like localStorage entry. Missing form, missing account, missing login endpoint, or incomplete login gives `TIDAK BISA DIUJI`. |
| K4 | Outdated JavaScript dependencies | Detect library versions in same-origin bundles and compare with local `catalog/dependency-baseline.json` | Undetected version is `TIDAK BISA DIUJI`, never `BERSIH`. |
| K5 | Script integrity (SRI) | Inspect external script tags for `integrity` and `crossorigin` | Same-origin scripts are not counted. `BERSIH` if there are no external scripts or all are protected. |
| L5 | Legacy endpoints still active | GET fixed catalog legacy paths; 200 with application content is `TEMUAN` | Bounded to listed paths. |

## Headless browser (CDP)

Stage 2 adds headless browser checks for F5, K1, K2, and K3. The transport lives in `src/browser.ts` and speaks CDP directly, without Playwright or other packages.

- **One browser per job:** each HTTP job gets one dedicated headless Brave instance with an isolated temporary profile under the app scratch directory. The browser is closed before the job reaches its terminal status and in a `finally` block, including on Stop or failure. The temporary profile is removed on close.
- **Direct CDP:** the manager launches Brave with `--headless=new --remote-debugging-port=0 --no-proxy-server --host-resolver-rules=<rules> --user-data-dir=<profile>`, reads the port from `DevToolsActivePort`, connects to `webSocketDebuggerUrl`, creates one page target, and attaches with flatten sessions. No remote debugging port is exposed beyond `127.0.0.1`.
- **DNS/IP pinning:** before spawning the browser, the approved target hostname is resolved once through `resolveTargetAddress`, the same guard used by the HTTP transport. Private, loopback, link-local, metadata, and special-use addresses are rejected exactly like the HTTP transport. Chromium is then launched with `MAP <hostname> <validated-address>, MAP * ~NOTFOUND`, so the approved hostname maps only to the validated address and every other hostname fails resolution. The browser keeps using the approved hostname, so the `Host` header and TLS SNI remain correct.
- **Pinning failure is fail-closed:** if resolution or pinning fails, the browser is not launched, and F5, K1, K2, and K3 return `TIDAK BISA DIUJI` with the concrete failure reason written into their coverage rows and the generated `report.md`. They never run silently without pinning.
- **Timeouts:** each launch, navigation, load wait, CDP call, and page evaluation has its own timeout. A navigation or evaluation that exceeds its timeout fails the check as `TIDAK BISA DIUJI`.
- **Same-origin enforcement:** CDP `Fetch` interception is enabled for every request. Every navigation, redirect hop, and subresource is checked again against the approved scheme, host, port, base path, and IP rules. Only URLs whose origin matches the approved SCOPE origin and pass the same base-path validation as the HTTP transport are continued. `about:`, `data:`, and `blob:` are allowed for GET, HEAD, and OPTIONS only. Out-of-scope, private-IP, and loopback subresources or redirects are failed with `BlockedByClient` before any connection is made, and the block is written to the request log.
- **Login POST policy:** the only non-GET browser request allowed is one POST from K3 to the exact declared login endpoint and path, and only while the K3 page check is active. The K3 page allows at most one such POST.
- **Marker-only injection:** the only script injected into a page is a random marker. F5 and K1 use an `<img>` error handler that writes a random token to a window variable. K2 posts a random marker string from a sandboxed iframe. No cookie, DOM content, storage value, or user data is read or sent by the marker.
- **State clearing:** cookies and all origin storage are cleared before and after every browser check. A check never inherits state from the previous check.
- **Artifacts:** browser evidence uses method `BROWSER` and records status, URL, marker outcome, and boolean observations only. Token and cookie values are never copied into evidence. K3 records localStorage key names only.
- **Shared accounting:** every browser navigation and subresource request (including redirect hops) is written to `request-log.jsonl` in the same entry format as HTTP requests, with `source: "browser"` and `kind: "browser"`, and consumes the same job request budget and shared rate limiter as HTTP modules. A blocked request is still logged with its `blocked:` error but does not consume budget. If the budget or rate limit is exhausted mid-run, the job stops with a clear status instead of continuing silently. The default 2 requests/second limit and the default 500-request-per-job budget apply to browser traffic too; a request beyond the budget stops the job with `Request budget reached (N requests)`. Every browser request also passes through the same-origin and login POST policy.

## Sealed test accounts (Stage 3)

- The UI seals a test account immediately through `POST /api/accounts/seal`, zeroes the plaintext fields right away, and never displays the username or password again. The plan, job payload, logs, and artifacts show only a non-secret label such as `akun uji #1`.
- The server keeps only AES-256-GCM ciphertext under a random per-process session key. Plaintext is decrypted only into the active job context and is never written to disk. At job end (completed, failed, or a stopped job whose request budget is exhausted) the default is to zero and delete the sealed account ciphertext, IV, and auth tag. Keeping the sealed record for a later job requires explicit opt-in with `retainAccountAfterJob: true` (the UI exposes a checkbox); `POST /api/accounts/<id>/forget` wipes a sealed record at any time. `GET /api/accounts/<id>` returns only the account id, label, and reuse-confirmation flag, never credential values.
- After the default wipe, later manual evidence stays redacted through one-way keyed fingerprints of the removed username and password; the secret itself is not retained. Pattern-based redaction still applies in all cases.
- One account is allowed per job. A raw `accountUsername`/`accountPassword` draft is still accepted for backward compatibility and is sealed immediately before any log or artifact is written.
- Reusing a sealed account that is still retained is rejected unless the request carries explicit `reuseAccountConfirmed: true` (the UI exposes a confirmation checkbox). Recurring schedules keep the sealed account across runs as the explicit opt-in and must confirm reuse at schedule creation when the account was already bound.
- A mandatory test searches the entire output folder after job completion and asserts zero occurrences of the password string. C1/C2 keep their explicit `allowLoginBurst` toggle and remaining prerequisites unchanged.

## Scheduling (Stage 4)

- Schedules support `once`, `daily`, `weekly`, and `monthly` frequencies. Each schedule declares `windowStart`, `windowEnd` (24-hour `HH:MM`, overnight windows allowed), and `maxDurationSeconds`; a run that exceeds the maximum duration is stopped with reason `Schedule maximum duration reached`.
- A background tick every 15 seconds evaluates due schedules. Deterministic tests call `tickSchedules(now)` directly or `POST /api/schedules/tick`.
- If the previous job from the same schedule is still running, or the tick falls outside the declared time window, the run is recorded with status `skipped` and a concrete reason instead of overlapping or running silently.
- Every run is a normal job with its own archive folder `<outputDir>/<jobId>`. Each schedule writes a comparable index at `<outputDir>/.schedules/<scheduleId>/index.json` containing run status, archive folder, counts, and finding lifecycle statuses, plus restart metadata at `<outputDir>/.schedules/<scheduleId>/schedule.json`. Both files and the restart registry are Ed25519 signed with the active local key; a schedule whose signature is invalid or whose key is not trusted is skipped on load with a recorded schedule load issue.
- Schedules are saved to disk and reloaded at startup. A registry file is stored at `%LOCALAPPDATA%\pentest-app\schedules.json` by default (override with `PENTEST_APP_STATE_DIR`, the `scheduleStoreFile` server option, or the `JobManager` option). The persisted schedule scope contains the opaque `accountId` only, never `accountUsername`, `accountPassword`, or `jwtToken`. Sealed account ciphertext and the sealed JWT remain memory-only: after a restart a schedule that needs either one records a `skipped` run with a concrete reason instead of running with a silently reduced secret set. Corrupt or missing schedule files are skipped without crashing startup.
- Because each run has a distinct job id and shares `<outputDir>/lifecycle.json`, a finding that reached `TERVERIFIKASI` in one run becomes `DIBUKA_LAGI` when it recurs in the next scheduled run. The mandatory test runs two consecutive schedule slots to verify this transition.
- API routes: `POST /api/schedules`, `GET /api/schedules`, `GET /api/schedules/<id>`, `PUT` or `PATCH /api/schedules/<id>`, `DELETE /api/schedules/<id>`, `POST /api/schedules/tick`.
- The Schedules (Jadwal) tab includes a schedule card that reuses the scope form from the Target tab: it can create once, daily, weekly, or monthly schedules, list schedules with their recent runs, and trigger a due check immediately. Raw test-account fields entered in the scope form are sealed before the schedule is created, and only the opaque account id and label are kept in the schedule; the schedule API, index file, schedule file, and restart registry contain no raw credentials or JWT plaintext.

## Folder audit

Use an absolute folder path as the target. The audit is read-only and bounded:

- At most 2000 files, 256 KiB per file, depth 12, and 500 candidates.
- Skips `node_modules`, `.git`, build output, binary files, oversized files, symlinks, and the job's own output folder.
- Never executes target code, installs dependencies, or reads outside the selected target.
- Maps candidates to F1 (SQL string concatenation), F7 (`eval` or command execution), J3 (hardcoded secrets), and A3 (sensitive files) only as unconfirmed candidates.
- Matched secret values are never stored or printed.
- Candidates never receive `BERSIH`, never close manual checks, and never count as confirmed findings. HTTP checks for a folder target are shown as `TIDAK BISA DIUJI`.

## Scope, safety, and security model

- **App binding:** `127.0.0.1` only. Default port `3002`.
- **App API auth:** per-process token injected into the HTML page and sent as `X-App-Token`; `Host` must match the local app host; state-changing requests require a matching `Origin`; JSON bodies are capped at 64 KiB. The token is not printed to the console.
- **Stage 0:** draft validation performs no network requests and reads no target files. A job starts only after explicit approval.
- **SSRF guard:** rejects embedded URL credentials, non-HTTP schemes, and private, loopback, link-local, multicast, metadata, documentation, and other special addresses. Hostnames are resolved before connecting and rejected if any resolved address is non-public.
- **Local targets:** loopback targets require an explicit `localOwnershipDeclared` declaration for the exact host and port. There is no skip button.
- **Public targets:** require a non-expired ownership proof matching the target domain in the chosen output folder.
- **Pinned transport:** `src/httpClient.ts` resolves the target once, then connects with `net.connect` or `tls.connect` to the validated IP with the validated hostname as SNI and `agent: false`. Bun honors the custom `lookup` and pinned connection path; the test suite proves that a hostname forced to another IP reaches that IP and that an SSRF hostname cannot reach `127.0.0.1`.
- **Redirects:** each hop is validated against the approved scheme, host, port, and base path. In-scope redirects may be followed up to three hops; POST never follows redirects. Out-of-scope redirects are blocked.
- **Rate and budget:** shared per-job budget and rate limiter across every HTTP module and browser navigation/subresource, including J1. Defaults are 2 requests/second and 500 requests/job. Raising limits requires explicit `allowRaise` and is hard-capped at 10 requests/second and 2000 requests/job. Request timeout is 5 seconds and response body cap is 256 KiB.
- **Methods:** HTTP modules use only GET and OPTIONS, plus POST for C1 and C2 to the exact declared login endpoint. K3 may submit one browser form POST to the same declared login endpoint when a test account and login endpoint are in SCOPE. No writes, mutations, brute force outside C1, DoS, evasion, or crawling outside `catalog/paths.json` plus declared scope paths.
- **Redaction:** no `Set-Cookie` values, `Authorization` headers, raw JWTs, matched secrets, test-account passwords, A3 sensitive content, or third-party personal data in any artifact, including `request-log.jsonl`. Raw evidence is off by default and allowed only for synthetic lab targets.
- **Stop and resume:** a running job can be stopped in flight; resume skips completed checks.

## OrcaPod v1 additions

### Domain ownership proof

- `POST /api/ownership/prepare` with `{ domain, method }` returns a 32-character token and exact instructions. Nothing is written.
- `method: dns_txt`: publish a TXT record at `_orca-verify.<domain>` with the token as the value.
- `method: well_known`: publish `https://<domain>/.well-known/<token>.txt` with the token as the body, maximum 1 KB.
- `POST /api/ownership/verify` with `{ domain, method, token, outputDir }` checks the proof and records it in `<outputDir>/ownership.json` for 30 days. Only the SHA-256 token hash and prefix are stored, never the raw token.
- `GET /api/ownership/lookup?domain=...&outputDir=...` returns the active record or null. Expired records are ignored.
- Localhost and loopback are exempt only with the explicit local ownership declaration. Public targets require a matching, non-expired proof.

### Finding lifecycle

- States: `DITEMUKAN`, `DIPERBAIKI`, `DIUJI_ULANG`, `TERVERIFIKASI`, `DIBUKA_LAGI`.
- Stable ID: `<check_id>-<hash>`, for example `F1-3b7c20f5`.
- API: `POST /api/jobs/<id>/manual/<checkId>`, `POST /api/jobs/<id>/findings/<findingId>/mark-fixed`, `POST /api/jobs/<id>/retest`.
- `TERVERIFIKASI` is reached only after the finding is marked fixed and at least two clean real retests are recorded. A later `TEMUAN` retest reopens it as `DIBUKA_LAGI` and requires a new fix mark before another clean retest.
- Lifecycle records are stored in `<outputDir>/lifecycle.json` when lifecycle records or findings exist.

### Fix prompt export

- Each finding has a per-finding fix prompt available in the UI and under `<jobDir>/fix-prompts/<findingId>.md`.
- All prompts are combined in `<jobDir>/fix-prompts.md`.
- `GET /api/jobs/<id>/fix-prompts` returns `{ jobId, prompts, combined }`.
- Prompt content includes lifecycle status, redacted evidence, root cause, where to look, suggested remediation, and retest steps. Guidance comes from `catalog/guidance.json` and optional manual `Suggested Fix` text.

### Manifest, signing, and standalone verification

`<jobDir>/manifest.json` (manifest version 2) records SHA-256 hashes of every bundle file, hash trees for `fix-prompts/`, `catalog/`, and `verification/`, `SHA256SUMS` consistency, start and end times, checks run, `TIDAK BISA DIUJI` reasons, manual pending IDs, runtime metadata, authorization and retention state, WAF observations, and verification metadata.

- **Signing:** manifests are signed with Ed25519 using a key stored under `<stateDir>/keys/signing-key.json` (`%LOCALAPPDATA%\pentest-app` by default, override with `PENTEST_APP_STATE_DIR`). The public key and key id are recorded in the signature envelope and in `verification/`.
- **Trust store:** `<stateDir>/keys/trust-store.json` records trusted public keys. The app verifies bundles against the trust store, so replacing the bundle's own public key or re-signing with an unknown key fails verification. Rotation (`POST /api/signing/rotate`) retires the previous key in the trust store while keeping old manifests verifiable; old manifests are not automatically re-signed.
- **Key loss:** auto-creation happens only on a brand-new state directory. If the private key file disappears while trusted keys are already recorded, the app treats the key as lost: new jobs are written unsigned (`signed: false`, no signature fields) until `POST /api/signing/create` or `POST /api/signing/rotate` installs a new key. `POST /api/jobs/<id>/sign` can explicitly sign an existing bundle without rewriting its report, findings, or `job.json`, and refuses if the files no longer match the manifest hashes.
- **API:** `GET /api/signing`, `POST /api/signing/create`, `POST /api/signing/rotate`, `GET /api/jobs/<id>/verify`, `POST /api/jobs/<id>/sign`, and `GET /api/jobs/<id>/verification-package`.
- **Standalone verifier:** every bundle contains `verify-manifest.mjs` (Node.js built-ins only, no Bun, no repository, no npm packages) and `SHA256SUMS`, plus `verification/README.md`, `verification/public-key.pem`, and `verification/key-id.txt` when signed. Copy the bundle anywhere and run:

  ```powershell
  node verify-manifest.mjs
  ```

  Or point it at the folder: `node verify-manifest.mjs <bundle folder>`. Exit code 0 and `RESULT: VALID` mean the Ed25519 signature is valid, every listed hash matches, hash trees match, `SHA256SUMS` matches, and no unlisted file exists. By default the verifier uses `verification/public-key.pem` inside the bundle as its trust anchor; `--public-key <pemFile>` overrides it and `--json` prints machine-readable results.
- **Manual procedure without the verifier script:** `SHA256SUMS` follows standard `sha256sum` format. From the bundle folder run `sha256sum -c SHA256SUMS` (Linux, macOS, Git Bash), or in PowerShell run `Get-Content SHA256SUMS | ForEach-Object { $h,$f = $_ -split "  ",2; $a = (Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash.ToLower(); if ($a -ne $h) { Write-Output "MISMATCH $f" } }`. Then compare each `manifest.json` `hashes` entry with the computed SHA-256 of that file. `manifest.json` itself is covered by the Ed25519 signature, not by its own `hashes` map.
- **Threat model:** the exact limitation sentence stored in `verification/README.md`, the manifest note, the API metadata, and the report `## Limitations` section is: "This signature only proves that files did not change since signing; it does not prove that the same user could not re-sign them, because the private key sits in a user-writable directory."

## Artifacts

Each job writes under `<outputDir>/<jobId>/`:

| File | Content |
|---|---|
| `job.json` | Structured job state, scope booleans, results, manual entries, retests, schema version 2, catalog/paths/baseline hashes |
| `findings.md` | Progress and findings log, updated as the job runs |
| `report.md` | Final or current report export |
| `request-log.jsonl` | One redacted JSON line per request, redirect hop, browser navigation or subresource (`source: "browser"`), or TLS handshake |
| `manifest.json` | Signed hash manifest (version 2), timestamps, runtime/authorization/retention metadata, checks run, impossible/manual-pending lists, WAF summary, verification metadata |
| `SHA256SUMS` | Standard `sha256sum` lines for every bundle file except `manifest.json` and itself |
| `verify-manifest.mjs` | Standalone verifier using Node.js built-ins only |
| `verification/README.md` | Standalone verification and manual `sha256sum` instructions, plus the signature threat model |
| `verification/public-key.pem`, `verification/key-id.txt` | Public key and key id for the signing key when the manifest is signed; absent for unsigned bundles |
| `fix-prompts.md` | Combined fix prompts for current findings |
| `fix-prompts/<findingId>.md` | One fix prompt per finding |
| `catalog/checks.json`, `paths.json`, `dependency-baseline.json`, `guidance.json` | Exact catalog inputs used for this job, copied into the bundle so it can be re-checked later |

Report findings follow the required format: Title, Asset, Weakness, Severity, Summary, Steps to Reproduce, Impact, Evidence, Suggested Fix, and Not Tested. Unproven observations are listed under `Belum terbukti`.

## Synthetic lab

The synthetic lab in `lab/server.ts` serves fake data only. In vulnerable mode it intentionally exposes weaknesses across all automatic checks, including weak TLS parameters when started with `tls: true`, login without rate limiting for C1 when approved, and weak JWT claims when `WEAK_JWT` is supplied. Both modes serve a `/login` form backed by `/api/login` and `/login.js` for K3. Lab A renders query input with `innerHTML`, handles `message` without an origin check, and stores a token in localStorage after login. Lab B renders with `textContent`, checks `event.origin`, and sets an HttpOnly cookie without writing a token to localStorage.

Hardened mode (`vulnerable: false`, `tls: true`) with a test account and login endpoint produces `BERSIH` for all 33 automatic checks, with `J2` as the only `TIDAK BISA DIUJI`, and no false positives. When no browser executable exists, F5, K1, K2, and K3 are `TIDAK BISA DIUJI` in both modes. Over plain HTTP, `J1` is also `TIDAK BISA DIUJI` with reason `Target HTTPS`.

Lab expectations used by the tests:

- Lab A HTTPS with a weak JWT and approved login burst: 33 automatic `TEMUAN`, 42 manual `Belum`, 1 `TIDAK BISA DIUJI` (J2). F5, K1, K2, and K3 are `TEMUAN`; K3 records only localStorage key names and never the token value.
- Lab B HTTPS with approved login burst and declared test account: 33 automatic `BERSIH`, 42 manual `Belum`, 1 `TIDAK BISA DIUJI` (J2).
- Lab B HTTPS with C1 default off: 32 automatic `BERSIH` (33 minus C1), C1 `TIDAK BISA DIUJI` (login burst approval is off), J2 `TIDAK BISA DIUJI`. K3 still runs when an account and login endpoint are declared.
- Lab B HTTP with declared test account: 32 automatic `BERSIH`, J1 `TIDAK BISA DIUJI` (`Target HTTPS`), J2 `TIDAK BISA DIUJI`.

## Known limitations and deferred v1.1

Stage 3 and Stage 4 are implemented and covered by the test suite. Remaining limits:

- Schedule metadata and run history are persisted to disk, but sealed accounts and sealed JWTs are held in memory only. After a restart, seal the account again and create a new schedule when the run needs those secrets.
- The page UI covers creating and listing schedules and checking due schedules now. There is no edit or delete control for schedules in the UI yet (the API supports `PUT`/`PATCH` and `DELETE /api/schedules/<id>`), and a schedule always uses the values currently present in the scope form when it is created.
- A recurring schedule with a sealed account keeps that account ciphertext across runs in the same process; it is still lost on restart.
- Evidence signing and schedule signing use a private key in a user-writable local state directory. The signature proves integrity since signing, not that the same local user could not re-sign changed files. The full threat model sentence is stated in the manifest section above.

Current limits:

- F5 and K1 test only the query parameters `q`, `search`, and `name` on the rendered root page. K2 detects listeners only on `window` after the root page renders, and its probe uses a sandboxed iframe. K3 requires a `/login` page with a username and password form and a declared login endpoint in SCOPE.
- Browser traffic is included in `request-log.jsonl` and the shared request budget, and the launched browser is pinned to the validated target IP. Browser-level pinning relies on Chromium `--host-resolver-rules`; the app verifies the resolved address before launch and fails closed to `TIDAK BISA DIUJI` if pinning setup fails.
- SQL injection (F1) is manual only. There is no automatic SQL injection module.
- The automatic modules inspect bounded catalog paths and declared scope paths only; they do not crawl or prove an asset is fully secure.
- `J2` is never automatic. It is manually fillable only after F1 or F2 reaches a users-table dump.
- G1 and C1 are bounded probes; absence of a limit in those probes is a `TEMUAN`, and observing a limit is declared `BERSIH` only for the tested surface.
- D4 does not verify JWT signatures or brute-force secrets. K4 cannot return `BERSIH` when no version is detected.
- Draft jobs and job state are held in server memory. Restarting the app loses in-memory drafts and the job list; artifacts already written to disk remain.
- The app makes no external AI calls and has no AI integration.

## Project layout

| Path | Role |
|---|---|
| `src/server.ts` | Bun server, static UI, token/Origin/Host checks, API routes, downloads |
| `src/catalog.ts` | Loads and validates `checks.json`, `paths.json`, `dependency-baseline.json`, `guidance.json` |
| `src/registry.ts` | Startup gate: catalog/module ID match per check ID, including shared modules such as F5/K1 |
| `src/browser.ts` | Headless Brave launcher, DNS/IP pinning, direct CDP client, Fetch policy interception, shared traffic accounting, timeouts, state clearing, and per-job cleanup |
| `src/scope.ts` | Stage 0 validation and plan construction |
| `src/guard.ts` | URL parsing, IP classification, SSRF validation, ownership checks |
| `src/httpClient.ts` | Pinned HTTP/HTTPS transport and TLS handshake helper |
| `src/ownership.ts` | Domain ownership tokens, verification, 30-day store |
| `src/jobManager.ts` | Draft, approve, run, stop, resume, request layer, sealed account vault, schedules, manual/retest/lifecycle actions |
| `src/schedule.ts` | Schedule frequency validation, time window checks, next-run computation |
| `src/checks/` | 33 automatic check IDs from 32 module definitions plus bounded folder audit |
| `src/signing.ts` | Ed25519 signing key lifecycle, trust store, canonical JSON signing/verification, threat-model sentence |
| `src/runtime.ts` | Runtime metadata (app version, build SHA-256, Bun/Node/browser/OS) recorded in manifests |
| `src/version.ts` | Reads and validates the single version source `package.json` |
| `src/coverage.ts`, `src/report.ts`, `src/lifecycle.ts`, `src/artifacts.ts`, `src/redact.ts` | Coverage, findings, report, fix prompts, signed artifact bundles, verification package, redaction |
| `src/auditContext.ts`, `src/waf.ts` | Per-job audit context and WAF/challenge observation classification |
| `catalog/` | Single check catalog, paths, dependency baseline, remediation guidance |
| `lab/` | Synthetic vulnerable/hardened lab and self-signed TLS certificate |
| `public/` | SCYTHE-shell local UI with four tabs (Target, Plan, Results, Schedules), themes, i18n, favicon |
| `tools/verify-manifest.mjs` | Standalone Node.js bundle verifier copied into each signed evidence bundle |
| `tests/` | Catalog, scope, transport/SSRF, check modules, job flow, API, ownership, folder audit, headless browser, sealed accounts, scheduling, signing, standalone verification |
