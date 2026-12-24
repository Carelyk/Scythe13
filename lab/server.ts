// Synthetic lab fixtures for pentest-app v2. All names, files, and values are fake.
// Vulnerable mode (Lab A) intentionally trips every automatic catalog check that
// depends on server behaviour. Hardened mode (Lab B) provides negative cases.
// An optional TLS listener uses the local lab certificate in lab/certs/.

export interface LabOptions {
  port?: number;
  vulnerable?: boolean;
  tls?: boolean;
  keyPath?: string;
  certPath?: string;
  tlsMinVersion?: number;
  tlsMaxVersion?: number;
  tlsCiphers?: string;
}

export interface LabHandle {
  server: ReturnType<typeof Bun.serve>;
  port: number;
  url: string;
  vulnerable: boolean;
  reset: () => void;
  stop: () => void;
}

const DEFAULT_CERT = `${import.meta.dir}/certs/lab-cert.pem`;
const DEFAULT_KEY = `${import.meta.dir}/certs/lab-key.pem`;

const VULNERABLE_ERROR_BODY = `Traceback (most recent call last):
  File "/var/www/lab/app.py", line 42, in handler
SQLSTATE[42S22]: Column not found: 1054 Unknown column 'x' in 'field list'
at Object.<anonymous> (/srv/app/server.js:17)
PHP/8.2.1 Debug mode
NODE_ENV=development
`;

const VULNERABLE_BUNDLE = `/*! jQuery v3.6.0 */
const api_key = "synthetic-lab-api-key";
const password = "synthetic-lab-password";
console.log("lab bundle", api_key, password);
`;

const HARDENED_BUNDLE = `/*! jQuery v3.7.1 */
(function () {
  const params = new URLSearchParams(location.search);
  const q = params.get('q') || params.get('search') || params.get('name') || '';
  const target = document.getElementById('search-results');
  if (target && q) target.textContent = q;
  window.addEventListener('message', function (event) {
    if (event.origin !== window.location.origin) return;
    const output = document.getElementById('message-output');
    if (output && typeof event.data === 'string') output.textContent = event.data;
  });
})();
console.log("hardened lab bundle");
`;

const VULNERABLE_APP_EXTRA = `
(function () {
  const params = new URLSearchParams(location.search);
  const q = params.get('q') || params.get('search') || params.get('name') || '';
  const target = document.getElementById('search-results');
  if (target && q) target.innerHTML = q;
  window.addEventListener('message', function (event) {
    const output = document.getElementById('message-output');
    if (output && event.data) output.innerHTML = String(event.data);
  });
})();

/*
 * Concrete attack surfaces for WAF classifier tests:
 * - 403 zone denial (plain fail)
 * - Cloudflare Splash challenge (HTML Workers/Captcha)
 * - HTML-ized 429 with Retry-After (unauthenticated rate-locked page)
 * These fixtures are only useful in vulnerable mode and are not part of
 * the hardened server output.
 */

if (vulnerable) {
  // Plain 403 zone denial
  if (pathname === '/zone-fail') {
    return makeResponse(request, 403, 'Forbidden: Zone Access Denied', 'text/plain; charset=utf-8', {});
  }

  // Cloudflare style Splash (HTML Workers/Captcha)
  if (pathname === '/cf-splash') {
    const html = [
      '<html><head><title>Just a moment...</title>',
      '<meta http-equiv="Content-Type" content="text/html; charset=UTF-8">',
      '<style>body{font-family:sans-serif;text-align:center;padding:50px;}h1{font-size:36px;}</style>',
      '</head><body>',
      '<div id="cf-wrapper"><h1>Just a moment...</h1><p>Please wait while we check your connection.</p>',
      '<div class="cf-footer">Cloudflare</div></div>',
      '</body></html>',
    ].join('\n');
    return makeResponse(request, 200, html, 'text/html; charset=utf-8', {
      'Server': 'cloudflare',
      'Cache-Control': 'max-age=0',
    });
  }

  // HTML-ized 429 with Retry-After (unauthenticated rate-locked page)
  if (pathname === '/cf-429') {
    const html = [
      '<html><head><title>429 Too Many Requests</title></head>',
      '<body><h1>429 Too Many Requests</h1>',
      '<p>You have made too many requests.</p>',
      '<p>Retry-After: 3600</p>',
      '</body></html>',
    ].join('\n');
    return makeResponse(request, 429, html, 'text/html; charset=utf-8', {
      'Retry-After': '3600',
      'Server': 'cloudflare',
    });
  }
}
`;

const SYNTHETIC_ACCOUNT_USERNAME = 'lab-tester@example.invalid';
const SYNTHETIC_ACCOUNT_PASSWORD = 'Lab-Test-Password-1!';

function loginScript(vulnerable: boolean): string {
  const store = vulnerable
    ? "if (data && data.token) localStorage.setItem('auth_token', String(data.token));"
    : '';
  return `document.getElementById('login-form').addEventListener('submit', async function (event) {
  event.preventDefault();
  const status = document.getElementById('login-status');
  const username = document.getElementById('username').value;
  const password = document.getElementById('password').value;
  try {
    const response = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify({ username: username, password: password })
    });
    if (response.ok) {
      const data = await response.json().catch(function () { return {}; });
      ${store}
      document.body.dataset.authenticated = 'true';
      if (status) status.textContent = 'signed in';
    } else if (status) {
      status.textContent = 'sign in failed';
    }
  } catch (error) {
    if (status) status.textContent = 'sign in error';
  }
});
`;
}

function loginPage(): string {
  return `<!doctype html>
<html>
<head><title>Synthetic Lab Login</title></head>
<body>
<h1>Sign in</h1>
<form id="login-form" method="post" action="/api/login">
  <label>Username <input id="username" name="username" type="text" autocomplete="off"></label>
  <label>Password <input id="password" name="password" type="password" autocomplete="off"></label>
  <button type="submit">Sign in</button>
</form>
<p id="login-status"></p>
<script src="/login.js"></script>
</body>
</html>`;
}

const PUBLIC_SOURCE_MAP = JSON.stringify({
  version: 3,
  file: 'app.js',
  mappings: 'AAAA',
  sources: ['app.ts'],
  sourcesContent: ['const api_key = "synthetic-lab-api-key";'],
});

const VULNERABLE_USERS = JSON.stringify({
  users: [
    {
      id: 1,
      nik: '3201010101010001',
      email: 'synthetic.person@example.invalid',
      phone: '081234567890',
      password_hash: 'synthetic-not-a-real-hash',
      location: '-6.2088, 106.8456',
    },
  ],
});

const HARDENED_USERS_ERROR = JSON.stringify({ error: 'authentication required' });

function sensitiveFile(pathname: string): { body: Buffer; type: string } | null {
  if (pathname === '/.git/HEAD') return { body: Buffer.from('ref: refs/heads/main\n'), type: 'text/plain; charset=utf-8' };
  if (pathname === '/.env') return { body: Buffer.from('APP_ENV=local\nAPP_DEBUG=true\n'), type: 'text/plain; charset=utf-8' };
  if (pathname === '/.DS_Store') return { body: Buffer.from([0, 0, 0, 1, 0x42, 0x75, 0x64, 0x31]), type: 'application/octet-stream' };
  if (pathname === '/backup.sql') return { body: Buffer.from('-- synthetic dump\nCREATE TABLE users (id INT);\n'), type: 'text/plain; charset=utf-8' };
  if (pathname === '/config.json') return { body: Buffer.from('{"api_key":"synthetic-config-value"}'), type: 'application/json' };
  return null;
}

function pdfFixture(author: string, creator: string): Buffer {
  return Buffer.from(
    `%PDF-1.4\n/Author (${author})\n/Creator (${creator})\n/CreationDate (D:20260101000000Z)\n%%EOF\n`,
    'utf8',
  );
}

function html(body: string, title = 'Synthetic Lab'): string {
  return `<!doctype html>\n<html>\n<head><title>${title}</title></head>\n<body>\n${body}\n</body>\n</html>`;
}

export function createLabServer(options: LabOptions = {}): LabHandle {
  const vulnerable = options.vulnerable !== false;
  const tlsEnabled = options.tls === true;
  const port = options.port ?? 0;
  let apiHits = 0;
  let loginAttempts = 0;

  const reset = () => {
    apiHits = 0;
    loginAttempts = 0;
  };

  const baseHeaders = (origin: string | null, extra: Record<string, string> = {}): Record<string, string> => {
    const headers: Record<string, string> = {
      'Cache-Control': 'no-store',
      'X-Lab-Mode': vulnerable ? 'vulnerable' : 'hardened',
      ...extra,
    };
    if (vulnerable) {
      headers.Server = 'LabTarget/1.0';
      headers['X-Powered-By'] = 'LabStack 2.3';
      if (!headers['Set-Cookie']) headers['Set-Cookie'] = 'lab_session=synthetic-session-value; Path=/';
      if (origin) {
        headers['Access-Control-Allow-Origin'] = origin;
        headers['Access-Control-Allow-Credentials'] = 'true';
        headers.Vary = 'Origin';
      }
    } else {
      headers.Server = 'LabTarget';
      headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self'; frame-ancestors 'none'";
      headers['X-Frame-Options'] = 'DENY';
      headers['X-Content-Type-Options'] = 'nosniff';
      headers['Referrer-Policy'] = 'no-referrer';
      if (!headers['Set-Cookie']) {
        headers['Set-Cookie'] = `lab_session=synthetic-session-value;${tlsEnabled ? ' Secure;' : ''} HttpOnly; SameSite=Lax`;
      }
      if (tlsEnabled) headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
      if (origin === 'https://trusted.example') {
        headers['Access-Control-Allow-Origin'] = origin;
        headers['Access-Control-Allow-Credentials'] = 'true';
        headers.Vary = 'Origin';
      }
    }
    return headers;
  };

  const makeResponse = (request: Request, status: number, body: string | Buffer | null, contentType = 'text/plain; charset=utf-8', extra: Record<string, string> = {}) => {
    const headers = baseHeaders(request.headers.get('origin'), { 'Content-Type': contentType, ...extra });
    if (request.method === 'HEAD') return new Response(null, { status, headers });
    if (body === null) return new Response(null, { status, headers });
    return new Response(body as unknown as BodyInit, { status, headers });
  };

  const handleRequest = async (request: Request): Promise<Response> => {
    const url = new URL(request.url);
    const pathname = url.pathname;

    if (request.method === 'OPTIONS') {
      const allow = vulnerable ? 'GET, HEAD, POST, PUT, DELETE, OPTIONS' : 'GET, HEAD, OPTIONS';
      return makeResponse(request, 204, null, 'text/plain; charset=utf-8', { Allow: allow });
    }

    if (request.method === 'POST') {
      if (pathname !== '/api/login') {
        return makeResponse(request, 404, 'Not Found\n');
      }
      let username = '';
      let password = '';
      try {
        const parsed = JSON.parse(await request.text()) as { username?: unknown; password?: unknown };
        username = typeof parsed.username === 'string' ? parsed.username : '';
        password = typeof parsed.password === 'string' ? parsed.password : '';
      } catch {
        username = '';
        password = '';
      }
      if (username === SYNTHETIC_ACCOUNT_USERNAME && password === SYNTHETIC_ACCOUNT_PASSWORD) {
        if (vulnerable) {
          return makeResponse(request, 200, JSON.stringify({ ok: true, token: 'synthetic-token-value' }), 'application/json');
        }
        return makeResponse(request, 200, JSON.stringify({ ok: true }), 'application/json', {
          'Set-Cookie': `auth_session=synthetic-auth-session-value;${tlsEnabled ? ' Secure;' : ''} HttpOnly; SameSite=Lax`,
        });
      }
      loginAttempts += 1;
      if (vulnerable) {
        if (username.includes('nonexistent') || username === '') {
          return makeResponse(request, 404, JSON.stringify({ error: 'user not found' }), 'application/json');
        }
        return makeResponse(request, 401, JSON.stringify({ error: 'wrong password for existing account' }), 'application/json');
      }
      if (loginAttempts > 4) {
        return makeResponse(request, 429, JSON.stringify({ error: 'too many attempts' }), 'application/json', { 'Retry-After': '1' });
      }
      return makeResponse(request, 401, JSON.stringify({ error: 'invalid credentials' }), 'application/json');
    }

    if (request.method !== 'GET' && request.method !== 'HEAD') {
      return makeResponse(request, 405, 'Method Not Allowed\n', 'text/plain; charset=utf-8', { Allow: 'GET, HEAD, OPTIONS' });
    }

    // A2 / L5 legacy paths.
    const legacyAppPaths = ['/api/v1', '/api/v2', '/v1', '/old', '/beta', '/old/dashboard', '/v0'];
    if (pathname === '/legacy') {
      return makeResponse(request, 404, 'Not Found\n');
    }
    if (legacyAppPaths.includes(pathname)) {
      if (!vulnerable) return makeResponse(request, 404, 'Not Found\n');
      return makeResponse(request, 200, html(`<h1>Legacy endpoint ${pathname}</h1><p>Still online for old clients.</p>`), 'text/html; charset=utf-8');
    }

    // A3 sensitive files.
    if (['/.git/HEAD', '/.env', '/.DS_Store', '/backup.sql', '/config.json'].includes(pathname)) {
      if (!vulnerable) return makeResponse(request, 404, 'Not Found\n');
      const file = sensitiveFile(pathname);
      if (file) return makeResponse(request, 200, file.body, file.type);
      return makeResponse(request, 404, 'Not Found\n');
    }

    // HTML root, bundles, source maps, and the login fixture.
    if (pathname === '/login') {
      return makeResponse(request, 200, loginPage(), 'text/html; charset=utf-8');
    }
    if (pathname === '/login.js') {
      return makeResponse(request, 200, loginScript(vulnerable), 'text/javascript; charset=utf-8');
    }
    if (pathname === '/') {
      const body = vulnerable
        ? `<!doctype html>
<html>
<head><title>Lab A Vulnerable</title></head>
<body>
<!-- TODO: remove staging password before launch -->
<a href="/dashboard?token=synthetic-token-value">dashboard</a>
<div id="search-results"></div>
<p id="message-output"></p>
<a href="/login">login</a>
<script src="/app.js"></script>
<script src="https://cdn.example.invalid/legacy.js"></script>
<h1>Synthetic Lab A</h1>
<p>Internal staging copy on localhost.</p>
</body>
</html>`
        : html(
            '<h1>Synthetic Lab B</h1><div id="search-results"></div><p id="message-output"></p><a href="/login">login</a><script src="/app.js"></script><p>Hardened lab fixture.</p>',
            'Lab B Hardened',
          );
      return makeResponse(request, 200, body, 'text/html; charset=utf-8');
    }
    if (pathname === '/app.js') {
      const bundle = vulnerable ? `${VULNERABLE_BUNDLE}${VULNERABLE_APP_EXTRA}` : HARDENED_BUNDLE;
      return makeResponse(request, 200, bundle, 'text/javascript; charset=utf-8');
    }
    if (pathname === '/app.js.map') {
      if (!vulnerable) return makeResponse(request, 404, 'Not Found\n');
      return makeResponse(request, 200, PUBLIC_SOURCE_MAP, 'application/json');
    }

    // Robots and sitemap.
    if (pathname === '/robots.txt') {
      const body = vulnerable ? 'User-agent: *\nDisallow: /admin/\nDisallow: /internal/\n' : 'User-agent: *\nDisallow: /uploads/\n';
      return makeResponse(request, 200, body, 'text/plain; charset=utf-8');
    }
    if (pathname === '/sitemap.xml') {
      return makeResponse(
        request,
        200,
        '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"></urlset>\n',
        'application/xml; charset=utf-8',
      );
    }

    // Directory listings and documents (B5 and A5).
    if (pathname === '/uploads/' || pathname === '/uploads') {
      if (!vulnerable) return makeResponse(request, 404, 'Not Found\n');
      const listing = `<!doctype html>
<html>
<head><title>Index of /uploads/</title></head>
<body>
<h1>Index of /uploads/</h1>
<ul>
  <li><a href="/uploads/synthetic-report.pdf">synthetic-report.pdf</a></li>
  <li><a href="/uploads/synthetic-image.png">synthetic-image.png</a></li>
</ul>
</body>
</html>`;
      return makeResponse(request, 200, listing, 'text/html; charset=utf-8');
    }
    if (pathname === '/uploads/synthetic-report.pdf') {
      if (!vulnerable) return makeResponse(request, 404, 'Not Found\n');
      return makeResponse(request, 200, pdfFixture('Synthetic Lab Author', 'Synthetic Lab Generator'), 'application/pdf');
    }
    if (pathname === '/uploads/synthetic-image.png') {
      if (!vulnerable) return makeResponse(request, 404, 'Not Found\n');
      return makeResponse(request, 200, Buffer.from('Synthetic PNG placeholder'), 'image/png');
    }
    if (pathname === '/files/' || pathname === '/files') {
      if (vulnerable) return makeResponse(request, 404, 'Not Found\n');
      return makeResponse(
        request,
        200,
        '<!doctype html><html><body><h1>Public files</h1><a href="/files/public.pdf">public.pdf</a></body></html>',
        'text/html; charset=utf-8',
      );
    }
    if (pathname === '/files/public.pdf') {
      if (vulnerable) return makeResponse(request, 404, 'Not Found\n');
      return makeResponse(request, 200, pdfFixture('Public', 'Generic'), 'application/pdf');
    }
    if (pathname === '/backup/' || pathname === '/backup' || pathname === '/assets/' || pathname === '/assets') {
      return makeResponse(request, 404, 'Not Found\n');
    }

    // Error probes: B6, I1, I2, I3.
    if (['/error', '/api/error', '/__probe_tidak_ada__'].includes(pathname)) {
      if (!vulnerable) return makeResponse(request, 404, JSON.stringify({ error: 'Not Found' }), 'application/json');
      return makeResponse(request, 500, VULNERABLE_ERROR_BODY, 'text/plain; charset=utf-8');
    }

    // GraphQL.
    if (pathname === '/graphql') {
      if (vulnerable) {
        return makeResponse(request, 200, JSON.stringify({ data: { __schema: { types: [{ name: 'Query' }] } } }), 'application/json');
      }
      return makeResponse(request, 400, JSON.stringify({ errors: [{ message: 'introspection is disabled' }] }), 'application/json');
    }

    // API probes: G1, G2, G6.
    if (pathname === '/api') {
      apiHits += 1;
      if (vulnerable) {
        return makeResponse(request, 200, JSON.stringify({ status: 'ok', service: 'lab-api', version: 'v1' }), 'application/json');
      }
      if (apiHits > 3) {
        return makeResponse(request, 429, JSON.stringify({ error: 'rate limit exceeded' }), 'application/json', { 'Retry-After': '1' });
      }
      return makeResponse(request, 401, JSON.stringify({ error: 'authentication required' }), 'application/json');
    }
    if (pathname === '/api/users' || pathname === '/api/public/users') {
      if (vulnerable) return makeResponse(request, 200, VULNERABLE_USERS, 'application/json');
      return makeResponse(request, 401, HARDENED_USERS_ERROR, 'application/json');
    }

    return makeResponse(request, 404, JSON.stringify({ error: 'Not Found' }), 'application/json');
  };

  // Lab A over HTTPS negotiates TLS 1.2 with a non-forward-secrecy RSA key
  // exchange cipher so every HTTP check still runs and J1 has a weak but real
  // handshake to report. Lab B uses the default TLS 1.3 settings.
  const tlsMinVersion = options.tlsMinVersion ?? (tlsEnabled && vulnerable ? 771 : undefined);
  const tlsMaxVersion = options.tlsMaxVersion ?? (tlsEnabled && vulnerable ? 771 : undefined);
  const tlsCiphers = options.tlsCiphers ?? (tlsEnabled && vulnerable ? 'AES128-SHA' : undefined);
  const tlsConfig = tlsEnabled
    ? {
        key: Bun.file(options.keyPath ?? DEFAULT_KEY),
        cert: Bun.file(options.certPath ?? DEFAULT_CERT),
        ...(tlsMinVersion !== undefined ? { minVersion: tlsMinVersion } : {}),
        ...(tlsMaxVersion !== undefined ? { maxVersion: tlsMaxVersion } : {}),
        ...(tlsCiphers !== undefined ? { ciphers: tlsCiphers } : {}),
      }
    : undefined;

  const server = Bun.serve({
    hostname: '127.0.0.1',
    port,
    ...(tlsConfig ? { tls: tlsConfig } : {}),
    fetch: handleRequest,
  });

  const actualPort = server.port ?? port;
  return {
    server,
    port: actualPort,
    url: `${tlsEnabled ? 'https' : 'http'}://localhost:${actualPort}`,
    vulnerable,
    reset,
    stop: () => server.stop(true),
  };
}

if (import.meta.main) {
  const vulnerable = process.env.LAB_MODE !== 'hardened';
  const lab = createLabServer({
    port: Number(process.env.LAB_PORT || 3019),
    vulnerable,
  });
  console.log(`Synthetic lab (${vulnerable ? 'Lab A vulnerable' : 'Lab B hardened'}) listening on ${lab.url}`);
  console.log('All names, files, and values in this lab are fake.');
}
