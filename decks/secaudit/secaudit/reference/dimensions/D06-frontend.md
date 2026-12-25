# D06 · Browser & frontend hardening

- **id:** `frontend` · **runs:** when the component serves HTML or a browser UI (SPA, server-rendered pages, embedded webviews, local dashboards) or exposes a cookie-authenticated API called from browsers
- **standards:** ASVS 5.0 V3 · OWASP Top 10:2025 A02, A05 · API Top 10:2023 API8 · CWE-352, CWE-1021, CWE-942, CWE-346, CWE-1004, CWE-614, CWE-1275, CWE-829, CWE-359, CWE-1385

## Scope
- CSRF, CORS, Content Security Policy, clickjacking, baseline security headers, `postMessage`, Subresource Integrity, reverse tabnabbing, cross-site WebSocket hijacking, DNS rebinding of local servers.
- Client-side storage of secrets or personal data, secrets shipped in bundles or source maps.
- XSS sinks themselves → D04 (CSP is recorded here as the compensating control). Session cookie attributes → D02 (cross-reference only).
- Client-side route guards as authorization → D03. Desktop shell settings (Electron `nodeIntegration`, `contextIsolation`) → D13.

## How to hunt
- Identify how the browser authenticates to the backend: cookies (CSRF-relevant), bearer tokens in memory (CSRF mostly irrelevant, storage relevant), or both.
- Find where headers are set: framework middleware (helmet, Django `SecurityMiddleware`, Spring Security headers, `NWebsec`, `secure_headers` gem), reverse-proxy config (nginx, Caddy, IIS `web.config`), CDN config, or `<meta http-equiv>`. A header set in one layer and overridden in another is common.
- List every state-changing route reachable with cookies and confirm the CSRF control; then list exemptions and their reasons.
- Read the CORS config literally: what origins, which credentials setting, how the allowlist is matched (exact, regex, suffix, reflected).
- Grep the frontend bundle sources for storage, `postMessage`, `window.open`, third-party script tags and env-var prefixes that inline values at build time.
- For local or intranet servers, check Host and Origin allowlists (DNS rebinding) and whether the server is reachable from any web page via `fetch` to `127.0.0.1`.
- Check served responses only through source and config; do not fetch live sites.

## Checks
1. **Verify that** every state-changing, cookie-authenticated request is protected against CSRF by a framework synchronizer token, a signed (HMAC, session-bound) double-submit cookie, or a Fetch Metadata check rejecting cross-site unsafe methods with an `Origin` fallback; `SameSite` is defence in depth only.
   *Look for:* `csrf_exempt|@csrf_exempt|csrf: false|csrf\(\).disable\(\)|ignoringRequestMatchers|ignoringAntMatchers|VerifyCsrfToken.*\$except|skip_forgery_protection|protect_from_forgery.*except|IgnoreAntiforgeryToken|ValidateAntiForgeryToken` missing on POST actions; Express/Hono/Fastify apps with cookie sessions and no CSRF middleware.
   *Ref:* CWE-352

2. **Verify that** no GET, HEAD or OPTIONS handler changes state.
   *Look for:* `app.get\(.*(delete|remove|update|logout|transfer|approve|toggle)|@GetMapping\(.*(delete|update)|methods=\['GET'\].*(delete|update)|Route::get\(.*(delete|destroy)`.
   *Ref:* CWE-352, CWE-650

3. **Verify that** login and logout are CSRF-protected, that a missing or `null` `Origin` is not treated as same-origin, and that double-submit tokens are signed and bound to the session (not a naive cookie echo).
   *Look for:* `if (!origin) return next\(\)|origin === undefined|Origin: null` allowed; double-submit compare of cookie vs header with no HMAC.
   *Ref:* CWE-352, CWE-346

4. **Verify that** CORS allows only an explicit allowlist with exact matching, never reflects arbitrary `Origin` with `Access-Control-Allow-Credentials: true`, never allows `null`, and anchors any regex.
   *Look for:* `Access-Control-Allow-Origin.*req.headers.origin|origin: true|origin: \(o, cb\) => cb\(null, true\)|allow_origins=\["\*"\].*allow_credentials=True|AllowAnyOrigin\(\).*AllowCredentials|CORS_ORIGIN_ALLOW_ALL = True|endsWith\(".example.com"\)|origin.includes\(|AllowedOriginPatterns\("\*"\)`.
   *Ref:* CWE-942, CWE-346

5. **Verify that** HTML responses carry a CSP with nonce- or hash-based `script-src` (optionally `'strict-dynamic'`), no `'unsafe-inline'` or `'unsafe-eval'` for scripts, `object-src 'none'`, `base-uri 'none'` or `'self'`, and `frame-ancestors` set.
   *Look for:* no CSP at all; `'unsafe-inline'|'unsafe-eval'|script-src \*|script-src.*data:|script-src.*https:`; CSP only as `Report-Only`; helmet `contentSecurityPolicy: false`.
   *Ref:* CWE-1021, CWE-79

6. **Verify that** framing is denied unless explicitly needed (`frame-ancestors 'none'` or a specific list; `X-Frame-Options: DENY` for old browsers).
   *Look for:* missing both; `frameguard: false`; `X-Frame-Options: ALLOWALL`; `frame-ancestors \*`.
   *Ref:* CWE-1021

7. **Verify that** baseline headers are set on HTML and sensitive responses: `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin` (or stricter), HSTS `max-age=63072000; includeSubDomains` on HTTPS (preload only deliberately), `Content-Type` with charset, COOP `same-origin`, CORP `same-site`, a `Permissions-Policy` disabling unused features (`geolocation=(), camera=(), microphone=()`), `Cache-Control: no-store` on authenticated or personal responses; `X-XSS-Protection` absent or `0`; `Server` and `X-Powered-By` removed.
   *Look for:* `app.disable\('x-powered-by'\)` missing; `X-XSS-Protection: 1; mode=block`; `server_tokens on`; no cache headers on `/api/me`-style routes.
   *Ref:* CWE-693, CWE-524

8. **Verify that** `message` event listeners check `event.origin` against an exact allowlist and validate `event.data`, and that `postMessage` never targets `"*"` with sensitive data.
   *Look for:* `addEventListener\(['"]message['"]` without `origin` check; `\.origin.indexOf\(|origin.includes\(`; `postMessage\(.*,\s*['"]\*['"]\)`.
   *Ref:* CWE-346, CWE-345

9. **Verify that** third-party scripts and styles loaded from CDNs use Subresource Integrity with `crossorigin`, or are self-hosted, and that their number is minimal.
   *Look for:* `<script src="https?://` or `<link rel="stylesheet" href="https?://` without `integrity=`; tag managers injecting arbitrary scripts on authenticated pages.
   *Ref:* CWE-829, CWE-353

10. **Verify that** tokens, credentials and personal data are not persisted in `localStorage`, `sessionStorage`, IndexedDB, service-worker caches, or URL query strings and fragments (leak through history, logs and `Referer`).
    *Look for:* `localStorage.setItem\(|sessionStorage.setItem\(|indexedDB.open|caches.open` with `token|jwt|email|ssn|iban|password`; `?token=|#access_token=` in links or redirects.
    *Ref:* CWE-922, CWE-598, CWE-359

11. **Verify that** links and windows opened to untrusted URLs use `rel="noopener noreferrer"` or `noopener` in `window.open` features.
    *Look for:* `target="_blank"` without `rel=`; `window.open\(url\)` with user URLs and no `noopener`.
    *Ref:* CWE-1022

12. **Verify that** frontend bundles and shipped source maps contain no secrets, internal URLs with credentials, or debug backdoors.
    *Look for:* `VITE_|NEXT_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|PUBLIC_|EXPO_PUBLIC_` env vars holding keys or secrets; `sourcemap: true` or `productionBrowserSourceMaps: true` in production builds; `.map` files in `dist/` served publicly.
    *Ref:* CWE-540, CWE-615

13. **Verify that** local and intranet HTTP servers validate the `Host` header (and `Origin` for state-changing calls) against an allowlist to resist DNS rebinding.
    *Look for:* servers on `127.0.0.1|localhost` with no `Host` check; `allowedHosts: 'all'|disableHostCheck: true` in dev-server configs used beyond development.
    *Ref:* CWE-350, CWE-346

14. **Verify that** WebSocket handshakes check `Origin` against an allowlist and authenticate the connection (cookie-authenticated sockets are vulnerable to cross-site WebSocket hijacking).
    *Look for:* `new WebSocketServer\(|ws.on\('connection'|socket.io\(.*cors.*origin: "\*"|websocket.Upgrader\{CheckOrigin: func.*return true|@ServerEndpoint` without origin validation.
    *Ref:* CWE-1385

15. **Verify that** the client does not rely on hidden UI or route guards for protection and that server responses do not leak data the UI simply chooses not to display.
    *Look for:* admin screens hidden by `v-if|ngIf|&&` while the API returns full data; feature flags evaluated only client-side for paid features.
    *Ref:* CWE-602

16. **Verify that** cookies used by the frontend for anything security-relevant (CSRF secret, remember-device flag, device binding) are `Secure`, scoped host-only, and not readable by script unless the design requires it (double-submit tokens).
    *Look for:* `document.cookie\s*=` writing auth-relevant values; `Domain=\.` on CSRF cookies.
    *Ref:* CWE-614, CWE-1004

## Not a finding here
- Missing CSRF protection on APIs authenticated only by bearer tokens in an `Authorization` header (no ambient credentials), unless cookies are also accepted.
- `Access-Control-Allow-Origin: *` on public, unauthenticated, non-credentialed resources (fonts, public JSON).
- Missing CSP, framing or browser headers on pure JSON APIs never rendered as HTML (hardening at most).
- `X-Frame-Options` absent when `frame-ancestors` is set.
- Inline scripts allowed through nonces or hashes.
- HSTS absence on a localhost-only HTTP service.
- `target="_blank"` to the application's own pages or fixed trusted domains.
- Public analytics or map keys designed to be shipped in the browser (restricted by referrer at the provider).

## Severity anchors
- **Critical:** any web page a logged-in admin visits triggers a full-compromise action (CSRF on user/role creation or remote config that yields code execution) on an internet-facing, multi-tenant app, I4/E2 raised one band for exposure.
- **High:** any website the victim visits performs a sensitive state change or reads personal data cross-origin (CSRF on password/email change or money movement; CORS reflecting `Origin` with credentials on an API returning personal data), I4/E2 or I3/E3.
- **High:** a local dashboard or daemon reachable by DNS rebinding or cross-site requests from any page with no token, exposing personal or financial data (local-only adjustment: treat as E2, impact decides).
- **Medium:** CSRF on moderate-impact actions; tokens in `localStorage` with a plausible XSS sink; missing `event.origin` check where the handler performs privileged actions; secrets in a bundle that grant limited third-party access, I2/E3 or I3/E2.
- **Low:** clickjacking on pages without one-click sensitive actions; missing SRI on a pinned major CDN; missing `nosniff`, `Referrer-Policy` or `Permissions-Policy` on HTML pages.
- **Info:** `X-Powered-By` or `Server` banners, `X-XSS-Protection: 1`, HSTS preload absent, COOP/CORP absent with no cross-origin isolation need.
