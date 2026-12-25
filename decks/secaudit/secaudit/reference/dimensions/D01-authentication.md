# D01 · Authentication

- **id:** `authentication` · **runs:** when the component has any login, identity, credential, API-key or service-to-service authentication code (including local admin ports and desktop IPC)
- **standards:** ASVS 5.0 V6 · OWASP Top 10:2025 A07 · API Top 10:2023 API2 · CWE-287, CWE-306, CWE-307, CWE-521, CWE-640, CWE-798, CWE-916, CWE-1390 · NIST SP 800-63B Rev. 4

## Scope
- Proving who the caller is: login, registration, password storage and policy, MFA, account recovery, re-authentication, API keys, service credentials, "remember me".
- Missing authentication on a sensitive function (CWE-306) belongs here; missing *authorization* for an authenticated caller belongs to D03.
- Session cookies, JWT, OAuth/OIDC flows and logout → D02. Login-form CSRF and security headers → D06.
- Hard-coded credentials used to authenticate *into* this component belong here; generic secret storage, key management and secret scanning → D10.
- Password-reset emails built from request data: token logic here, header/template injection → D04.

## How to hunt
- Start from the threat model: list every entry point and its declared `authn`. Any entry point reachable by an untrusted actor with `authn: none` that touches an asset is a lead.
- Find the auth mechanism once (middleware, decorator, filter, guard, interceptor) and learn how routes opt in or out. Then enumerate routes and diff "registered" against "protected"; order of registration matters (routes added before the auth middleware are public).
- For each credential flow (login, register, reset, MFA, key check), trace from request parsing to the decision. Check the decision at the last trusted point, not at the UI.
- Walk sad paths: wrong password, unknown user, expired token, lockout, MFA failure, exception inside the verifier. A catch that returns success or calls `next()` is a fail-open.
- Follow sibling paths: legacy `/v1` login, mobile/API login, SSO fallback, admin CLI, health/debug routes, WebSocket connect, local HTTP servers.
- Compare stored parameters (hash algorithm, cost, token lifetime) against the values in the checks below.
- Stop tracing at depth 4 calls past the entry point unless the path is still inside auth code; note unreached paths in your coverage account.

## Checks
1. **Verify that** every route, command, consumer or IPC handler that reads or changes non-public data requires authentication, with deny-by-default registration.
   *Look for:* `permitAll|AllowAnonymous|@PermitAll|skipAuth|public: true|auth: false|security: \[\]`; Express/Hono/Fastify routes mounted before `app.use(auth)`; Flask/FastAPI routes without `Depends(`/`@login_required`; Go `mux.Handle` outside the protected subrouter; Rails `skip_before_action :authenticate`; Laravel routes outside `middleware('auth')`.
   *Ref:* CWE-306, ASVS 6.1

2. **Verify that** passwords are hashed with argon2id, scrypt, bcrypt (legacy) or PBKDF2, never with a fast hash or reversible encryption.
   *Look for:* `md5\(|sha1\(|sha256\(.*pass|hashlib\.(md5|sha1|sha256)|MessageDigest\.getInstance|createHash\(['"](md5|sha)|crypto/sha256.*password|hash\('sha|Digest::SHA|base64.*password`.
   *Ref:* CWE-916, CWE-328

3. **Verify that** hash parameters meet current minimums: argon2id m=19456 KiB t=2 p=1 (or m=47104/t=1, m=12288/t=3, m=9216/t=4, m=7168/t=5, all p=1); scrypt N=2^17 r=8 p=1; bcrypt cost ≥10; PBKDF2-HMAC-SHA256 ≥600,000 iterations (SHA512 ≥220,000). Algorithm and parameters are stored with the hash (PHC string) and rehashed on login when they change.
   *Look for:* `memoryCost|timeCost|parallelism|N=|rounds=|iterations|saltRounds|BCrypt.gensalt\(|cost` with values below these; hashes stored without params.
   *Ref:* CWE-916

4. **Verify that** password checks use the library's `verify` function (constant time), never `==` on hashes or plaintext.
   *Look for:* `===|==|\.equals\(|strcmp\(|bytes.Equal\(` between a stored hash and a computed value; `if user.password == request`.
   *Ref:* CWE-208

5. **Verify that** password policy follows 800-63B-4: minimum 15 characters for single-factor (8 if always combined with MFA), at least 64 allowed, no composition rules, no forced periodic rotation, a breached/common-password blocklist, paste allowed. bcrypt input over 72 bytes is rejected or pre-hashed, not silently truncated.
   *Look for:* regexes forcing upper/lower/digit/symbol; `minLength: [4-7]`; `maxlength="(8|12|16|20)"`; `passwordExpiry|mustChangeEvery`; bcrypt without length handling.
   *Ref:* CWE-521

6. **Verify that** failed logins are throttled per account and per source (backoff, lockout or rate limit), and that MFA/OTP and recovery endpoints are throttled too.
   *Look for:* login, `verify-otp`, `reset` handlers with no limiter (`express-rate-limit`, `slowapi`, `django-axes`, `Rack::Attack`, `RateLimiter`, `bucket4j`) and no failure counter.
   *Ref:* CWE-307

7. **Verify that** login, registration and recovery do not reveal whether an account exists, through messages, status codes or timing (unknown users still pay a hash cost).
   *Look for:* distinct `"user not found"|"invalid password"|"email already registered"|"no account"`; early `return` before hashing when the user is missing.
   *Ref:* CWE-204

8. **Verify that** password-reset and email-verification tokens are ≥128 bits from a CSPRNG, single-use, short-lived (minutes to an hour), bound to one account, stored hashed, and invalidated on use and on password change.
   *Look for:* tokens from `Math.random|rand\(|mt_rand|uuid1|uuid.v1|time\(\)|Date.now|random.random|java.util.Random`; no `used_at`/delete after use; token compared with `==`.
   *Ref:* CWE-640, CWE-330

9. **Verify that** reset and verification links are built from configured base URLs, never from the request `Host`/`X-Forwarded-Host` header.
   *Look for:* `req.headers.host|request.get_host\(\)|request.host_url|HttpContext.Request.Host|\$_SERVER\['HTTP_HOST'\]|request.base_url` in mailer code.
   *Ref:* CWE-640

10. **Verify that** MFA cannot be skipped: the post-password state is a distinct "pending MFA" state, later endpoints refuse it, OTPs are single-use and rate-limited, recovery codes are hashed and single-use.
    *Look for:* session flag `authenticated = true` set before the OTP step; OTP verify without replay tracking; recovery codes stored in plaintext.
    *Ref:* CWE-287, CWE-308

11. **Verify that** no hard-coded credentials, default accounts or backdoor passwords exist in code, seeds that run in production, or config defaults.
    *Look for:* `password\s*=\s*["'][^"']+["']|admin:admin|root:root|DEFAULT_PASSWORD|MASTER_PASSWORD|if \(password == "|debug_login|bypass`.
    *Ref:* CWE-798, CWE-1392

12. **Verify that** changing email, password, MFA settings, recovery contacts or payout details requires re-authentication (current password or fresh MFA) and notifies the old address.
    *Look for:* `change-email|update-password|disable-2fa` handlers that only check the session.
    *Ref:* ASVS 6.x re-authentication

13. **Verify that** API keys and service credentials are compared in constant time, stored hashed, scoped, rotatable, and never accepted in URLs.
    *Look for:* `?api_key=|?token=|?access_token=|req.query.key|request.args.get\('token'`; `apiKey === stored`; keys stored in plaintext columns.
    *Ref:* CWE-598, CWE-208

14. **Verify that** long-lived "remember me" credentials are separate from the session, random, hashed at rest, revocable, and rotated on use.
    *Look for:* remember cookie containing user id or password hash; no server-side record to revoke.
    *Ref:* CWE-539

15. **Verify that** local-only services (localhost admin ports, dev servers, desktop IPC, local HTTP MCP or helper daemons) still authenticate callers with a token, not by "only reachable from 127.0.0.1".
    *Look for:* `listen\(.*127.0.0.1|localhost` servers with no auth middleware; named pipes/Unix sockets with world access.
    *Ref:* CWE-306, CWE-1327

16. **Verify that** authentication fails closed: exceptions or missing configuration in the verifier deny access.
    *Look for:* `catch.*\{\s*(return true|next\(\))|except.*:\s*(pass|return True)|rescue => e; true|if err != nil \{ return nil \}` in auth code; `if (!AUTH_SECRET) skip`.
    *Ref:* CWE-636

## Not a finding here
- Public-by-design routes (landing, health returning only `ok`, static assets, login itself) without authentication.
- Fast hashes used for non-password purposes (cache keys, ETags, file fingerprints, HMAC with a random key).
- Missing throttling when the component is single-user, local-only and the threat model excludes brute force; record as hardening instead.
- Hard-coded credentials in test fixtures, example configs clearly marked as such, or mocks never loaded in production builds.
- Composition rules or short minimums in a third-party IdP the component only delegates to (report against config only if the repo sets them).
- bcrypt at cost ≥10 in legacy code that already rehashes on login: hardening note, not a finding.
- Missing authorization for a properly authenticated caller → D03, not here.

## Severity anchors
- **Critical:** unauthenticated network actor reaches an admin or all-data function (missing auth, auth bypass, default credentials on internet-facing component), I4/E3.
- **High:** unauthenticated actor takes over any single account (predictable reset token, reset link via Host header, MFA skip, unthrottled OTP), I3/E3; or plaintext/fast-hash passwords in a store reachable after any compromise.
- **Medium:** user enumeration plus no throttling on an internet-facing login; API keys in URLs logged by proxies; re-authentication missing on email change (needs a stolen session), I3/E2.
- **Low:** weak but salted slow hash below current parameters; enumeration on a local or invite-only app; password policy deviations without a breached-password check.
- **Info:** L3-only items (pepper, phishing-resistant MFA preference) with no concrete exploit path.
