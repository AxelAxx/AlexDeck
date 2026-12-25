# D02 · Sessions, tokens & federation

- **id:** `sessions-tokens` · **runs:** when the component issues, stores or validates sessions, cookies, JWT/self-contained tokens, refresh tokens, or acts as an OAuth 2.x/OIDC client, authorization server or resource server
- **standards:** ASVS 5.0 V7, V9, V10 · OWASP Top 10:2025 A07 · API Top 10:2023 API2 · CWE-384, CWE-613, CWE-614, CWE-1004, CWE-345, CWE-347, CWE-290, CWE-352, CWE-601 · RFC 9700, RFC 9068, RFC 9449, RFC 9207

## Scope
- Session lifecycle: ID generation, cookie attributes, fixation, idle/absolute timeout, logout and server-side invalidation.
- Self-contained tokens: JWT/JWS/JWE signing and verification, claims, key lookup, revocation.
- OAuth/OIDC: grant types, PKCE, `state`/`nonce`, redirect URIs, audience, issuer, refresh tokens, scopes, token passthrough.
- Credential verification at login → D01. Who may do what once identified → D03. CSRF on non-login forms, CORS, CSP → D06.
- Open redirects outside OAuth callbacks and SSRF in metadata/`jku` fetches → D08 (flag the token-side cause here, the fetch-side cause there).

## How to hunt
- Locate the session or token library and its configuration first (cookie options, JWT verify options, OAuth client config). Many findings are one wrong option.
- Trace the full lifecycle: issue (login/callback) → store (cookie/header/browser storage) → validate (every request) → refresh → revoke (logout, password change, role change).
- For each validation point, list exactly which claims and properties are checked. Anything the token carries but nobody checks (`aud`, `iss`, `exp`, scope) is a lead.
- Read the OAuth callback handler end to end: where `state` is created, where it is stored, how it is compared, whether it is deleted after use, and where the user is redirected afterwards.
- Look for second validators: a legacy middleware, a WebSocket handshake, a background worker or a sibling microservice that decodes the same token with weaker options.
- Check error paths: expired or malformed token, unknown `kid`, IdP down. A fallback to "decode without verify" or "allow" is a fail-open.
- Stop at the library boundary: assume a maintained library verifies correctly when called with correct options; audit the options.

## Checks
1. **Verify that** session IDs come from a CSPRNG with ≥64 bits of entropy (≥128 for custom schemes) and are opaque.
   *Look for:* custom IDs from `Math.random|uniqid|rand\(|mt_rand|time\(|Date.now|counter|uuid1|user_id`.
   *Ref:* CWE-330, CWE-6

2. **Verify that** the session ID is regenerated on login, logout and any privilege change.
   *Look for:* login handler setting `session.user|session['user_id']|HttpContext.Session.Set` without `regenerate|cycle_key|rotate|invalidate|changeSessionId|session.Clear`.
   *Ref:* CWE-384

3. **Verify that** session cookies are `Secure`, `HttpOnly`, `SameSite=Strict` or `Lax`, `Path=/`, use the `__Host-` prefix, and set no broad `Domain`. `SameSite=None` only with strong CSRF defence.
   *Look for:* `cookie\(|Set-Cookie|res.cookie\(|set_cookie\(|http.Cookie\{|CookieOptions|setcookie\(` missing these; `httpOnly: false|secure: false|SESSION_COOKIE_SECURE = False|domain: '\.'`.
   *Ref:* CWE-614, CWE-1004, CWE-1275

4. **Verify that** idle and absolute timeouts are enforced server-side (idle 15-30 min for low risk, 2-5 min for high value; absolute 4-8 h typical) and that logout destroys server-side state.
   *Look for:* `maxAge` only on the cookie; logout that clears the cookie but not the store; no `expires_at` check in the session lookup.
   *Ref:* CWE-613

5. **Verify that** browser code does not keep session or bearer tokens in `localStorage`, `sessionStorage` or IndexedDB.
   *Look for:* `localStorage.setItem\(.*(token|jwt|auth|session)|sessionStorage.setItem\(.*token`.
   *Ref:* CWE-922

6. **Verify that** JWT verification hard-codes the accepted algorithm(s), rejects `none`, and never lets the token header pick the key type (HMAC verified with an RSA/EC public key).
   *Look for:* `jwt.decode\(` without verify (Node `jsonwebtoken.decode`, PyJWT `options={"verify_signature": False}`, `verify=False`); `algorithms=None`; missing `algorithms=[...]`; jose `parseUnverified|ParseUnverified`; Java `Jwts.parser\(\).parse\(` (unsigned accepted); `alg` read from header to choose key.
   *Ref:* CWE-347, CWE-327

7. **Verify that** `iss` (exact match), `aud` (contains this service), `exp` and `nbf` are validated, with small clock skew.
   *Look for:* PyJWT without `audience=`/`issuer=`; `ignoreExpiration: true`; `ValidateAudience = false|ValidateIssuer = false|ValidateLifetime = false` (.NET); Go `jwt.WithoutClaimsValidation`.
   *Ref:* CWE-345, CWE-613

8. **Verify that** HMAC JWT secrets are ≥256 bits of random data, not passwords, not shared across issuers, and not hard-coded.
   *Look for:* `secret\s*[:=]\s*["'](secret|changeme|jwtsecret|.{1,31})["']`; `process.env.JWT_SECRET \|\| "`.
   *Ref:* CWE-321, CWE-798

9. **Verify that** `kid`, `jku`, `x5u` and `jwk` headers cannot point key lookup at attacker-controlled data (path or SQL in `kid`, remote URL in `jku`, embedded `jwk` trusted).
   *Look for:* `header.kid` concatenated into a path or query; fetching `jku` without an allowlist; libraries configured to trust embedded keys.
   *Ref:* CWE-347, CWE-918

10. **Verify that** JWS payloads carry no secrets or sensitive personal data (they are only encoded), and that revocation exists where logout or compromise must take effect early (short `exp` plus `jti`+`iss` denylist, status list, or opaque tokens).
    *Look for:* claims like `password|ssn|email|address|role_secret`; long `expiresIn` (days) with no denylist.
    *Ref:* CWE-312, CWE-613

11. **Verify that** OAuth clients use authorization code with PKCE `S256` for every client type, and that implicit and password (ROPC) grants are absent. An authorization server rejects a `code_verifier` when no challenge was sent.
    *Look for:* `response_type=token|grant_type=password|code_challenge_method=plain|usePKCE: false`.
    *Ref:* RFC 9700, CWE-287

12. **Verify that** `state` is random, single-use, bound to the user agent (session or signed `__Host-` cookie), compared on callback and then deleted; OIDC `nonce` is checked in the ID token.
    *Look for:* static or missing `state`; callback that ignores `state`; `state` reused across logins; ID token accepted without `nonce` check.
    *Ref:* CWE-352, CWE-345

13. **Verify that** redirect URIs are registered and matched exactly (no prefix, regex or wildcard match), loopback `http` only for native apps, and the post-login redirect is allowlisted or relative.
    *Look for:* `startsWith\(redirect_uri|redirect_uri.includes|re.match\(.*redirect`; `next|returnTo|redirect` passed to `redirect(` after callback.
    *Ref:* CWE-601

14. **Verify that** resource servers accept only tokens whose audience is themselves and never forward a client's token to a downstream API (token passthrough).
    *Look for:* incoming `Authorization` header copied into outbound requests; introspection result used without `aud` check.
    *Ref:* RFC 9068, CWE-441

15. **Verify that** clients talking to more than one authorization server validate `iss` in the authorization response or token (mix-up defence).
    *Look for:* multiple IdP configs sharing one callback without `iss` check.
    *Ref:* RFC 9207

16. **Verify that** refresh tokens are rotated with reuse detection or sender-constrained (DPoP RFC 9449, mTLS), stored encrypted at rest, and revoked on logout and password change.
    *Look for:* refresh endpoint returning the same token; refresh tokens in plaintext DB columns, files or browser storage.
    *Ref:* CWE-613, CWE-312

17. **Verify that** requested scopes are minimal, that authorization decisions do not rest on scope claims alone, and that tokens carrying more scopes than expected are rejected where least privilege is a requirement.
    *Look for:* `scope: "*"|admin|offline_access` requested by default; scope string never inspected after token exchange.
    *Ref:* CWE-250, CWE-863

## Not a finding here
- Library defaults that are already secure and not overridden (for example a framework that sets `HttpOnly` and `SameSite=Lax` by default); confirm the version, then move on.
- `SameSite=None` on a cookie that is not an auth cookie (preferences, analytics) when no auth decision reads it.
- `jwt.decode` without verification used only to read `kid` before a verified decode in the same flow.
- Tokens kept in memory in an SPA (not persisted) or in a native app's OS keystore.
- Missing `__Host-` prefix when the cookie is otherwise `Secure`, host-only and `Path=/`: hardening note.
- Long-lived tokens for a single-user local tool when the threat model accepts it and the token is stored encrypted.
- Session fixation in frameworks that rotate the ID automatically on login (verify the version does).

## Severity anchors
- **Critical:** unauthenticated network actor forges tokens for any user or admin (`alg: none` accepted, signature not verified, guessable HMAC secret, `kid` injection), I4/E3.
- **High:** remote actor takes over one account via OAuth flaws (missing or unchecked `state` with login CSRF to account linking, wildcard redirect URI leaking codes, token passthrough to a privileged API), I3/E3; or tokens accepted across services because `aud` is unchecked.
- **Medium:** session not regenerated on login (needs planted cookie), tokens in `localStorage` combined with a plausible XSS sink, refresh tokens never rotated nor revoked, I3/E2.
- **Low:** missing idle timeout, logout only client-side on a low-risk app, `Secure` missing on a localhost-only HTTP service.
- **Info:** DPoP/mTLS absence, `private_key_jwt` not used, `__Host-` prefix missing on an otherwise hardened cookie.
