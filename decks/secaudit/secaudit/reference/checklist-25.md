# The 25-point checklist ("obvious things")

A literal, boring pass so simple misses do not slip between dimensions. It comes from a popular "Claude, I don't want my app hacked" prompt and was used in earlier audits as a final cross-check. Adapt each point to the system: a local-only CLI has no cookies, a library has no admin routes. The record gives every point a status: **Checked** (with evidence), **Finding #n**, **Not applicable** (with the reason), or **Not verified** (the check needs a tool, data or environment that was not available, such as point 21 with no dependency scanner output). "Base exists" is not "checked": say what you verified.

| # | Point | What to verify | Dimension |
| --- | --- | --- | --- |
| 1 | Strong authentication | Every non-public route/command requires an authenticated principal; MFA or equivalent where accounts exist; no default or hard-coded credentials | D01 |
| 2 | API keys out of the client | No secret reaches the browser bundle, mobile app, logs, error pages, URLs or agent tools; server-side only | D10, D06 |
| 3 | Protected database | No exposed DB ports or public connection strings; least-privilege DB user; encryption at rest for sensitive fields where the threat model needs it | D13, D11 |
| 4 | HTTPS enforced | TLS for every outbound and public inbound connection; HSTS on public sites; certificate verification never disabled | D13, D08 |
| 5 | Hashed passwords | argon2id/scrypt/bcrypt with sane parameters; secrets compared in constant time; no reversible storage | D01, D10 |
| 6 | Server-side validation | Every boundary validates type, size, format and allow-lists on the server; client checks are UX only | D05 |
| 7 | XSS protection | Context-aware output encoding; no raw HTML sinks with untrusted data; CSP as a second layer | D04, D06 |
| 8 | Watch for unusual activity | Security-relevant events (failed logins, permission denials, admin actions) are logged without secrets or personal data, and someone can see them | D12 |
| 9 | Locked-down admin routes | Admin, debug and ops endpoints require the right role and are not reachable by default | D03, D13 |
| 10 | Parameterised queries | No string-built SQL/NoSQL/LDAP/shell; ORM raw escapes reviewed | D04 |
| 11 | Environment variables | Secrets come from env or a secret store, read in one validated config place; `.env` files are gitignored and never committed | D10, D13 |
| 12 | Rate limiting | Login, password reset, expensive and paid-API endpoints are throttled where the threat model needs it | D05, D07 |
| 13 | Restricted CORS | Explicit origin allow-list; no reflected origin with credentials; no `*` on authenticated APIs | D06, D07 |
| 14 | Security headers | CSP, `X-Content-Type-Options`, `Referrer-Policy`, frame protection, HSTS (public), sensible `Permissions-Policy` | D06, D13 |
| 15 | Secure cookies | `HttpOnly`, `Secure`, `SameSite`, scoped path/domain, bounded lifetime, rotation on login | D02 |
| 16 | CSRF protection | State-changing requests need a token, `SameSite` plus Origin checks, or non-cookie auth | D06, D02 |
| 17 | Expiring links | Reset/invite/magic links and OAuth `state` are single-use, short-lived and bound to the user | D02 |
| 18 | File limits | Size, type (by content, not name), count and decompression limits on uploads and on fetched bodies | D09, D05 |
| 19 | Prices on the server | Prices, quantities, discounts, balances and entitlements are computed and checked server-side | D05 |
| 20 | No debug mode | Debug/dev modes off in production builds; no stack traces or internals to clients | D12, D13 |
| 21 | Dependencies up to date | No known-vulnerable dependency reachable from the code (scanner output, offline) | D14 |
| 22 | Unused packages removed | Every dependency is used; dev tools not shipped in production | D14 |
| 23 | Exposed files | No source maps, `.git`, backups, `.env` or directory listings served; path traversal blocked | D09, D13 |
| 24 | Secrets in git | Tree and history are clean (secret scanner, redacted); committed secrets are treated as compromised | D10 |
| 25 | Key revocation | There is a written, tested way to revoke and rotate every credential the system holds | D10 |

## What the list does not cover (always add when present)

- LLM, agents, MCP and prompt injection (D15), including agent/editor config in the repo (`.claude/`, `.mcp.json`, `.vscode/`).
- Supply chain beyond versions: install scripts, CI/CD workflows, pinned actions, release cooldowns (D14).
- Authorisation between users or tenants (IDOR) beyond admin routes (D03).
- SSRF and outbound trust (D08), deserialisation and parsers (D09), privacy and retention (D11).
- Backups and restore, local services on loopback, desktop/mobile specifics (D13).
