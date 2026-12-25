# Live probes (optional)

Reading code misses what only shows at runtime: real headers, cookie flags, CSP violations, Host/Origin handling, body limits, traversal on the static server. Probes close that gap, but they execute the project's code, so they only run when the user said yes at kickoff.

## Rules

- **Local only.** A dev server or a harness bound to `127.0.0.1` on a free port, started from the audited commit. Never production, staging or any host the user did not name for this purpose.
- **No real secrets or data.** Use a temporary data directory, fake keys generated for the run, seed or fixture data, and stubbed external services. If the app can only start with real credentials, do not start it: write a harness around the real request handler instead, or skip probes and say so.
- **No outbound network** from the app under test except to local fakes.
- **Nothing installed.** Use the project's existing dev server, test runner, `curl`/`Invoke-WebRequest` against localhost, and a browser the session already has (built-in browser pane or headless system browser) for CSP.
- **Stop the server** and delete the temporary data directory at the end.
- Every probe goes into the record: command, expected, observed.

## Typical probe set (web services)

| Probe | Expect |
| --- | --- |
| Request without auth to every protected route | 401/403/redirect, never data |
| Tampered or expired session token/cookie | rejected |
| Foreign `Host` header, empty Host, IP literal | rejected (DNS-rebinding guard) for local services |
| State-changing request with no `Origin` / foreign `Origin` | rejected |
| Response headers on HTML and API routes | CSP without `unsafe-*` where feasible, `nosniff`, referrer policy, frame protection, HSTS if public, cookies `HttpOnly; Secure; SameSite` |
| Oversized body, chunked oversized body, zip/decompression bomb on upload routes | 413 or bounded rejection, no hang |
| Path traversal on static/file routes (`..`, `%2e%2e`, `%5c`, absolute paths, `.git/`, `.env`) | 404/400 |
| Hostile strings from third-party data rendered in the UI (`<img onerror>`, `<script>`) | rendered as text; 0 CSP violations |
| Error path (force a 500) | generic message, no stack trace or internals |
| Source maps and debug endpoints | absent in the production build |

Other systems: for a CLI, run commands with hostile arguments and environment against a temp dir; for an MCP server, call each tool with hostile inputs from a local client; for a desktop app, check IPC handlers and the loaded URL policy.

## Dynamic confirmation of a single finding

If a critical or high finding is disputed, a verifier may write one minimal test with the project's runner in a scratch git worktree at the audited commit, run it, attach command and output, and delete the worktree. That upgrades the finding to `verification_level: executed`. Same rules: no network, no real secrets, nothing installed.
