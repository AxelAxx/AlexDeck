# D12 · Logging, error handling & exceptional conditions

- **id:** `logging-errors` · **runs:** always
- **standards:** ASVS 5.0 V16 · OWASP Top 10:2025 A09, A10 · CWE-209, CWE-210, CWE-532, CWE-117, CWE-223, CWE-778, CWE-754, CWE-755, CWE-390, CWE-391, CWE-396, CWE-397, CWE-636, CWE-703, CWE-252, CWE-460, CWE-404, CWE-476 (managed languages)

## Scope
- Security event logging and alerting coverage; log integrity, protection and retention; log content hygiene (the sink for secrets and personal data); log forging (CWE-117 is reported here).
- Error messages returned to callers; fail-safe defaults; exception handling; global handlers; resource cleanup; partial failure, retries and timeouts.
- Not here: whether a field counts as personal data (D11) or as a secret (D10); debug-mode configuration and exposed debug endpoints (D13); log lines that feed another interpreter, such as an HTML log viewer (D04); NULL dereference in native code (D16).

## How to hunt
- Map error flows: find global handlers and what they return. Node `app.use((err, req, res, next)`, `process.on('unhandledRejection'|'uncaughtException')`; Python `@app.errorhandler`, `exception_handler`, `sys.excepthook`; Java `@ControllerAdvice`, `@ExceptionHandler`; .NET `UseExceptionHandler`, `AppDomain.UnhandledException`; Go `recover()`, `http.Error`; Ruby `rescue_from`; PHP `set_exception_handler`.
- In authentication, authorisation, validation, crypto, payment and licence code, follow the exception path: does an error lead to allow, skip, or a default that grants access?
- Grep for empty and broad catches per language, then read the surrounding code; most are harmless, the ones around security decisions are not.
- Find the logger setup (pino, winston, bunyan, log4j/logback, Serilog, NLog, zap, logrus, slog, structlog, `logging`, Monolog) and check redaction, level per environment, transports, file permissions and rotation.
- List the security events the threat model cares about and check each has a log call with actor, action, target, time, source and outcome.
- For multi-step operations (sync, import, payment, provisioning), locate transaction boundaries, retries and idempotency keys.
- Secret hygiene: read logger code, never log files or runtime data directories. If log files are tracked in git, report the path only. Any secret seen is reported by file:line only, never quoted.

## Checks
1. **Verify that** security-relevant events are logged with who/what/when/where/outcome: login success and failure, MFA, password and role changes, access denied, boundary validation failures, admin actions, key or secret access, config changes.
   *Ref:* CWE-778, CWE-223, ASVS V16
2. **Verify that** logs are structured, timestamped in UTC, carry a correlation ID and reach a place where alerts can fire (A09 is about alerting, not only logging).
   *Ref:* OWASP A09, ASVS V16
3. **Verify that** log storage is protected: least-privilege file permissions, no world-readable log dirs, append-only or shipped off-host where tampering matters, defined retention.
   *Ref:* CWE-532, CWE-276
4. **Verify that** logs never contain secrets, tokens, session IDs, passwords or sensitive personal data, and that a redaction mechanism exists.
   *Look for:* `console.log(req.headers)`, `logger.info(req.body)`, `log.debug(config)`, logging full URLs with query tokens, logging exception objects that embed request bodies, HTTP client debug interceptors, ORM query logging with bound parameters; absence of pino `redact`, Serilog destructuring policies, logback masking.
   *Ref:* CWE-532, CWE-312
5. **Verify that** request-derived values in logs are neutralised (CR/LF stripped or structured fields escaped) so entries cannot be forged.
   *Look for:* string-concatenated log lines with user input; `logger.info("user " + name)`; `printf`-style logs with raw headers.
   *Ref:* CWE-117
6. **Verify that** user-facing errors are generic and stack traces, SQL errors, file paths, library versions and internal hostnames are not returned.
   *Look for:* `res.send(err)`, `res.status(500).json({ error: err.message|err.stack })`, `traceback.format_exc()` in responses, `e.printStackTrace(response.getWriter())`, `ex.ToString()` in responses, `fmt.Fprintf(w, err.Error())`.
   *Ref:* CWE-209, CWE-210
7. **Verify that** the system fails closed: an exception in authn, authz, validation, crypto, rate limiting or payment code denies the action.
   *Look for:* `catch { return true }`, `catch(e) { next() }`, `except Exception: pass` around a permission check, `rescue nil`, `On Error Resume Next`, Go `if err != nil { log; }` followed by continuing as authorised.
   *Ref:* CWE-636, CWE-755
8. **Verify that** errors are not swallowed silently and return values of security-relevant calls are checked.
   *Look for:* empty `catch {}`/`except: pass`, `.catch(() => {})`, Go `_ = f()` or `_, _ =` on writes/verifications, unchecked C `write`/`setuid` returns, ignored `Result` in Rust via `let _ =`.
   *Ref:* CWE-390, CWE-391, CWE-252
9. **Verify that** overly broad catches (`catch (Exception|Throwable)`, bare `except:`, `except BaseException`, `rescue Exception`) do not mask security failures or convert them into success paths.
   *Ref:* CWE-396, CWE-397
10. **Verify that** unhandled rejections, panics and uncaught exceptions are caught by a global handler that logs safely and then exits or recovers to a consistent state; event emitters have `error` listeners.
    *Ref:* CWE-755, OWASP A10
11. **Verify that** resources are released on every error path: locks, file handles, sockets, temp files, DB transactions (rolled back).
    *Look for:* missing `finally`/`using`/`with`/`defer`/RAII; `BEGIN` without rollback in catch.
    *Ref:* CWE-404, CWE-460
12. **Verify that** partial failures in multi-step operations leave consistent state and are safe to retry (idempotency keys, natural-key upserts, compensating actions).
    *Ref:* OWASP A10, CWE-703
13. **Verify that** null, empty, oversize, malformed and out-of-range values are handled explicitly at boundaries, and missing identity or context objects never default to a privileged path.
    *Look for:* `if (!user) return next()`, `user?.isAdmin ?? true`, default role assignment on lookup failure.
    *Ref:* CWE-754, CWE-476
14. **Verify that** timeouts and circuit breakers exist for dependencies and that their failure does not fall back to an insecure mode (auth service down → allow, flag service down → all features on, licence check fails open).
    *Ref:* CWE-636, OWASP A10
15. **Verify that** verbose and debug logging of requests is off in production and gated by a verified environment check.
    *Ref:* CWE-532, CWE-489 (config side: D13)
16. **Verify that** audit logging of automation and agent actions cannot be disabled or rewritten by the actor being audited.
    *Ref:* CWE-778, ASI10
17. **Verify that** exception messages and object string forms do not carry secrets (connection strings, signed URLs, tokens, config dumps).
    *Ref:* CWE-209, CWE-532
18. **Verify that** asynchronous error paths are handled: no floating promises on security writes (audit log, revocation), fire-and-forget tasks report failures, background job errors are surfaced.
    *Ref:* CWE-755, CWE-703

## Not a finding here
- An empty catch with a comment justifying a best-effort, non-security operation (temp cleanup, optional telemetry, cache warm-up).
- Detailed errors in dev-only paths behind a verified environment check, or stack traces printed to the operator's own terminal by a CLI.
- Missing audit logging in an app with no multi-user, compliance or non-repudiation need: Info only, unless the threat model requires it.
- Log forging when output is structured JSON with escaped fields.
- `catch (e) { log(e); throw e; }` and mapping to typed errors: this is the desired pattern.
- 500 responses with a generic message and a correlation ID.
- Crash-only services where a supervisor restarts the process and state stays consistent.
- A NULL dereference in a managed language that only returns a 500 to the caller who caused it.

## Severity anchors
- Exception in an authn, authz or crypto path leads to allow, reachable remotely → **critical** (unauthenticated) or **high** (needs an account).
- Secrets or tokens written to logs readable by other principals, or shipped to a third-party log service → **high**.
- Partial failure that leaves money, permissions or tokens in an inconsistent, exploitable state → **high**; inconsistent but not exploitable → **medium**.
- Stack traces, SQL errors or internal paths returned to remote unauthenticated callers → **medium**.
- Missing security event logging or alerting, unhandled rejection that crashes one feature, swallowed non-security errors → **low** to **medium**.
- Unstructured logs, missing correlation IDs, inconsistent log levels → **info**.
