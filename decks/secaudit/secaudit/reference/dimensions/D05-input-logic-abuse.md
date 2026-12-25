# D05 · Input validation, business logic & resource abuse

- **id:** `input-logic-abuse` · **runs:** always
- **standards:** ASVS 5.0 V2, V15.3 (15.3.5-15.3.7), V15.1.3, V15.2.2 · OWASP Top 10:2025 A06 · API Top 10:2023 API4, API6 · CWE-20, CWE-770, CWE-400, CWE-409, CWE-799, CWE-840, CWE-841, CWE-362, CWE-367, CWE-1333, CWE-1284, CWE-1321, CWE-190, CWE-843, CWE-235

## Scope
- Schema validation at every boundary (HTTP, CLI, env, files, queues, third-party responses, LLM output) and canonicalisation before validation.
- Business-rule integrity: prices, quantities, limits, state machines, workflow order, time-based rules, idempotency, and races on value-bearing state (balances, coupons, one-time tokens, inventory).
- Resource abuse: body/array/depth/pagination caps, ReDoS, decompression ratios, expensive operations without limits, anti-automation on sensitive flows.
- Language-level logic traps: type juggling, prototype pollution, parameter pollution, integer overflow, floats for money.
- Interpreter injection → D04. Field-level authorization and mass assignment of restricted fields → D03 (report here only when the field is a business value like price). Memory-level races in native code → D16. Archive bombs at the parser → D09.

## How to hunt
- From the threat model, list the value-bearing assets (money, credits, quotas, invites, votes, paid API calls, scarce stock) and the flows that change them. Each flow is a candidate for logic and race checks.
- For each boundary, find where input is parsed and whether a schema (zod, pydantic, Joi, class-validator, go-playground/validator, Bean Validation, FluentValidation, Laravel rules, dry-validation, serde with `deny_unknown_fields`) runs before use. Reads of raw fields without a schema are leads.
- Ask "what does the server trust that the client sent?": prices, totals, discounts, user IDs, step numbers, timestamps, counts.
- Draw the state machine of key entities (order, subscription, invite, payment) and try skipping, repeating or reordering transitions by calling endpoints directly.
- For every read-then-write on shared state, check for a transaction with the right isolation, a row lock, a unique constraint or an atomic update. Consider two identical requests arriving together.
- For every loop, allocation, regex, decompression or external call driven by input, find the cap and the timeout.
- Respect the threat model on DoS: a single-user local tool may accept unbounded work; a public API may not. Record the assumption you used.
- Stop at depth 4; business logic often spans services, so note cross-service assumptions you could not verify.

## Checks
1. **Verify that** every external input is validated against a strict schema (type, length, range, format, enum) at the boundary, rejecting unknown fields where they could matter.
   *Look for:* handlers reading `req.body.x|req.query.x|request.json\[|request.POST\[|r.FormValue\(|@RequestParam String|Request.Query\[|\$_(GET|POST)\[|params\[:` with no schema call; `JSON.parse` result used as a typed object without parsing; `as SomeType` casts on input in TS.
   *Ref:* CWE-20, ASVS 2.2

2. **Verify that** validation runs server-side after decoding and canonicalisation (Unicode normalisation, URL decoding, case folding), not only in the client.
   *Look for:* rules only in HTML attributes (`pattern=`, `maxlength=`) or frontend schemas; validation before `decodeURIComponent|unquote|normalize`.
   *Ref:* CWE-180, CWE-602

3. **Verify that** prices, totals, discounts, currencies, quantities and fees are computed or looked up server-side, with negative, zero and out-of-range values rejected.
   *Look for:* `price|amount|total|discount|fee|credit|quantity` read from the request and persisted or charged; no `> 0` / max checks.
   *Ref:* CWE-840, CWE-1284

4. **Verify that** state transitions follow an explicit state machine enforced server-side (no skipping payment, re-opening closed items, approving one's own request, repeating one-time steps).
   *Look for:* `status = req.body.status`; handlers that update state without reading the current state; `step` parameters from the client.
   *Ref:* CWE-841

5. **Verify that** check-then-act on balances, inventory, coupons, invites, votes and one-time tokens is atomic.
   *Look for:* `SELECT ...` then `if (...)` then `UPDATE` without a transaction, `FOR UPDATE`, optimistic version column or unique constraint; `findOne` + `save` in Mongoose/TypeORM/ActiveRecord; Redis `GET` then `SET` instead of `INCR`/Lua/`SETNX`; file read-modify-write without a lock.
   *Ref:* CWE-362, CWE-367

6. **Verify that** retried or replayed operations (webhooks, payments, imports, syncs, form resubmits) are idempotent via natural keys, unique constraints or idempotency tokens.
   *Look for:* inserts with no unique key on the external event ID; payment creation without an idempotency key; upserts on surrogate IDs.
   *Ref:* CWE-799, CWE-837

7. **Verify that** sensitive business flows (sign-up, purchase, invite, voucher redemption, messaging, password reset, paid API proxies) have anti-automation: per-user and per-source rate limits, quotas, or proof of work/CAPTCHA where justified.
   *Look for:* those routes with no limiter or quota check.
   *Ref:* API6, CWE-799

8. **Verify that** request body size, upload size, JSON depth, array and string lengths, batch sizes and multipart part counts are capped.
   *Look for:* `bodyParser.json\(\)` or `express.json\(\)` without `limit`; `bodyLimit` absent (Fastify/Hono); `DATA_UPLOAD_MAX_MEMORY_SIZE = None`; `http.MaxBytesReader` absent in Go; `MaxRequestBodySize = null`; `client_max_body_size 0`; `upload_max_filesize` huge.
   *Ref:* CWE-770, API4

9. **Verify that** pagination `limit`/`per_page`/`pageSize` has a server-side maximum and that `offset` cannot force full scans on large tables.
   *Look for:* `limit = req.query.limit|per_page = params\[:per_page\]|page_size = request.GET.get` passed straight to the query.
   *Ref:* CWE-770

10. **Verify that** regexes applied to untrusted input avoid catastrophic backtracking (nested quantifiers, overlapping alternation), or use a linear-time engine (RE2, Rust `regex`, Go `regexp`), and that input length is capped first.
    *Look for:* `new RegExp\(.*(req|user|input)|re.compile\(.*\+\)\+|\(\.\*\)\*|\([a-z]\+\)\+|\(\\w\+\)\*`; user-supplied patterns compiled at all.
    *Ref:* CWE-1333

11. **Verify that** expensive operations (password hashing, image/PDF/video processing, report generation, exports, LLM calls, paid third-party APIs, full-text search) are rate-limited, queued or quota'd, and have timeouts.
    *Look for:* synchronous heavy work inside request handlers; `timeout` absent on HTTP clients and DB statements; no `statement_timeout|max_execution_time|CommandTimeout`.
    *Ref:* CWE-400, API4, ASVS 15.1.3

12. **Verify that** decompression and expansion are bounded (gzip/deflate request bodies, zip contents, XML entity expansion, image pixel counts).
    *Look for:* `zlib.inflate|gunzip|GZipStream|gzip.NewReader|ZipInputStream` read fully without a byte cap; `Image.open` without `MAX_IMAGE_PIXELS`.
    *Ref:* CWE-409

13. **Verify that** security decisions never use loose comparison or type juggling.
    *Look for:* PHP `==` with tokens/hashes (`"0e..."` magic hashes), `in_array\(` without `true`, `strcmp\(` on arrays returning NULL; JS `==` on IDs/tokens; Python `is` on strings or ints; `switch` with loose matching.
    *Ref:* CWE-843, CWE-1024, ASVS 15.3.5

14. **Verify that** JavaScript code resists prototype pollution: no recursive merge or path-set of untrusted objects into plain objects, `__proto__`/`constructor`/`prototype` keys rejected, `Map` or `Object.create(null)` for dictionaries.
    *Look for:* `merge\(|deepmerge|extend\(true|defaultsDeep|_.set\(|lodash.set|dot-prop|obj\[key\]\s*=|obj\[a\]\[b\]\s*=` with keys from input; `JSON.parse` output merged into config.
    *Ref:* CWE-1321, ASVS 15.3.6

15. **Verify that** HTTP parameter pollution (duplicate keys, arrays where scalars are expected, the same field in query and body) cannot bypass validation or change which value is used.
    *Look for:* `req.query.x` used as a string without checking `Array.isArray`; validation on `request.args.get` but use of `request.values`; frameworks that merge query and body (`$_REQUEST`, `params` in Rails).
    *Ref:* CWE-235, ASVS 15.3.7

16. **Verify that** money uses integer minor units or decimal types, and that size, count and money arithmetic cannot overflow or wrap.
    *Look for:* `float|double|Number` for currency (`price \* 1.21`); `parseInt` then multiply without bounds; Go/Java/C# `int32` counters on user-controlled sizes; Rust `as u32` truncating casts.
    *Ref:* CWE-190, CWE-681

17. **Verify that** time-based rules (expiry, trials, scheduling, rate windows) use server time in UTC and handle time zones, DST and clock skew; client-sent timestamps are not trusted.
    *Look for:* `req.body.timestamp|created_at` from the client; `new Date\(\)` local-time comparisons; expiry compared as strings.
    *Ref:* CWE-367, CWE-20

18. **Verify that** third-party API responses and LLM output are validated against a schema before entering business logic or storage.
    *Look for:* `await res.json\(\)` used directly; `response.json\(\)\["field"\]` without checks; model output parsed with `JSON.parse` and trusted.
    *Ref:* CWE-20, API10

## Not a finding here
- Missing rate limits or size caps on a single-user, local-only tool when the threat model excludes DoS (record as hardening); keep races and logic flaws on value-bearing flows regardless.
- Theoretical races with no value at stake (two writes of the same idempotent preference).
- Generic "add more validation" without a concrete invalid input that changes behaviour or bypasses a rule.
- Regexes that are only applied to repo-owned constants or to input already capped to a small length with no nested quantifiers.
- Floats used for display-only metrics, analytics ratios or charts rather than balances.
- Prototype-pollution-shaped code that only merges objects built from constants or validated, closed schemas.
- Client-side validation duplicating a server-side check that exists.

## Severity anchors
- **Critical:** remote low-privilege actor moves money or mints value at scale (client-controlled price or total accepted, negative amount refunded, race on withdrawals with no lock), I4/E3.
- **High:** any user bypasses a business control with direct monetary or security impact (coupon reuse via race, skipping a payment or approval step, prototype pollution reaching an auth or config decision), I3/E3; or an unauthenticated request exhausts a shared resource on an internet-facing service (ReDoS on login, unbounded body).
- **Medium:** logic flaw needing an account plus timing or a specific state; unbounded pagination or batch on an authenticated endpoint; loose comparison on a token with constrained input, I3/E2 or I2/E3.
- **Low:** missing quotas on expensive operations for authenticated users in a low-traffic app; timezone bugs in non-security expiry; float money in a non-billing context with rounding drift.
- **Info:** missing schema on internal-only inputs with no reachable effect; DoS concerns in local tools explicitly accepted by the threat model.
