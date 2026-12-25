# D11 · Data protection & privacy

- **id:** `data-privacy` · **runs:** always
- **standards:** ASVS 5.0 V14 · OWASP Top 10:2025 A01 (exposure), A04 · LINDDUN (7 threat types) · CWE-200, CWE-359, CWE-312, CWE-532, CWE-524, CWE-525, CWE-538, CWE-212, CWE-598

## Scope
- Personal and sensitive data: inventory, minimisation, storage protection, retention and deletion, and every path where it leaves its store (responses, caches, logs, analytics, error trackers, exports, emails, third-party APIs, LLM prompts, client storage, URLs).
- LINDDUN lens: Linking, Identifying, Non-repudiation, Detecting, Data disclosure, Unawareness & unintervenability, Non-compliance.
- OS-level leaks in desktop and mobile apps (notifications, clipboard, screenshots, backups).
- Not here: who is allowed to read a record (D03 `authorization`), crypto primitive correctness (D10), logging coverage and log injection (D12; D11 reports the personal data in the log line), prompt and agent design (D15; D11 owns minimising what is sent to model providers).

## How to hunt
- Derive a data inventory from schemas, migrations, ORM models, DTOs and API types. Tag fields as PII (name, email, phone, postal address, birth date, IP, device or advertising IDs, precise location), sensitive (health, financial such as IBAN or card, government IDs, biometrics, children's data, special categories) or credentials.
- Follow each tagged field to every sink listed in Scope. Note which sinks leave the trust boundary (third-party SDKs, provider APIs, shared CDNs).
- Read privacy docs, ADRs and data-handling policies to learn declared retention, allowed processors and banned services; compare them with code (TTL jobs, delete endpoints, SDK init).
- Check third-party SDK initialisation for default personal-data capture: analytics, session replay, error trackers, A/B tools, chat widgets, font and CDN loads.
- Look at fixtures, seeds, snapshots and sample files for real-looking personal data. Report file:line and the data type only; never copy the values.
- Secret and data hygiene: never open data exports, backups, database files, CSV dumps, `.env` files or runtime data directories. Report their existence and tracked/ignored status (`git ls-files`, `git check-ignore -v`). Any secret seen is reported by file:line only.
- In single-user, local-first tools the operator is the data subject; storing their own data locally is expected. Focus on third-party personal data and on anything that leaves the device.

## Checks
1. **Verify that** a data inventory exists or can be derived, listing personal and sensitive fields, where they are stored, who reads them and how long they are kept.
   *Ref:* ASVS V14, LINDDUN Non-compliance
2. **Verify that** only data needed by a feature is collected and stored; unused fields and whole third-party payloads stored "just in case" are flagged.
   *Look for:* raw provider responses persisted verbatim, `JSON.stringify(profile)` columns, catch-all `metadata`/`extra` blobs.
   *Ref:* LINDDUN Data disclosure, CWE-212
3. **Verify that** sensitive data at rest is encrypted or hashed where feasible, and backups, exports and replicas inherit the same protection and access restrictions.
   *Ref:* CWE-312, CWE-311
4. **Verify that** personal data, credentials and financial or government identifiers never reach logs, analytics events, error trackers, crash dumps or traces.
   *Look for:* `console.log(req.body)`, `logger.info(request)`, `log.*(email|phone|address|dob|iban|card|ssn|token)`, Sentry `sendDefaultPii: true`, `beforeSend` missing scrubbing, OpenTelemetry attributes with request bodies, analytics `identify(` with email.
   *Ref:* CWE-532, CWE-359
5. **Verify that** personal data and tokens are not placed in URLs or query strings (leak via Referer, history, proxy logs).
   *Look for:* `?email=`, `?phone=`, `?token=`, GET forms posting sensitive fields, PII in route params of shareable links.
   *Ref:* CWE-598
6. **Verify that** responses return only the personal data the caller's view needs (no full user rows, no other users' contact details in lists).
   *Look for:* serializers returning whole entities, `include: { user: true }`, GraphQL types exposing email/phone without field authorisation (property authz itself: D03/D07).
   *Ref:* CWE-200, CWE-359
7. **Verify that** responses with personal data carry `Cache-Control: no-store` (or private, short-lived) and are not cached by CDNs, reverse proxies or service workers.
   *Ref:* CWE-524, CWE-525
8. **Verify that** client-side storage holds no sensitive personal data or tokens: Web Storage, IndexedDB, non-HttpOnly cookies, Android `SharedPreferences`, iOS `NSUserDefaults`, desktop app data dirs without OS protection.
   *Ref:* CWE-312, CWE-922, MASVS-STORAGE
9. **Verify that** retention and deletion are implemented: TTL or purge jobs, account deletion that reaches caches, search indexes, analytics, backups (by expiry) and processors; soft delete is not presented as deletion.
   *Ref:* LINDDUN Unawareness & unintervenability, ASVS V14
10. **Verify that** identifiers exposed outside are not needlessly linkable across contexts: sequential IDs, stable device IDs, email as public handle, the same ID sent to several third parties, fingerprinting.
    *Ref:* LINDDUN Linking/Identifying
11. **Verify that** data shared with third parties (analytics, session replay, error trackers, CDNs and fonts, payment and email providers, LLM APIs) is minimised, masked where possible, documented and covered by consent or agreement, and that services banned by project policy are not called.
    *Look for:* session replay without input masking, third-party fonts/scripts loaded before consent, model API calls including raw records.
    *Ref:* CWE-359, LINDDUN Data disclosure/Non-compliance
12. **Verify that** exports, reports and aggregates cannot re-identify individuals (small cells, quasi-identifier joins) where privacy is required.
    *Ref:* LINDDUN Identifying
13. **Verify that** test fixtures, seeds, snapshots and sample data are synthetic or anonymised.
    *Look for:* real-looking emails, phones, IBANs, addresses in `fixtures/`, `seed*`, `__snapshots__/`, `testdata/`, `samples/`, recorded HTTP cassettes not scrubbed.
    *Ref:* CWE-200, CWE-538
14. **Verify that** consent and preference flags are honoured in code paths (no tracking before consent, opt-out respected, export/erasure requests possible where required).
    *Ref:* LINDDUN Unawareness & unintervenability
15. **Verify that** side channels do not reveal membership or presence: distinct status codes, messages or timings for existing accounts, read receipts, "last seen" defaults.
    *Ref:* CWE-203, LINDDUN Detecting
16. **Verify that** audit logs required for non-repudiation do not over-collect and have their own retention.
    *Ref:* LINDDUN Non-repudiation
17. **Verify that** desktop and mobile apps do not leak personal data through notifications, clipboard (no auto-clear), screenshots and app-switcher snapshots (`FLAG_SECURE`), OS backups (`android:allowBackup`), keyboard caches or shared folders.
    *Ref:* MASVS-PRIVACY, MASVS-STORAGE
18. **Verify that** generated and uploaded files do not carry hidden personal metadata (EXIF GPS, document author, local file paths in PDFs or source maps).
    *Ref:* CWE-212

## Not a finding here
- Personal data processed where a feature needs it and protections exist (an email kept for login, an address kept for shipping).
- Logging opaque internal IDs, salted hashes, truncated values (last four digits) or counts.
- The operator's own data stored locally in a single-user, local-first tool; focus on third-party data and off-device flows.
- Clearly synthetic fixtures: `example.com`/`example.org` emails, reserved phone ranges, published test IBANs and card numbers.
- Missing privacy-notice UI in a library or CLI that has no end users.
- Analytics or telemetry events with no personal data.
- Re-identification concerns on data that is already public by design.
- Long retention of data the user deliberately archives, when documented.

## Severity anchors
- Sensitive personal data (health, financial, government ID) of many users readable by a remote attacker, or exposed through a public bucket or shared cache → **critical** (internet-facing, +1 band).
- Personal data or tokens sent to logs, error trackers or third parties that a wider audience can read, or cached by a shared CDN → **high**.
- Real third-party personal data committed to the repo → **high** if the repo is public, **medium** if private.
- Account enumeration, personal data in URLs, missing `no-store` on authenticated pages → **medium** or **low** depending on data class.
- No retention job, minimisation gaps, EXIF not stripped, consent wiring incomplete → **low**; documentation gaps → **info**.
