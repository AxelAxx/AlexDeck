# Severity and confidence

Severity answers "how bad if exploited, and how easy"; confidence answers "how sure are we that it is real". They are independent. Anchored on CVSS 4.0 bands (Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0) and the OWASP risk rating (likelihood × impact). Agents do not compute full CVSS vectors; they pick a band with the rules below and may add a `CVSS:4.0/...` base vector for critical and high findings.

## Step 1: impact (worst credible outcome for the assets in the threat model)

- **I4** full compromise: remote code execution, authentication bypass to admin, read or write of all users' or tenants' data, theft of keys or secrets that enable the above, moving money.
- **I3** significant: one-account takeover, cross-user read/write (IDOR), stored XSS on authenticated pages, SSRF into internal services, leak of sensitive personal data.
- **I2** limited: reflected XSS that needs interaction, CSRF on a low-impact action, information that helps an attack (stack traces, versions), denial of one feature, missing security logging.
- **I1** minimal: hardening gaps, missing defence in depth.

## Step 2: exploitability

- **E3** remote, unauthenticated or any user, no special conditions, no interaction.
- **E2** needs an account, user interaction, a specific configuration, or local/adjacent access.
- **E1** needs high privilege, an attacker already in a trusted position, a chained bug or an unusual race.

## Step 3: matrix

| | E3 | E2 | E1 |
| --- | --- | --- | --- |
| **I4** | critical | high | medium |
| **I3** | high | medium | low |
| **I2** | medium | low | low |
| **I1** | low | info | info |

## Adjustments (write each one you apply in `severity_detail.rationale`)

- **+1 band**: internet-facing or multi-tenant target and the asset is credentials, financial or sensitive personal data; or a dependency CVE listed in CISA KEV or with a public exploit.
- **−1 band**: a compensating control you have read blocks the main path (a strict CSP with nonces in front of an XSS sink; a service bound to 127.0.0.1 behind a token). Never below low for a real flaw.
- **Local-only, single-user apps**: a malicious web page or another local process (DNS rebinding, CSRF to localhost) is E2, not E1.
- **Agent lethal trifecta** (private data + untrusted content + an exfiltration channel): at least high. Prompt filters and delimiters are not a mitigation.
- **Secret committed** to the tree or history: its exposure does not depend on code reachability, because everyone who can read the repository already has it. Rate what the value unlocks. At least high for any real-looking value (a provider key, a production config, a connection string, a signing key); critical if production and privileged; info for an obvious placeholder, decided by the shape of the value only. A consumer that is never called in this repository does not lower it: an unused code path here does not show the key is unused elsewhere, so treat it as live and say what the owner must check (where it was deployed, then rotate).
- **Dependency CVE not reachable** from the code: at most low (info for dev-only dependencies); say "unreachable".
- **L3-only ASVS requirement with no exploit path**: info ("hardening").

## Definitions

- **critical**: exploitable now by an external or low-privilege attacker for full compromise. Fix before anything else.
- **high**: serious compromise of a user, tenant, secret or security control. Fix in this audit.
- **medium**: a real weakness that needs conditions or has bounded impact. Schedule it.
- **low**: minor, hard to exploit, or a defence-in-depth gap with a plausible path.
- **info**: hardening suggestion or note for the threat model. Kept out of the findings table; listed under notes.

## Confidence (one scale, three values)

Hunters and verifiers set their own confidence with these meanings; the confidence of a confirmed finding is computed by `scripts/findings.mjs` from the votes, as shown in brackets.

- **high**: source → sink traced with `file:line` at every hop, the missing control named, and independent evidence beyond reading. [A unanimous panel (3 of 3, or 2 of 2 on an early exit), plus escalation held or a `tool-assisted`/`executed` check.]
- **medium**: fully traced by reading alone. [A unanimous panel (3 of 3, or 2 of 2 on an early exit); or 2 of 3 plus escalation held or a tool/executed check.]
- **low**: pattern plus a plausible path, or the panel disagreed. [2 of 3 votes.] Low-confidence critical or high findings get an escalation round (see `verification.md`) and are never fixed before that.

## Verification level (how it was confirmed)

`read` (source trace only), `tool-assisted` (a scanner or type checker agrees), `executed` (a local test or probe reproduced it). The report says which, so "confirmed" never overstates what was done.

## Rules for every rater

- Rate what the code supports, not what the bug class can do in general. When torn between two bands, take the lower one.
- Hunters set `severity_detail.reported`. Verifiers can only keep or lower it. The final severity is computed by `scripts/findings.mjs` (median of confirming votes, capped at the highest rating any reporter of the same defect gave).
