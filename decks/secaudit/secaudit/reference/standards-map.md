# Standards map

Single place where standard versions and IDs live. Dimension files cite IDs; when a list changes, update this file first.
Tag format in findings: `ASVS-5.0:V8.2.1`, `T10:2025-A01`, `API:2023-API1`, `LLM:2026-LLM03`, `ASI:2026-ASI01`, `MCP:2025b-MCP03`, `CWE-862`, `CVSS:4.0/...`.
Last verified: 2026-12-02.

## Versions in use

| Standard | Version | Date / status | Notes |
|---|---|---|---|
| OWASP ASVS | 5.0.0 | Stable, 30 May 2025 | 17 chapters V1-V17; levels L1/L2/L3. Default audit level L2; L3-only items are hardening (Info). |
| OWASP Top 10 (web) | 2025 | RC 6 Nov 2025; presented as current | SSRF folded into A01; new A03 supply chain and A10 exceptional conditions. |
| OWASP API Security Top 10 | 2023 | Latest edition | |
| OWASP Top 10 for LLM Apps | 2026 | Published 3-4 Aug 2026; announced 1-2 Sep 2026 | Many tools still emit 2025 IDs: map them with the crosswalk below. |
| OWASP Top 10 for Agentic Apps | 2026 (ASI01-ASI10) | Published 9 Dec 2025 | Principle: least agency. |
| OWASP MCP Top 10 | 2025 beta | Phase 3 of 5; names may change | Tag as `MCP:2025b`. |
| MCP specification | 2026-07-28 | Current | State handles replace sessions; previous 2025-11-25. Security Best Practices page is the checklist. |
| CWE Top 25 | 2025 | Published Dec 2025 (updated 15 Dec 2025) | 7 of 25 are memory-safety CWEs (D16). |
| CVSS | 4.0 (spec doc v1.2) | 1 Nov 2023; doc rev 18 Jun 2024 | Bands: Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0. Label base-only scores CVSS-B. |
| Supporting | NIST SP 800-63B-4 · OWASP MASVS v2 · LINDDUN (7 types) · CIS Docker · OWASP CI/CD Top 10 (2022) · SLSA v1.2 (Nov 2025) | | Referenced by D01, D11, D13, D14. |

### LLM Top 10 crosswalk (2026 ← 2025)

| 2026 | Name | 2025 ID |
|---|---|---|
| LLM01 | Prompt Injection (incl. cross-modal) | LLM01 |
| LLM02 | Sensitive Information Disclosure | LLM02 |
| LLM03 | Excessive Agency | LLM06 |
| LLM04 | Supply Chain | LLM03 |
| LLM05 | Data and Model Poisoning | LLM04 |
| LLM06 | Unbounded Consumption | LLM10 |
| LLM07 | Misinformation | LLM09 |
| LLM08 | Hidden Context Exposure (was System Prompt Leakage) | LLM07 |
| LLM09 | Vector and Embedding Weaknesses | LLM08 |
| LLM10 | Improper Output Handling | LLM05 |

## Dimension mapping

CWE Top 25 column lists only the entries each dimension **owns** (each of the 25 appears once). Other dimensions may co-report; dedup keeps the owner's tag.

| Dim | id | ASVS 5.0 | Top 10:2025 | API:2023 | LLM:2026 / ASI / MCP | CWE Top 25 (2025) owned |
|---|---|---|---|---|---|---|
| D01 | `authentication` | V6 | A07 | API2 | — | CWE-306 |
| D02 | `sessions-tokens` | V7, V9, V10 | A07 | API2 | MCP spec (audience, mix-up) shared with D15 | — |
| D03 | `authorization` | V8 | A01 | API1, API3, API5 | — | CWE-862, CWE-863, CWE-284, CWE-639 |
| D04 | `injection` | V1 | A05 | — | LLM10 sink side shared with D15 | CWE-79, CWE-89, CWE-78, CWE-94, CWE-77 |
| D05 | `input-logic-abuse` | V2, V15.3 | A06 | API4, API6 | — | CWE-20, CWE-770 |
| D06 | `frontend` | V3 | A02, A05 | — | — | CWE-352 |
| D07 | `api-surface` | V4, V17, V15.3.1 | A02 | API3, API8, API9 | — | — |
| D08 | `outbound-ssrf` | V15.3.2 | A01 | API7, API10 | MCP spec SSRF shared with D15 | CWE-918 |
| D09 | `files-parsers` | V5, V1 (parsers) | A08, A05 | — | — | CWE-22, CWE-434, CWE-502 |
| D10 | `crypto-secrets` | V11, V13 (secrets) | A04 | — | MCP01 (secret exposure) | — |
| D11 | `data-privacy` | V14 | A01 (exposure), A04 | API3 (data exposure) | LLM02 shared with D15 | CWE-200 |
| D12 | `logging-errors` | V16 | A09, A10 | — | MCP08 shared with D15 | — (co-reports CWE-200; CWE-476 in managed languages) |
| D13 | `config-deploy` | V12, V13 | A02 | API8 | — | — |
| D14 | `supply-chain-ci` | V15.1, V15.2 | A03, A08 | — | LLM04, ASI04, MCP04, MCP09 | — |
| D15 | `ai-agents-mcp` | — (outside ASVS; V15 partial) | A01, A05, A06 | — | LLM01-LLM10, ASI01-ASI10, MCP01-MCP10 | — |
| D16 | `memory-concurrency` | V15.4 | A06, A10 | — | — | CWE-787, CWE-416, CWE-125, CWE-120, CWE-121, CWE-122, CWE-476 |

Ownership check: 1 + 4 + 5 + 2 + 1 + 1 + 3 + 1 + 7 = 25.

## How to update when a list changes

- Add the new version as a row in "Versions in use" with its date and status, keep the old one until no supported tool emits it, and add a crosswalk table (old ID → new ID) like the LLM one.
- Re-map IDs only in the dimension table and in the `standards:`/`*Ref:*` lines of affected dimension files; checks are written as properties, so they rarely change. Grep the skill for the old tag (`LLM:2025-`, `T10:2021-`) to find stragglers.
- Re-run the ownership check for CWE Top 25 (each entry owned by exactly one dimension) and bump "Last verified"; mark unconfirmed items `(verify)` rather than guessing.
