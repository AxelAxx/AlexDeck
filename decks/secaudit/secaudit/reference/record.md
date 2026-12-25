# Audit record

The record is what makes audits cumulative: the next audit reads it to know what was covered, what was found and how each finding ended. It lives **in the target repository**, versioned, next to previous records.

## Where

1. `record_dir` in `.claude/secaudit.json`, if set.
2. Otherwise an existing audit folder: `docs/auditorias/`, `docs/audits/`, `docs/security/audits/`, `security/audits/`, `audits/`.
3. Otherwise ask the user at kickoff (default `docs/security-audits/`).

Write in the language the project's docs use (look at the existing records, `README` and `CLAUDE.md`); keep code identifiers, paths and CWE/OWASP ids as they are.

## Files

- `<record_dir>/YYYY-MM-DD-<slug>.md`: human-readable record (template below).
- `<record_dir>/YYYY-MM-DD-<slug>.json`: full machine-readable output from `scripts/findings.mjs build` (stamp, coverage, every candidate, every vote, aggregation counts, scanner summaries). Paths to the user's home are written as `~` or `%USERPROFILE%`.
- `<record_dir>/YYYY-MM-DD-<slug>.sarif`: optional, from `scripts/render.mjs`, for code-scanning tools.
- A row in `<record_dir>/README.md` (create it with a short "read the previous records before auditing" note if missing): date, link, scope, result.

The run directory (`.secaudit/<run>/`) is scratch: gitignored, never committed, moved out of the repo before the record is committed. Formatters and linters that do not honour nested `.gitignore` files (Prettier does not) will flag it while it is there, so repo-wide checks and hooks fail until it is moved.

## Statuses

| Status | Meaning |
| --- | --- |
| **Open** | Confirmed, not fixed yet; carries the task/issue id if the project tracks work |
| **Fixed** | Fixed with a commit or PR; counts as closed when it is merged |
| **Accepted** | Risk accepted by the owner, with the reason and date |
| **Needs validation** | A runtime/deployment fact decides it; the exact question and who can answer it |
| **Discarded** | Rejected by the panel or triage, with the reason (kept so it is not re-reported without new facts) |

Translate the labels if the record is not in English, and keep the translation stable across records.

## Markdown template

```markdown
# Security audit · <date>

- **Requested by:** <who and their words, briefly>
- **Code audited:** <branch> at <commit> (<clean|dirty>); fixes on <branch> from <commit>
- **Session:** <entrypoint, permission mode, effort, model>; level `<quick|standard|deep>`
- **Method, by phase:** recon (4 agents) · scanners (<tool versions or "none installed">) · regressions · hunting (<n> hunters over <c> components × <d> dimensions, <s> sweeps, <k> critic rounds) · panel (<v> votes) · variants · probes (<yes/no>) · triage · fixes · final review
- **Full output:** [<file>.json](<file>.json)

## Verdict
**<n> critical, <n> high, <n> medium, <n> low: <x> fixed, <y> open, <z> accepted.**
<2-5 bullets: the headline in plain words, what was tested live, what was not found (state the attacker model: "no path for a remote page / another local user / a malicious dependency to ...").>

## Coverage
| Area / component | What was reviewed (paths, dimensions, tools) |
Plus: files in scope, distinct files read (the workflow's `coverage_union`, never the sum of per-hunter counts), top-level folders nobody read, files outside every component, and what the critic added. At `quick` say plainly that it is a spot check: each hunter reads a sample, not the whole repository.

## Findings
### <Severity>
| # | Finding | Location | Fix | Task | Status |
One row per finding, ordered by severity then confidence. The finding cell: bold one-line title, then the mechanism, the attacker and the gain in one or two sentences, CWE. The draft from `scripts/render.mjs` has an index table plus a block per finding (impact, where, what, exploit scenario, preconditions, proposed fix, verification, merged reports): condense those into the cells and keep the block under the table for every critical, high and medium finding, with its preconditions as bullets and the verification line as computed ("2 of 2, third vote not needed", "2 of 3" with the dissent, severity lowered). A finding with merged reports or a confirmed duplicate is one row that names the other ids.

## Regressions
Per previous record: how many closed findings were re-checked, any that came back.

## Discarded
| Candidate | Why discarded |
Two groups, as in the draft: out of scope by rule (not refuted; say which rule, these are the hardening backlog) and refuted by the panel (the deciding fact).

## Checklist (25 points)
| # | Point | Status | Evidence |  (from reference/checklist-25.md: Checked / Finding #n / Not applicable, with the reason)

## Out of scope
What was not covered and why (generated code, vendored code, no live probes, secrets not opened by design...).

## Tools: what each one contributed
## Quota
Usage at start and after each expensive phase, if the user shared `/usage` (agents and subagent tokens from the workflow results otherwise).
```

## Rules

- Every number in the record comes from `scripts/findings.mjs` or a tool output, not from memory.
- No secret values anywhere: credentials appear as `file:line` (and commit). `scripts/render.mjs` runs a redaction sweep, redacts any likely secret and warns on stderr; when it warns, check `findings.json` before publishing.
- Never write "fixed" before the fix commit exists, nor "merged" before it is merged.
- Update the same record when fixes land (status column and a short "fix review" section); do not create a second record for the same audit.
