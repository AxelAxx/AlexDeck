# Fixing protocol

Fixes start only after the user has triaged the confirmed findings (fix now / open task / accept risk). The aim is a reviewable branch where every security fix has a test that proves it and nothing weakens an existing control.

## Before the first fix

- Re-read the project's `CLAUDE.md` (and `CONTRIBUTING`, `AGENTS.md`): branch naming, commit style, test and verify commands, who may push, what needs the owner's approval. **Project rules win** over this file whenever they are stricter.
- Create one branch for the audit fixes (or one per finding if the project wants that), from the audited commit or the current default branch. Use the project's naming scheme; otherwise `security/secaudit-YYYY-MM-DD`.
- Find the commands: `.claude/secaudit.json` (`test_command`, `verify_command`), then the project docs and CI config, then the package manifest. If unsure, ask once.
- Move the run directory out of the repository if the project's lint/format tools scan untracked files (some formatters ignore nested `.gitignore` files).

## Per finding (or small group with one root cause), in severity order

1. **Re-confirm** at the current code: the finding may have moved or been fixed meanwhile.
2. **Test first.** Write a regression test that encodes the attack (the payload, the cross-user request, the oversized body) and **watch it fail** for the right reason. Use the project's test runner and conventions, and its TDD skill if it has one. If a test is truly impossible (configuration, CI, docs), write the runnable check you will use instead (a command, a config assertion). Never assert against the whole environment or another secret-bearing object (`assertNotIn(x, os.environ)`, `expect(process.env).not.toHaveProperty(...)`): on failure the runner prints the whole object, tokens included. Check the one key (`assertFalse('X' in os.environ)`).
3. **Fix at the right layer**: enforce the invariant at the last trusted decision point (validate at the boundary, authorise next to the data access, encode at output, parameterise the query, cap before reading). Prefer the project's existing helpers over new abstractions. Minimal diff: every changed line traces to the finding.
4. **Green**: the new test passes; the full test suite and the project's verify command pass. Paste the output as evidence.
5. **Commit** one finding (or group) per commit, with the project's commit convention, e.g. `fix(security): bound fund-page body before parsing (secaudit #1)`. Never `--no-verify`, never `-c core.hooksPath=`, never amend someone else's commit.

## Never (automatic reject, also for subagents)

- Weaken a security control to make a test pass: loosening CSP, CORS, cookie flags, validation, auth checks, TLS verification, rate limits, sandboxing or permissions.
- Delete, skip or weaken existing tests; add `nosemgrep`, `eslint-disable`, `# nosec`, `@SuppressWarnings`, scanner baselines or allowlist entries to silence a finding.
- Touch secrets: never open `.env` files, keys, credential stores or backups; never rotate, print or move a secret. If a fix needs a secret changed or revoked, write the exact steps for the owner.
- Change dependency versions, lockfiles or CI permissions without saying so in the triage and getting a yes (they are fixes too, but with wider blast radius).
- Push, open PRs or touch remote settings without the user's explicit go-ahead.

## Re-verify (workflow `secaudit-fixcheck`)

After the fixes, for each fixed finding, in parallel:

- **closure**: the original panel's reachability and defences lenses re-run on the patched code. The finding must now come back `false_positive` *because of the new control*, citing the new line.
- **bypass**: a fresh adversarial hunter tries other entry points, encodings and sibling routes to reach the same sink, and checks that the change opened nothing new.
- **behaviour**: does the change alter accepted inputs or outputs beyond the fix? Every change is listed for the user; only changes the user did not approve at triage fail (pass the approved ones as `approved_behaviour`). Prefer the minimal fix: a proposed fix that changes more than the vulnerable path (escaping a search's wildcards along with parameterising it) needs that yes first.

A fix that fails any check goes back to step 2 once; after a second failure it is reverted and the finding stays **Open** with the notes.

Then run the project's own final review tools if available (`/security-review` on the branch diff, a silent-failure or test-coverage reviewer) and record what they said.

## Close

- Update the record: status per finding (Fixed with commit/PR, Open with task, Accepted with reason), a "Fix review" section, and the checklist rows that changed.
- Report to the user: branch, commits, verify output, what is still open, and anything they must do themselves (rotate a key, change a repo setting, merge).
