# Scanners: how the lead uses them

Scanners are optional accelerators. The audit must reach a verdict without them: they generate candidates and counts, never findings on their own. The registry is `scanners.json` (data only); the runner script reads it, detects what is installed and runs what the policy allows.

## Policy (enforced by the runner, restated for the lead)

1. **Installed only.** A scanner runs only if its binary is already on PATH. Never install or fetch one: no `npx`, `pnpm dlx`, `yarn dlx`, `bunx`, `uvx`, `pipx run`, `go run pkg@latest`, `cargo install`, `docker run`, `gh extension install`, `brew`/`winget`.
2. **Never a binary from the audited repo.** Resolve the absolute path and refuse anything under the repo root (`node_modules/.bin`, `.venv/bin`, `vendor/bin`, `./gradlew`, `./mvnw`). Spawn that absolute path with `shell: false` and `cwd` set to the output dir, never the repo. On Windows a bare name with `cwd` inside the repo would resolve a planted `git.exe` first.
3. **Print path and version first**, compare against `known_bad_versions`, and refuse a match.
4. **Offline first.** `network: "none"` tools run without asking. `network: "consent"` tools run only after the user agrees for that tool (see Consent).
5. **Never execute project code.** No Gradle/Maven builds, `dotnet restore`, `npm/pnpm/yarn install`, `pip install`, `cargo build`, Go module or toolchain downloads. Go tools get `GOFLAGS=-mod=readonly GOPROXY=off GOTOOLCHAIN=local`. Registry entries whose notes start with `EXECUTES PROJECT TOOLING` (yarn, dotnet) need the user to accept that as well as the network use.
6. **Strip credentials** from the scanner environment: every name in `strip_env` and every variable matching `strip_env_patterns`. Explicit offline flags are passed anyway (belt and braces).
7. **Never print secret values.** Redact on the way in: drop `run.redact_fields` keys recursively, and strip `snippet` and `contextRegion` from every SARIF result. Cite file:line, rule ID, secret type and fingerprint only.
8. **Timeouts** come from `run.timeout_s`. A timeout is reported as "incomplete", never as "clean".
9. **Outputs** go only to the output dir the caller gives (`{out}`), outside the repo or in a gitignored dir. Raw outputs are deleted at the end; only redacted summaries survive.
10. **Exit codes lie.** Non-zero often means "findings" (gitleaks 1, osv-scanner 1, zizmor 11-14, actionlint 1, govulncheck 3). Parse the output file; distinguish tool error, clean and findings.

## Why the policy is this strict (2025-2026 incidents)

- **Security tools became the attack vector.** TeamPCP (19 Mar - 24 Apr 2026) compromised Trivy (GHSA-69fq-xp46-6x23 / CVE-2026-33634): malicious binaries v0.69.4-0.69.6 and 76 of 77 `trivy-action` tags force-pushed. The same actor hijacked the KICS GitHub Action (23 Mar) and then Docker Hub `checkmarx/kics` tags, including v2.1.20 and a fabricated v2.1.21 (22 Apr), and reused stolen tokens against other packages. Fetching "the latest scanner" during an audit is exactly what this campaign exploited, hence installed-only plus a known-bad list.
- **Secret scanners that verify against providers** (trufflehog by default, kingfisher, detect-secrets without `-n`, betterleaks with `-v`/`-a`) send every secret they find to third-party APIs. The registry hard-codes the disable flags; the runner refuses a secret scanner if the flag is missing from its command.
- **Scanners that go online silently.** zizmor switches to online mode with audits whenever `GH_TOKEN`, `GITHUB_TOKEN` or `ZIZMOR_GITHUB_TOKEN` is set, which is common in agent shells. semgrep sends metrics when logged in or using Registry rules; trivy and kics have telemetry or crash reporting; grype, syft and poutine check for updates.
- **Scanners that run project code.** `dotnet list package` evaluates MSBuild (and restores on .NET 10), yarn hands off to the repo-committed `yarnPath` release and plugins, `pip-audit -r` without `--no-deps` builds sdists, Gradle/Maven-based checkers run build scripts, `cargo audit` via `cargo` can hit a repo alias, cargo config is discovered from the cwd. Running a scanner can be the compromise.
- **Repo config can redirect or hide.** A repo `.npmrc`, `.yarnrc.yml` or `nuget.config` decides which host receives the dependency list; older osv-scanner (< 2.7.1) expanded env vars from a repo `.npmrc`.

## Registry contract (what the runner understands)

- Placeholders: `{repo}` (absolute repo root), `{out}` (output dir), `{config:<key>}` (user or project config: `semgrep_rules`, `osv_db`, `govuln_db_url`), and `{files}`: when an arg is exactly `{files}` it expands to the absolute paths matching `applies_if` (standard excludes applied). An unresolved `needs` entry skips the tool with that reason.
- `run.capture`: `"stdout"` or `"stderr"` means the tool writes its report to that stream and the runner saves it to `run.output`; absent means the tool writes `run.output` itself.
- `run.redact_fields`: keys removed recursively before anything reaches the lead.
- Modes of one tool are separate entries (`gitleaks-dir` / `gitleaks-git`; `osv-scanner` / `osv-scanner-dbsync` / `osv-scanner-online`; `govulncheck` / `govulncheck-online`). Run at most one mode per family for SCA.
- `{config:semgrep_rules}` must be an existing local path. Reject `auto`, `p/...`, `r/...` and URLs: they contact the Registry.

## Run order

1. Detect: PATH lookup for every `bins` entry, refuse repo-local paths, run `version_args` once, apply `known_bad_versions`.
2. Filter: keep tools whose `applies_if` matches (with node_modules, vendor, .git and the output dir excluded from matching) and whose `needs` resolve.
3. Run every applicable `network: "none"` tool. Parallel is fine; the history secrets pass is the slow one.
4. Ask the single consent question for the remaining `consent` tools plus the gh api checks.
5. Run the accepted ones, one run each.
6. Redact, then summarise per tool: status, version, counts by rule and severity, suppressions honoured.

Prefer one tool per job: `osv-scanner` over `grype` and `trivy` for SCA, `checkov` over `kics` and `trivy config` for IaC, `semgrep` or `opengrep` (not both), `gitleaks` or `betterleaks` (not both) plus `detect-secrets` as a second opinion.

## Redaction per tool

| Tool | What to strip before the lead sees it |
|---|---|
| gitleaks, betterleaks | `Secret`, `Match` (also in the report, not just stdout) |
| trufflehog | `Raw`, `RawV2`, `ExtraData` |
| detect-secrets | `hashed_secret` (SHA-1 of the secret, brute-forceable when short) |
| bandit | `code` (B105-B107 hits contain the password) |
| any SARIF (semgrep, opengrep, checkov, trivy, kics, gosec, zizmor) | `snippet`, `contextRegion` |
| gh secret scanning | request with `hide_secret=true`; never fetch a single alert without it |

## Consent: one batched question

Before running anything networked, ask once, listing only tools that are installed, applicable and not known-bad. For each: tool and version, exactly what leaves the machine, and to which host (resolve the effective registry from repo config first). Example:

> These installed scanners need network access. Pick any (or none):
> 1. `osv-scanner-dbsync` 2.7.1: downloads vulnerability DB zips from the OSV storage bucket (reveals ecosystems used: npm, PyPI). No package list is sent.
> 2. `npm-audit` 11.6.2: POSTs every package name and version from package-lock.json to registry.npmjs.org (from `.npmrc`).
> 3. `pip-audit` 2.9.0: sends every requirement name and version to pypi.org.
> 4. `trivy` 0.69.3: offline flags, but compromised release history (Mar 2026). Run it?
> 5. `dotnet-vulnerable`: sends the package list to api.nuget.org **and executes project MSBuild files**.
> 6. GitHub settings check: read-only `gh api` calls to api.github.com with your gh token (see below).

Rules: one question, explicit yes per tool, no implied consent from an earlier session, no rerun loops (one run per tool). Declined tools appear in the report as "not run (declined)" with the coverage gap they leave.

## Triage: scanners are candidate generators

1. **Coverage first.** Record per tool: ran / skipped (why) / failed / timed out, version, path, and which suppressions it honoured (`.gitleaks.toml`, `gitleaks:allow`, `# nosec`, `# nosemgrep`, `.semgrepignore`, `osv-scanner.toml`, `.trivyignore`, `.checkov.yaml`, `zizmor.yml`, `.poutine.yml`, `brakeman.ignore`, `auditConfig.ignoreGhsas`). A suppression is itself a review item.
2. **Count, then sample.** Group by rule ID and path. Mass style noise (hadolint DL3xxx pinning, actionlint shellcheck SC2086, bandit B101 asserts, semgrep audit-level rules) is reported as counts per rule; triage a sample only if the rule could be security-relevant.
3. **Dedupe across tools** by file:line plus rule family (gitleaks and trufflehog on the same line are one candidate; osv-scanner and grype on the same package@version are one).
4. **Promote to candidate** only what has a plausible exploit path in this project: reachable code, a real secret type in a tracked or historical file, a dependency actually shipped, a workflow that actually runs on untrusted triggers.
5. **Every kept candidate goes through the verifier panel** like any manually found issue. A scanner hit is never a finding by itself, and the scanner's severity is an input, not the verdict.
6. **Secrets:** a test fixture, an example key or a revoked token is still reported if it is in history, with its status. Never test a secret against its provider to "confirm" it.
7. **SCA:** prefer reachability evidence (govulncheck symbol-level, imports actually used). Unreachable advisories are reported as a count with the upgrade path, not as findings.

## Per-ecosystem quick table

| Ecosystem | Recommended (registry ids) | Offline caveat |
|---|---|---|
| Any repo | `gitleaks-dir`, `gitleaks-git` (or `betterleaks-*`), `detect-secrets`, `semgrep`/`opengrep` with local rules | Secrets pass keeps `dist/` and bundles; SAST excludes them |
| JS/TS (npm, pnpm, yarn, bun) | `osv-scanner` on lockfiles; `npm-audit` / `pnpm-audit` (pnpm >= 11 only) / `yarn-npm-audit` (Berry) | Native audits are always networked; yarn executes the repo release; classic yarn and pnpm <= 10 audits hit a retired endpoint (410) |
| Python | `bandit`, `osv-scanner`, `pip-audit` | pip-audit has no offline mode; only with `--no-deps --disable-pip` |
| Go | `gosec`, `govulncheck` (local DB), `osv-scanner` | Needs modules already in the cache; GOPROXY=off makes missing ones a skip |
| Rust | `cargo-audit`, `cargo-deny`, `osv-scanner` | Needs an existing local RustSec DB; cwd outside the repo |
| Java / Kotlin | `osv-scanner`, `semgrep` | Offline loses transitive resolution for `pom.xml`; no Gradle/Maven runs |
| .NET | `osv-scanner` (`packages.lock.json`), `dotnet-vulnerable` | dotnet evaluates MSBuild and is networked: last resort |
| Ruby | `brakeman` (Rails), `osv-scanner` (`Gemfile.lock`) | Brakeman licence limits commercial SaaS use |
| PHP, Swift, Dart, Elixir | `osv-scanner`, `semgrep` | No native offline audit in the registry |
| Containers | `hadolint`, `checkov`, `grype` (local DB) | grype fails on a DB older than 120h; never pull images |
| IaC (TF, K8s, Helm, CFN, Bicep) | `checkov`; `kics` and `trivy` only with consent | checkov's version check is undocumented, hence consent |
| GitHub Actions / CI | `zizmor --offline`, `actionlint`, `poutine` | zizmor goes online if a token leaks into its env |
| SBOM / inventory | `syft` | Counts only, no vulnerabilities |

## GitHub repository settings (read-only `gh api`, consent required)

These calls use the user's gh token and contact api.github.com, so they are listed in the consent question. Offline workflow review covers most CI risk; these cover settings that live only on GitHub.

Rules: GET only (never `-X`, `-f`, `-F`, which turn a call into a write); always `--jq` to the needed fields; 403/404 means "unknown (no admin)" unless the endpoint defines 404 as disabled. Prefix `repos/{owner}/{repo}`.

| Check | Command |
|---|---|
| Visibility and security features | `gh api repos/{o}/{r} --jq '{private,visibility,default_branch,allow_forking,web_commit_signoff_required,security_and_analysis}'` |
| Rulesets (effective) | `gh api "repos/{o}/{r}/rulesets?includes_parents=true"`; `gh api repos/{o}/{r}/rules/branches/{branch}` |
| Classic branch protection | `gh api repos/{o}/{r}/branches/{branch}/protection` (404 = not protected or no admin) |
| Dependabot alerts on | `gh api repos/{o}/{r}/vulnerability-alerts` (204 enabled, 404 disabled) |
| Dependabot security updates | `gh api repos/{o}/{r}/automated-security-fixes --jq '{enabled,paused}'` |
| Private vulnerability reporting | `gh api repos/{o}/{r}/private-vulnerability-reporting --jq .enabled` |
| Immutable releases | `gh api repos/{o}/{r}/immutable-releases` |
| Dependabot alerts (summary) | `gh api --paginate "repos/{o}/{r}/dependabot/alerts?state=open&per_page=100" --jq 'map({n:.number,sev:.security_advisory.severity,pkg:.dependency.package.name,ghsa:.security_advisory.ghsa_id})'` |
| Code scanning | `gh api "repos/{o}/{r}/code-scanning/alerts?state=open&per_page=100" --jq 'map({n:.number,rule:.rule.id,sev:.rule.security_severity_level,path:.most_recent_instance.location.path})'`; `gh api repos/{o}/{r}/code-scanning/default-setup` |
| Secret scanning alerts | `gh api --paginate "repos/{o}/{r}/secret-scanning/alerts?state=open&per_page=100&hide_secret=true" --jq 'map({n:.number,type:.secret_type,validity,push_protection_bypassed,created_at})'` (**always `hide_secret=true`**: the default response contains the plaintext secret) |
| Actions policy | `gh api repos/{o}/{r}/actions/permissions --jq '{enabled,allowed_actions,sha_pinning_required}'`; `.../actions/permissions/selected-actions` |
| Default GITHUB_TOKEN | `gh api repos/{o}/{r}/actions/permissions/workflow --jq '{default_workflow_permissions,can_approve_pull_request_reviews}'` |
| Fork PR policy | `.../actions/permissions/fork-pr-contributor-approval`; `.../actions/permissions/fork-pr-workflows-private-repos` |
| Self-hosted runners | `gh api repos/{o}/{r}/actions/runners --jq '.runners[]\|{name,os,status,labels:[.labels[].name]}'` |
| Secrets inventory | `gh api repos/{o}/{r}/actions/secrets --jq '.secrets[].name'` |
| Variables inventory | `gh api repos/{o}/{r}/actions/variables --jq '.variables[].name'` (**names only**: the API returns plaintext values) |
| Environments | `gh api repos/{o}/{r}/environments --jq '.environments[]\|{name,protection_rules:[.protection_rules[].type]}'` |
| OIDC subject template | `gh api repos/{o}/{r}/actions/oidc/customization/sub` |
| Webhooks | `gh api repos/{o}/{r}/hooks --jq '.[]\|{id,active,events,insecure_ssl:.config.insecure_ssl}'` (never print `config.url`: hook URLs can embed tokens; derive the host only) |
| Deploy keys | `gh api repos/{o}/{r}/keys --jq '.[]\|{title,read_only,created_at}'` |
| Org caps (if org-owned) | `gh api orgs/{org}/actions/permissions`; `gh api orgs/{org}/actions/permissions/workflow` |

Red flags to carry into candidates: default workflow permissions `write`, Actions allowed to approve PRs, `sha_pinning_required: false` with tag-pinned actions, self-hosted runners on a public repo, write-enabled deploy keys, `insecure_ssl: "1"`, secret scanning or push protection off, open secret-scanning alerts with `validity: active`, no ruleset or protection on the default branch.

Do not list collaborators or commit authors. If roles matter, report counts, never names or emails.
