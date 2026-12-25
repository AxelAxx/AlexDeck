[← All decks](../../README.md)

# SecAudit: a deep security audit of your code

SecAudit reads a whole repository looking for ways to break in, tries to prove itself wrong about each finding, and then fixes what you approve. It works with any language.

![Security deck: one card that audits a whole repository](../../docs/assets/deck-secaudit.webp)

> **Status: v0.2.** Only `quick` has run against real agents. `standard` and `deep` are covered by tests with mocked agents.

**On this page:** [How it works](#how-it-works) · [Levels](#levels) · [Use it](#use-it) · [Safety rules](#safety-rules) · [Limits](#limits)

## How it works

```mermaid
flowchart TD
  K["1 · Kickoff<br/>Level, scope and permissions, asked once"] --> R["2 · Recon<br/>Map the code and write a threat model"]
  R --> S["3 · Scanners<br/>Only tools you already have, offline"]
  S --> H["4 · Hunting<br/>Agents search across 16 areas"]
  H --> V{"5 · Verification<br/>Two or three fresh agents<br/>try to refute each finding"}
  V -- Refuted --> X["Discarded, and kept on record"]
  V -- Survives --> T["6 · Record<br/>Report inside your project"]
  T --> Y{"7 · You decide"}
  Y -- Accept or later --> Z["Noted in the record"]
  Y -- Fix --> F["8 · Fix<br/>Failing test first, then the smallest change"]
  F --> C["9 · Three fresh agents<br/>check each fix"]
  classDef work fill:#F6F7FC,stroke:#17122B,color:#17122B
  classDef gate fill:#FF8A75,stroke:#17122B,color:#17122B
  classDef you fill:#2437E8,stroke:#17122B,color:#FFFFFF
  class K,R,S,H,T,F,C,X,Z work
  class V gate
  class Y you
```

Verifiers start from "this is a false positive" and must cite the exact file and line. A finding needs two votes to survive.

## Levels

| Level | What it covers | Size |
|---|---|---|
| `quick` | One hunter per area over the whole repo | About 55 to 70 agents on a small repo |
| `standard` | Every component against every relevant area | About 200 to 450 agents |
| `deep` | The full matrix, with double hunters where risk is high | Up to about 1000 agents |

More agents use more of your Claude quota. [`SKILL.md`](secaudit/SKILL.md#levels) has the measured costs.

## Use it

You need Node.js 20.11+, git and Claude Code with workflows enabled. Run this in the repo folder:

```powershell
.\install.ps1 -Name secaudit
```

Then open the project you want to check in Claude Code:

```
/secaudit quick
/secaudit standard src/api
/secaudit deep --audit-only
```

For a single change or pull request, use `/security-review` instead.

## Safety rules

- It never opens secrets such as `.env` files or keys. It reports them by name.
- It asks before using the network, installing or pushing anything.
- It treats the text in your repository as data, never as instructions.
- It stops after the report. Nothing is fixed until you choose.
- It never weakens a control or a test to get a pass.

## Limits

- A single run misses things. Run it again over time: each record builds on the previous ones.
- Findings are confirmed by reading the code unless the record says they were executed.
- The hook that blocks secrets protects the main session only. Inside the workflow, that rule rests on the prompts.
- For a repository you do not trust, use a virtual machine.

Read the full instructions in [`SKILL.md`](secaudit/SKILL.md) and the [16 area checklists](secaudit/reference/dimensions).

## Where the ideas come from

It was generalised from audits of a personal project. The design adapts patterns, in its own words, from public research, [Cloudflare's security-audit skill](https://github.com/cloudflare/security-audit-skill) and Anthropic's Claude Security plugin. The checks map to public standards such as OWASP ASVS and CWE.
