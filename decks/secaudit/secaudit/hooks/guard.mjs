#!/usr/bin/env node
// secaudit PreToolUse guard. Registered by the skill's frontmatter when /secaudit runs and
// active for the rest of that session. Prose rules are not enforcement; this is.
//   deny: reading sensitive files (env, keys, credential stores, backups), dumping the
//         environment, git hook bypasses
//   ask:  network tools, package installs/runners, git network operations, any gh command
// It is a guard rail against mistakes and casual injection, not a sandbox: a determined
// obfuscated command (variables, encodings) can get past a text check. The record says so.
// Escape hatch for the human only: start Claude Code with SECAUDIT_GUARD=off.
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { isSensitive, relativeTo } from '../scripts/lib.mjs'

// Basename-level secret names, including shell globs such as `.env*` or `*.pem`.
const SENSITIVE_TOKEN = /(^|[\s"'=/\\:(,*])(\.env(?!\.(example|sample|template|dist|defaults)\b)(\.[\w*-]+)?\*?|\.envrc|[\w.*-]*\.(pem|key|p12|pfx|jks|keystore|ppk|age|kdbx|tfstate|tfvars)|id_(rsa|dsa|ecdsa|ed25519)(?!\.pub)\*?|\.netrc|_netrc|\.pgpass|\.htpasswd|\.git-credentials|\.pypirc|credentials\.(json|csv|xml|ya?ml|ini))(?=$|[\s"';|&)<>,*])/i
const SECRET_VAR = /\$(?:env:|\{)?[A-Za-z0-9_]*(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL)[A-Za-z0-9_]*/i
const WRAPPERS = new Set(['sudo', 'command', 'exec', 'nohup', 'time', 'nice', 'env', 'call'])
const READERS = new Set(['cat', 'tac', 'type', 'gc', 'get-content', 'head', 'tail', 'less', 'more', 'sed', 'awk', 'gawk', 'cut', 'sort', 'uniq', 'nl', 'wc', 'cp', 'copy', 'copy-item', 'cpi', 'mv', 'move', 'move-item', 'base64', 'xxd', 'od', 'hexdump', 'strings', 'certutil', 'openssl', 'gpg', 'source', '.', 'import-csv', 'diff', 'cmp', 'comm', 'tee', 'zip', 'tar', '7z', 'xargs'])
const GREPPERS = new Set(['grep', 'egrep', 'fgrep', 'rg', 'ag', 'ack', 'findstr', 'select-string', 'sls'])
const PATTERN_FLAGS = new Set(['-e', '--regexp', '-pattern'])
const INTERPRETERS = { node: ['-e', '--eval', '-p', '--print'], python: ['-c'], python3: ['-c'], py: ['-c'], ruby: ['-e'], perl: ['-e', '-E'], bash: ['-c'], sh: ['-c'], zsh: ['-c'], pwsh: ['-command', '-c'], powershell: ['-command', '-c'], cmd: ['/c', '/k'] }
const SHELLS = new Set(['bash', 'sh', 'zsh', 'pwsh', 'powershell', 'cmd'])

const ASK = [
  [/^(curl|wget|invoke-webrequest|iwr|invoke-restmethod|irm|start-bitstransfer|nc|ncat|telnet|ftp|scp|sftp|rsync|ssh)\b/, 'network access'],
  [/^(npm|pnpm|yarn|bun)\s+(i|install|ci|add|update|up|upgrade|dlx|exec|x|create|init|publish)\b/, 'package install or remote package execution'],
  [/^(npx|pnpx|bunx|uvx|pipx)\b/, 'runs a package fetched from a registry'],
  [/^(pip3?|python3?\s+-m\s+pip|py\s+-m\s+pip|uv\s+pip|uv\s+tool|uv)\s+(install|add|sync|run)\b/, 'Python package install/run'],
  [/^(cargo|go|gem|dotnet|composer|brew|winget|choco|scoop|apt|apt-get|dnf|yum|pacman|snap|apk)\s+(install|get|add|tool\s+install|require|restore)\b/, 'package install'],
  [/^(docker\s+(run|pull|build|compose|push)|podman\s+(run|pull|build|push))\b/, 'container pull/run'],
  [/^git\s+(push|fetch|pull|clone|ls-remote|submodule\s+update|remote\s+(add|set-url))\b/, 'git network operation'],
  [/^git\s+config\s+--(global|system)\b/, 'changes global git config'],
  [/^gh\b.*secret-scanning(?!.*hide_secret=true)/, 'secret-scanning API without hide_secret=true returns plaintext secrets'],
  [/^gh\b/, 'GitHub CLI (may read private data or change something on GitHub)'],
]

function projectExtras(cwd) {
  try {
    const p = join(cwd || process.cwd(), '.claude', 'secaudit.json')
    if (!existsSync(p)) return []
    const cfg = JSON.parse(readFileSync(p, 'utf8'))
    return Array.isArray(cfg.sensitive_paths) ? cfg.sensitive_paths : []
  } catch { return [] }
}

// Split on unquoted | ; & and newlines. Good enough for a guard; not a shell parser.
export function splitSegments(cmd) {
  const segs = []
  let cur = ''
  let q = null
  for (const ch of String(cmd)) {
    if (q) { cur += ch; if (ch === q) q = null; continue }
    if (ch === '"' || ch === "'") { q = ch; cur += ch; continue }
    if ('|;&\n\r'.includes(ch)) { if (cur.trim()) segs.push(cur.trim()); cur = ''; continue }
    cur += ch
  }
  if (cur.trim()) segs.push(cur.trim())
  return segs
}

export function tokenize(seg) {
  const toks = []
  let cur = ''
  let quoted = false
  let q = null
  let has = false
  for (const ch of seg) {
    if (q) { if (ch === q) q = null; else cur += ch; continue }
    if (ch === '"' || ch === "'") { q = ch; quoted = true; has = true; continue }
    if (/\s/.test(ch)) { if (has) toks.push({ text: cur, quoted }); cur = ''; quoted = false; has = false; continue }
    cur += ch
    has = true
  }
  if (has) toks.push({ text: cur, quoted })
  return toks
}

const strip = (t) => t.replace(/^(\d*[<>]+|\$\(|@\(|[(`{])+/, '').replace(/[)`},]+$/, '')
const headName = (t) => strip(t).replace(/\\/g, '/').split('/').pop().toLowerCase().replace(/\.(exe|cmd|bat|ps1)$/, '')

function tokenSensitive(raw, cwd, extra) {
  const t = strip(raw)
  if (!t) return false
  const parts = [t]
  // --file=.env, KEY=path
  if (t.includes('=')) parts.push(t.slice(t.indexOf('=') + 1))
  return parts.some((p) => {
    if (SENSITIVE_TOKEN.test(p)) return true
    const rel = relativeTo(p, cwd)
    if (isSensitive(rel, extra)) return true
    // Globs: `.env*` must count as `.env`.
    return /[*?]/.test(rel) && (isSensitive(rel.replace(/[*?]/g, ''), extra) || isSensitive(rel.replace(/[*?]/g, 'x'), extra))
  })
}

function analyse(seg, cwd, extra) {
  const toks = tokenize(seg)
  let h = 0
  while (h < toks.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(toks[h].text) || (WRAPPERS.has(headName(toks[h].text)) && h + 1 < toks.length) || toks[h].text === '&')) h++
  const head = h < toks.length ? headName(toks[h].text) : ''
  const args = toks.slice(h + 1)
  const sub = args.find((a) => !a.text.startsWith('-'))?.text.toLowerCase() || ''
  const text = [head, ...args.map((a) => a.text)].join(' ')
  return { toks, h, head, args, sub, text, envPrefix: toks.slice(0, h).map((t) => t.text) }
}

// Listing or checking existence is how the audit reports sensitive files without reading them.
function listingOnly(a) {
  const flags = a.args.map((x) => x.text.toLowerCase())
  if (['ls', 'dir', 'get-childitem', 'gci', 'test-path', 'test', '['].includes(a.head)) return true
  if (a.head === 'find') return !flags.some((f) => /^-(exec|execdir|ok|okdir|delete|fprint|fls|printf)$/.test(f))
  if (a.head !== 'git') return false
  if (['ls-files', 'check-ignore', 'status'].includes(a.sub)) return true
  if (a.sub === 'log') {
    const summary = flags.some((f) => /^--(name-only|name-status|stat|oneline|shortstat|numstat)$/.test(f))
    const content = flags.some((f) => /^(-p|--patch|-u|--unified.*|--word-diff.*|--ext-diff|--output.*|--format.*%[^n]|--pretty.*%[^n])$/.test(f))
    return summary && !content
  }
  return false
}

function envDump(a) {
  const words = a.args.map((x) => x.text)
  if (a.head === 'printenv') return true
  if (a.head === 'env' && words.every((w) => w.startsWith('-'))) return true
  if (a.head === 'set' && words.length === 0) return true
  if (['export', 'declare', 'typeset'].includes(a.head) && words.every((w) => w.startsWith('-'))) return true
  if (['get-childitem', 'gci', 'dir', 'ls', 'get-item', 'gi', 'get-content', 'gc', 'cat', 'type'].includes(a.head) && words.some((w) => /^env:[\\/]?(\*)?$/i.test(w) || /^env:.*(TOKEN|SECRET|PASS|KEY|CREDENTIAL)/i.test(w))) return true
  return a.toks.some((t) => /\[(System\.)?Environment\]::GetEnvironmentVariables|\/proc\/[^/\s]+\/environ/i.test(t.text) || SECRET_VAR.test(t.text))
}

function hookBypass(a) {
  if (a.envPrefix.some((e) => /^(HUSKY=0|HUSKY_SKIP_HOOKS=1|SKIP_HOOKS=1|LEFTHOOK=0)$/i.test(e))) return 'disables git hooks through the environment'
  if (a.head !== 'git') return null
  const words = a.args.map((x) => x.text)
  if (words.includes('--no-verify')) return 'never bypass git hooks (--no-verify)'
  if (a.sub === 'commit' && words.some((w) => /^-[a-zA-Z]*n[a-zA-Z]*$/.test(w))) return 'git commit -n bypasses hooks'
  const ci = words.findIndex((w) => /^core\.hookspath/i.test(w) || /^core\.hookspath=/i.test(w.replace(/^-c/, '')))
  if (words.some((w, i) => w === '-c' && /^core\.hookspath=/i.test(words[i + 1] || ''))) return 'never override core.hooksPath'
  if (ci >= 0 && a.sub === 'config') {
    const readOnly = words.some((w) => /^--(get|get-all|get-regexp|list)$|^-l$/.test(w)) || ci === words.length - 1
    if (!readOnly) return 'never change core.hooksPath'
  }
  return null
}

function sensitiveArgs(a, cwd, extra) {
  if (READERS.has(a.head)) return a.args.some((x) => tokenSensitive(x.text, cwd, extra))
  let candidates = a.args
  if (GREPPERS.has(a.head) || (a.head === 'git' && a.sub === 'grep')) {
    const list = a.head === 'git' ? a.args.slice(a.args.findIndex((x) => x.text === 'grep') + 1) : a.args
    const pIdx = list.findIndex((x) => PATTERN_FLAGS.has(x.text.toLowerCase()))
    const patterns = new Set(pIdx >= 0 ? list.filter((_x, i) => i > 0 && PATTERN_FLAGS.has(list[i - 1].text.toLowerCase())) : [list.find((x) => !x.text.startsWith('-'))].filter(Boolean))
    candidates = list.filter((x) => !patterns.has(x))
  }
  // Quoted text with spaces is prose (commit messages, echo); quoted single words may be paths.
  return candidates.some((x) => !(x.quoted && /\s/.test(x.text)) && tokenSensitive(x.text, cwd, extra))
}

function inlineCode(a) {
  const flags = INTERPRETERS[a.head]
  if (!flags) return null
  const i = a.args.findIndex((x) => flags.includes(x.text.toLowerCase()))
  if (i < 0) return a.args.some((x) => /^-enc(odedcommand)?$/i.test(x.text)) ? { encoded: true } : null
  return { code: a.head === 'cmd' ? a.args.slice(i + 1).map((x) => x.text).join(' ') : a.args[i + 1]?.text || '' }
}

export function decideCommand(cmd, cwd, extra, depth = 0) {
  const segs = splitSegments(cmd).map((s) => analyse(s, cwd, extra))
  const single = segs.length === 1
  for (const a of segs) {
    const bypass = hookBypass(a)
    if (bypass) return ['deny', `secaudit guard: ${bypass}.`]
    if (envDump(a)) return ['deny', 'secaudit guard: do not print environment variables; they may hold secrets.']
    if (/^(gitleaks|betterleaks|trufflehog|detect-secrets)$/.test(a.head) && a.args.some((x) => x.text === '--no-redact')) return ['deny', 'secaudit guard: secret scanners must redact.']
    if (!(single && listingOnly(a)) && sensitiveArgs(a, cwd, extra)) {
      return ['deny', 'secaudit guard: the command touches a sensitive file (env, key, credential store or backup). List or test existence only (git ls-files, Test-Path).']
    }
    const inline = inlineCode(a)
    if (inline?.encoded) return ['ask', 'secaudit guard: encoded command cannot be inspected. Approve only if you asked for this.']
    if (inline && SENSITIVE_TOKEN.test(inline.code)) return ['deny', 'secaudit guard: inline code references a sensitive file.']
    if (inline && SHELLS.has(a.head) && depth < 3) {
      const inner = decideCommand(inline.code, cwd, extra, depth + 1)
      if (inner?.[0] === 'deny') return inner
    }
  }
  for (const a of segs) {
    for (const [re, why] of ASK) if (re.test(a.text)) return ['ask', `secaudit guard: ${why}. Approve only if you asked for this.`]
    const inline = inlineCode(a)
    if (inline?.code && SHELLS.has(a.head) && depth < 3) {
      const inner = decideCommand(inline.code, cwd, extra, depth + 1)
      if (inner) return inner
    }
  }
  return null
}

export function decide(input) {
  if (process.env.SECAUDIT_GUARD === 'off') return null
  const tool = input.tool_name
  const ti = input.tool_input || {}
  const cwd = input.cwd || process.cwd()
  const extra = projectExtras(cwd)
  const sensitivePath = (p) => isSensitive(relativeTo(p, cwd), extra)
  if (['Read', 'Edit', 'Write', 'NotebookEdit', 'NotebookRead'].includes(tool)) {
    const p = ti.file_path || ti.notebook_path || ti.path
    if (p && sensitivePath(p)) return ['deny', `secaudit guard: ${p} is a sensitive file (secrets, keys or backups). Report its existence and git status instead of opening it.`]
    return null
  }
  if (tool === 'Grep' || tool === 'Glob') {
    const p = ti.path || ''
    if (p && sensitivePath(p)) return ['deny', `secaudit guard: ${p} is a sensitive path; do not search inside it.`]
    if (tool === 'Grep' && ti.glob && tokenSensitive(ti.glob, cwd, extra)) return ['deny', 'secaudit guard: do not grep inside sensitive files.']
    return null
  }
  if (tool === 'Bash' || tool === 'PowerShell') return decideCommand(String(ti.command || ''), cwd, extra)
  return null
}

async function main() {
  let raw = ''
  for await (const chunk of process.stdin) raw += chunk
  // Windows PowerShell 5.1 prefixes piped text with a BOM.
  raw = raw.replace(/^﻿/, '')
  let result
  try {
    result = decide(JSON.parse(raw || '{}'))
  } catch (e) {
    // Fail towards a human decision, never silently allow on a parsing bug.
    result = ['ask', `secaudit guard could not parse the tool call (${e.message}).`]
  }
  if (!result) return
  process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: result[0], permissionDecisionReason: result[1] } }))
}

if (process.argv[1] && process.argv[1].replace(/\\/g, '/').endsWith('hooks/guard.mjs')) main()
