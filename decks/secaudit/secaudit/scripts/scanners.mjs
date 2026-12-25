#!/usr/bin/env node
// Detect and run deterministic scanners that are ALREADY installed. Never installs anything.
//   node scanners.mjs detect <repo>
//   node scanners.mjs run <repo> --out <dir> --tools id1,id2 [--allow-network id3,id4]
// Network-capable tools (registry "network": "consent") run only if listed in --allow-network,
// which the lead passes only after the user agreed for that tool.
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join, resolve, sep } from 'node:path'
import { git, globToRegExp, loadConfig, normPath, parseArgs, redact, run } from './lib.mjs'

const REGISTRY = JSON.parse(readFileSync(join(import.meta.dirname, '..', 'scanners.json'), 'utf8'))
const WIN = process.platform === 'win32'

export function cleanEnv(extra = {}) {
  const env = { ...process.env }
  for (const k of REGISTRY.strip_env || []) delete env[k]
  const pats = (REGISTRY.strip_env_patterns || []).map(globToRegExp)
  for (const k of Object.keys(env)) if (pats.some((r) => r.test(k))) delete env[k]
  // Belt and braces: drop anything that looks like a credential.
  for (const k of Object.keys(env)) if (/(TOKEN|SECRET|PASSWORD|API_KEY|ACCESS_KEY|PRIVATE_KEY)/i.test(k)) delete env[k]
  // Package-manager shims (corepack, pnpm self-management) would otherwise download a version
  // pinned by the audited repo's package.json.
  return { ...env, npm_config_manage_package_manager_versions: 'false', COREPACK_ENABLE_NETWORK: '0', COREPACK_ENABLE_DOWNLOAD_PROMPT: '0', ...extra }
}

// Every scanner process starts in an empty directory outside the repo and the run dir:
// tools load config files (.semgrepignore, .trivy.yaml, .npmrc, package.json "packageManager")
// from their cwd, and the audited repo's copies are attacker-controlled.
export function withTempCwd(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'secaudit-'))
  try { return fn(dir) } finally { rmSync(dir, { recursive: true, force: true }) }
}

export function findOnPath(bin, repo) {
  const repoNorm = resolve(repo).toLowerCase() + sep
  const dirs = (process.env.PATH || '').split(delimiter).filter(Boolean)
  // Only real executables: .cmd/.bat shims run through cmd.exe, which would need shell: true
  // and re-parse arguments. Tools installed only as shims are reported as not found.
  const names = WIN ? [`${bin}.exe`] : [bin]
  for (const d of dirs) {
    const dr = resolve(d)
    // A scanner shipped inside the audited repo is attacker-controlled code.
    if ((dr.toLowerCase() + sep).startsWith(repoNorm) || /node_modules[\\/]\.bin/i.test(dr)) continue
    for (const n of names) {
      const p = join(dr, n)
      try { if (existsSync(p) && statSync(p).isFile()) return p } catch { /* unreadable PATH entry */ }
    }
  }
  return null
}

export function substitute(value, ctx) {
  const missing = []
  const out = String(value).replace(/\{(repo|out|config:[A-Za-z0-9_.-]+)\}/g, (_m, key) => {
    if (key === 'repo') return ctx.repo
    if (key === 'out') return ctx.out
    const v = ctx.config[key.slice(7)]
    if (!v) { missing.push(key); return '' }
    return v
  })
  return { out, missing }
}

function applies(tool, files) {
  const pats = tool.applies_if || ['*']
  if (pats.includes('*')) return true
  const res = pats.map(globToRegExp)
  return files.some((f) => res.some((r) => r.test(f) || r.test(`/${f}`)))
}

function versionOf(tool, path) {
  const r = withTempCwd((cwd) => run(path, tool.version_args || ['--version'], { cwd, timeout: 20000, env: cleanEnv() }))
  const text = `${r.stdout}\n${r.stderr}`
  const m = text.match(new RegExp(tool.version_regex || '(\\d+\\.\\d+\\.\\d+)'))
  return m ? m[1] : null
}

export function detect(repo) {
  const top = git(repo, ['rev-parse', '--show-toplevel']).trim()
  const files = git(top, ['ls-files', '-z']).split('\0').filter(Boolean).map(normPath)
  const cfg = loadConfig(top)
  return REGISTRY.tools.map((t) => {
    const path = t.bins.map((b) => findOnPath(b, top)).find(Boolean) || null
    const version = path ? versionOf(t, path) : null
    const needs = (t.run && t.run.needs) || []
    const missingConfig = needs.map((n) => n.replace(/^config:/, '')).filter((k) => !cfg.scanner_paths[k] || (k === 'semgrep_rules' && !localRulesOk(cfg.scanner_paths[k])))
    return {
      id: t.id, category: t.category, found: Boolean(path), path, version,
      applies: applies(t, files), network: t.network, network_note: t.network_note || null,
      known_bad: Boolean(version && (t.known_bad_versions || []).includes(version)),
      missing_config: missingConfig, status: t.status || 'active', notes: t.notes || null,
    }
  })
}

const EXCLUDED_DIRS = /(^|\/)(node_modules|vendor|dist|build|\.git|\.secaudit|\.venv|venv)\//

// Remove secret-bearing keys (and SARIF snippets) before anything reaches the lead.
export function dropFields(value, keys) {
  if (Array.isArray(value)) return value.map((v) => dropFields(v, keys))
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).filter(([k]) => !keys.includes(k)).map(([k, v]) => [k, dropFields(v, keys)]))
  }
  return value
}

export function sanitizeOutput(text, keys) {
  const strip = [...keys, 'snippet', 'contextRegion']
  const trimmed = text.trim()
  let out = text
  try {
    out = `${JSON.stringify(dropFields(JSON.parse(trimmed), strip), null, 1)}\n`
  } catch {
    // JSON Lines (trufflehog, cargo-deny) or plain text.
    out = text.split(/\r?\n/).map((l) => {
      if (!l.trim().startsWith('{')) return l
      try { return JSON.stringify(dropFields(JSON.parse(l), strip)) } catch { return l }
    }).join('\n')
  }
  return redact(out)
}

// Directory scanners (gitleaks dir) walk the run folder too: its copies of the skill's
// reference files are not the project's code, so their results are dropped.
export function dropRunDirResults(text) {
  let data
  try { data = JSON.parse(text) } catch { return text }
  if (!Array.isArray(data)) return text
  const kept = data.filter((e) => !(e && typeof e.File === 'string' && /(^|[\\/])\.secaudit[\\/]/.test(e.File)))
  return kept.length === data.length ? text : JSON.stringify(kept, null, 2)
}

// Registry rules (auto, p/..., URLs) would contact semgrep.dev and send metrics.
export function localRulesOk(path) {
  return Boolean(path) && !/^(auto|p\/|r\/|https?:)/i.test(path) && existsSync(path)
}

export function runTools(repo, out, ids, allowNetwork, allowExec = []) {
  const top = git(repo, ['rev-parse', '--show-toplevel']).trim()
  const cfg = loadConfig(top)
  const files = git(top, ['ls-files', '-z']).split('\0').filter(Boolean).map(normPath)
  const found = Object.fromEntries(detect(top).map((d) => [d.id, d]))
  mkdirSync(out, { recursive: true })
  const results = []
  for (const id of ids) {
    const t = REGISTRY.tools.find((x) => x.id === id)
    const d = found[id]
    const skip = (why) => results.push({ id, ran: false, skipped_reason: why })
    if (!t) { skip('unknown tool id'); continue }
    if (!d.found) { skip('not installed'); continue }
    if (d.known_bad) { skip(`version ${d.version} is a known compromised release: do not run it, tell the user`); continue }
    if (!d.applies) { skip('no matching files in repo'); continue }
    if (t.network !== 'none' && !allowNetwork.includes(id)) { skip(`contacts the network (${t.network_note || 'see registry'}); needs the user's consent`); continue }
    if (/EXECUTES PROJECT TOOLING/i.test(t.notes || '') && !allowExec.includes(id)) { skip('executes project tooling (see registry notes); needs the user\'s explicit consent via --allow-exec'); continue }
    if ((t.run.needs || []).includes('config:semgrep_rules') && !localRulesOk(cfg.scanner_paths.semgrep_rules)) { skip('semgrep_rules must be an existing local path (registry rules contact semgrep.dev)'); continue }
    const ctx = { repo: top, out: resolve(out), config: cfg.scanner_paths }
    const targetFiles = files.filter((f) => !EXCLUDED_DIRS.test(`/${f}`) && (t.applies_if || []).some((p) => globToRegExp(p).test(f) || globToRegExp(p).test(`/${f}`))).map((f) => join(top, f))
    const args = t.run.args.flatMap((x) => (x === '{files}' ? targetFiles.map((f) => ({ out: f, missing: [] })) : [substitute(x, ctx)]))
    const env = Object.fromEntries(Object.entries(t.run.env || {}).map(([k, v]) => [k, substitute(v, ctx)]))
    const outFile = t.run.output ? substitute(t.run.output, ctx) : { out: join(ctx.out, `${id}.txt`), missing: [] }
    // TruffleHog's default verifies found secrets against the providers: that sends them out.
    if (/trufflehog/i.test(id) && !args.some((x) => x.out === '--no-verification')) { skip('trufflehog without --no-verification would send secrets to providers'); continue }
    const missing = [...args, ...Object.values(env), outFile].flatMap((x) => x.missing)
    if (missing.length) { skip(`needs config: ${[...new Set(missing)].join(', ')} in ~/.claude/secaudit/config.json scanner_paths`); continue }
    const started = process.hrtime.bigint()
    const r = withTempCwd((cwd) => run(d.path, args.map((x) => x.out), {
      cwd,
      timeout: (t.run.timeout_s || 600) * 1000,
      env: cleanEnv(Object.fromEntries(Object.entries(env).map(([k, v]) => [k, v.out]))),
    }))
    const seconds = Number(process.hrtime.bigint() - started) / 1e9
    let redactions = 0
    const captured = t.run.capture === 'stderr' ? r.stderr : t.run.capture === 'stdout' ? r.stdout : null
    if (captured !== null) writeFileSync(outFile.out, captured)
    else if (!existsSync(outFile.out) && r.stdout) writeFileSync(outFile.out, r.stdout)
    if (existsSync(outFile.out)) {
      const red = sanitizeOutput(readFileSync(outFile.out, 'utf8'), t.run.redact_fields || [])
      redactions += red.count
      writeFileSync(outFile.out, dropRunDirResults(red.text))
    }
    const errText = redact(t.run.capture === 'stderr' ? '' : r.stderr.slice(-4000))
    redactions += errText.count
    results.push({ id, ran: true, version: d.version, code: r.code, timed_out: r.error && /ETIMEDOUT/.test(r.error), output: normPath(outFile.out), format: t.run.format, seconds: Math.round(seconds), redactions, stderr_tail: errText.text.trim().split('\n').slice(-5).join('\n') })
  }
  writeFileSync(join(out, 'summary.json'), JSON.stringify(results, null, 2))
  return results
}

if (process.argv[1] && process.argv[1].endsWith('scanners.mjs')) {
  const a = parseArgs(process.argv.slice(2))
  const [cmd, repo] = a._
  if (cmd === 'detect') {
    process.stdout.write(`${JSON.stringify(detect(resolve(repo || '.')), null, 2)}\n`)
  } else if (cmd === 'run') {
    if (!a.out || !a.tools) throw new Error('usage: run <repo> --out <dir> --tools a,b [--allow-network c] [--allow-exec d]')
    const list = (s) => (typeof s === 'string' ? s.split(',').map((x) => x.trim()).filter(Boolean) : [])
    process.stdout.write(`${JSON.stringify(runTools(resolve(repo || '.'), resolve(a.out), list(a.tools), list(a['allow-network']), list(a['allow-exec'])), null, 2)}\n`)
  } else {
    process.stderr.write('usage: node scanners.mjs detect <repo> | run <repo> --out <dir> --tools a,b [--allow-network c]\n')
    process.exit(2)
  }
}
