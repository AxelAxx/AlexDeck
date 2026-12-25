// Shared helpers for the secaudit scripts. Node >= 20.11, no dependencies.
import { spawnSync } from 'node:child_process'
import { existsSync, lstatSync, readFileSync, realpathSync } from 'node:fs'
import { homedir } from 'node:os'
import { isAbsolute, join, relative, resolve } from 'node:path'

// Paths no secaudit agent or script may open. File globs match the basename; globs with a
// slash match the repo-relative path on segment boundaries. Example/template env files are
// allowed: they hold no secrets by convention and auditors need them to see which settings exist.
export const SENSITIVE_GLOBS = [
  '.env', '.env.*', '*.env', '.envrc', '*.pem', '*.key', '*.p12', '*.pfx', '*.jks', '*.keystore',
  'id_rsa*', 'id_dsa*', 'id_ecdsa*', 'id_ed25519*', '*.ppk', '*.age', '*.kdbx', '*.gpg', '*.asc',
  'credentials', 'credentials.json', 'credentials.csv', 'credentials.xml', 'credentials.yml', 'credentials.yaml', 'credentials.ini',
  '*-credentials.json', 'client_secret*.json', 'service-account*.json', '.git-credentials', '.pypirc',
  '.netrc', '_netrc', '.pgpass', '.htpasswd', '*.tfstate', '*.tfstate.*', '*.tfvars',
  '**/secrets/**', '**/.secrets/**', '**/backups/**', '**/.aws/**', '**/.ssh/**', '**/.gnupg/**', '**/.docker/config.json', '**/.kube/config',
]
export const SENSITIVE_ALLOW = [/\.env\.(example|sample|template|dist|defaults)$/i, /\.pub$/i, /\.example$/i]
// Source code inside a "secrets/" or "backups/" folder is the secret-manager or restore logic the
// audit must read; only data files there are treated as sensitive.
const CODE_EXT = /\.(ts|tsx|js|jsx|mjs|cjs|py|go|rs|java|kt|kts|cs|rb|php|swift|c|cc|cpp|h|hpp|scala|ex|exs|dart|vue|svelte|sql|md)$/i

export function globToRegExp(glob) {
  let re = ''
  for (let i = 0; i < glob.length; i++) {
    const ch = glob[i]
    if (ch === '*') {
      if (glob[i + 1] === '*') {
        i++
        if (glob[i + 1] === '/') { re += '(?:.*/)?'; i++ } else re += '.*'
      } else re += '[^/]*'
    } else if (ch === '?') re += '[^/]'
    else re += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&')
  }
  return new RegExp(`^${re}$`, 'i')
}

export function normPath(p) {
  return String(p).replace(/\\/g, '/').replace(/^\.\//, '')
}

// Make an absolute path relative to base when it is inside it, so folder names above the
// repository (D:/backups/app) never make every file look sensitive.
export function relativeTo(path, base) {
  const p = normPath(path)
  if (!base) return p
  const b = normPath(base).replace(/\/+$/, '')
  return p.toLowerCase().startsWith(`${b.toLowerCase()}/`) ? p.slice(b.length + 1) : p
}

export function isSensitive(path, extra = []) {
  const p = normPath(path)
  const base = p.split('/').pop()
  if (SENSITIVE_ALLOW.some((r) => r.test(p))) return false
  return [...SENSITIVE_GLOBS, ...extra].some((g) => {
    const r = globToRegExp(g)
    if (!g.includes('/')) return r.test(base)
    if (g.endsWith('/**') && CODE_EXT.test(base)) return false
    return r.test(p)
  })
}

// Values are replaced, names kept, so a reader still knows what leaked where.
const SECRET_PATTERNS = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{30,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{40,}\b/g,
  /\bglpat-[A-Za-z0-9_-]{20,}\b/g,
  /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/g,
  /\bnpm_[A-Za-z0-9]{30,}\b/g,
  /\bAIza[0-9A-Za-z_-]{35}\b/g,
  /\bsk-(?:ant-|proj-|live_|test_)?[A-Za-z0-9_-]{20,}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
]
const KEYWORD = '(?:api[_-]?key|secret|token|passw(?:or)?d|pwd|client[_-]?secret|access[_-]?key|private[_-]?key|auth)'
const ASSIGN_QUOTED = new RegExp(`(${KEYWORD}["']?\\s*[:=]\\s*["'])([^"'\\s]{8,})(["'])`, 'gi')
// KEY=value (env files, shell) and key: value (YAML) without quotes.
const ASSIGN_BARE = new RegExp(`(\\b[A-Za-z0-9_]*${KEYWORD}[A-Za-z0-9_]*\\s*(?:=|:\\s)\\s*)([^\\s"'#,;]{8,})`, 'gi')

export function redact(text) {
  let count = 0
  let out = String(text)
  for (const re of SECRET_PATTERNS) out = out.replace(re, () => { count++; return '[REDACTED]' })
  out = out.replace(ASSIGN_QUOTED, (_m, a, v, b) => { if (v === '[REDACTED]') return `${a}${v}${b}`; count++; return `${a}[REDACTED]${b}` })
  out = out.replace(ASSIGN_BARE, (m, a, v) => {
    // Leave references and placeholders alone: they are not secrets.
    if (v === '[REDACTED]' || /^(\$|\{|<|process\.env|os\.environ|env\.|\[|true$|false$|null$|string$|required$)/i.test(v)) return m
    count++
    return `${a}[REDACTED]`
  })
  return { text: out, count }
}

export function stripControl(text) {
  // Control and bidi characters in agent output can hide content in terminals and Markdown viewers.
  return String(text).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u200B-\u200F\u202A-\u202E\u2066-\u2069]/g, '')
}

// Records are committed: never leak the user's home path into them.
export function tildify(text) {
  const h = homedir()
  if (!h) return String(text)
  const variants = [h, h.replace(/\\/g, '/'), h.replace(/\\/g, '\\\\')]
  let out = String(text)
  for (const v of variants) out = out.split(v).join('~')
  return out
}

// Deterministic, collision-resistant file stem for ids such as "hunt:api:injection#3".
// FNV-1a keeps it dependency-free and identical in the workflow script, which cannot import.
export function fnv1a(s) {
  let h = 0x811c9dc5
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0 }
  return h.toString(16).padStart(8, '0')
}
export const slug = (s) => `${String(s).replace(/[^A-Za-z0-9._-]+/g, '-').replace(/-+/g, '-').slice(0, 60)}-${fnv1a(String(s))}`

export function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { encoding: 'utf8', shell: false, windowsHide: true, maxBuffer: 64 * 1024 * 1024, ...opts })
  return { code: r.status, stdout: r.stdout || '', stderr: r.stderr || '', error: r.error ? String(r.error.message || r.error) : null }
}

export function git(repo, args) {
  const r = run('git', ['-C', repo, ...args])
  if (r.code !== 0) throw new Error(`git ${args.join(' ')} failed: ${r.stderr.trim() || r.error}`)
  return r.stdout
}

function readJson(path) {
  if (!existsSync(path)) return {}
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch (e) {
    throw new Error(`Invalid JSON in ${path}: ${e.message}`)
  }
}

// User config (~/.claude/secaudit/config.json) is trusted: machine paths such as local scanner
// databases come ONLY from there, because a hostile repo could otherwise point a "network: none"
// tool at an attacker URL or a planted database. Project config (.claude/secaudit.json) is repo
// content: it may add restrictions (sensitive paths) and suggest settings the user confirms.
export function loadConfig(repo) {
  const user = readJson(join(homedir(), '.claude', 'secaudit', 'config.json'))
  const project = readJson(join(repo, '.claude', 'secaudit.json'))
  return {
    record_dir: project.record_dir || user.record_dir || null,
    test_command: project.test_command || null,
    verify_command: project.verify_command || null,
    exclusions: project.exclusions || null,
    language: project.language || null,
    scanner_paths: { ...(user.scanner_paths || {}) },
    sensitive_paths: [...(user.sensitive_paths || []), ...(project.sensitive_paths || [])],
    project_config_present: Object.keys(project).length > 0,
  }
}

// record_dir may come from repo content (.claude/secaudit.json): it must stay inside the repo and
// must not be a symlink, or the record could be written anywhere on disk.
export function safeRecordDir(root, dir) {
  if (!dir) return null
  const abs = resolve(root, dir)
  const rel = relative(root, abs)
  if (!rel || rel.startsWith('..') || isAbsolute(rel)) throw new Error(`record_dir must be a folder inside the repo: ${dir}`)
  if (existsSync(abs) && lstatSync(abs).isSymbolicLink()) throw new Error(`record_dir is a symlink: ${dir}`)
  if (existsSync(abs) && relative(realpathSync(root), realpathSync(abs)).startsWith('..')) throw new Error(`record_dir resolves outside the repo: ${dir}`)
  return normPath(rel)
}

export function parseArgs(argv) {
  const out = { _: [] }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a.startsWith('--')) {
      const key = a.slice(2)
      const next = argv[i + 1]
      if (next === undefined || next.startsWith('--')) out[key] = true
      else { out[key] = next; i++ }
    } else out._.push(a)
  }
  return out
}
