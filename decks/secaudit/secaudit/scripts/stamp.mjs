#!/usr/bin/env node
// Deterministic facts about the target repo, and (with --init) the run directory.
// Usage: node stamp.mjs <repo> [--init --skill-dir <dir>]
// Prints JSON. Never opens sensitive files: they are reported by name only.
import { cpSync, existsSync, lstatSync, mkdirSync, readdirSync, statSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { SENSITIVE_GLOBS, git, isSensitive, loadConfig, normPath, parseArgs, safeRecordDir } from './lib.mjs'

const MANIFESTS = [
  'package.json', 'package-lock.json', 'pnpm-lock.yaml', 'pnpm-workspace.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb', '.npmrc',
  'requirements.txt', 'pyproject.toml', 'poetry.lock', 'uv.lock', 'Pipfile.lock', 'setup.py',
  'go.mod', 'go.sum', 'Cargo.toml', 'Cargo.lock', 'pom.xml', 'build.gradle', 'build.gradle.kts', 'gradle.lockfile',
  'packages.lock.json', 'Directory.Packages.props', 'composer.json', 'composer.lock', 'Gemfile', 'Gemfile.lock',
  'Package.swift', 'Package.resolved', 'Podfile.lock', 'pubspec.lock', 'mix.lock',
  'Dockerfile', 'docker-compose.yml', 'docker-compose.yaml', 'compose.yaml', 'Chart.yaml', 'kustomization.yaml',
  '.gitlab-ci.yml', 'Jenkinsfile', 'azure-pipelines.yml', 'bitbucket-pipelines.yml',
]
const AGENT_CONFIG = [/^\.claude\//, /^\.mcp\.json$/, /(^|\/)CLAUDE\.md$/, /(^|\/)AGENTS\.md$/, /^\.cursor\//, /^\.cursorrules$/, /^\.vscode\//, /^\.github\/copilot-instructions\.md$/, /^\.windsurf/, /^\.continue\//, /^\.gemini\//]
const RECORD_DIRS = ['docs/auditorias', 'docs/audits', 'docs/security/audits', 'docs/security-audits', 'security/audits', 'audits']
const EXT = (p) => (p.includes('.') ? p.split('.').pop().toLowerCase() : '(none)')

const a = parseArgs(process.argv.slice(2))
const repo = resolve(a._[0] || '.')
const top = git(repo, ['rev-parse', '--show-toplevel']).trim()
const cfg = loadConfig(top)

const tracked = git(top, ['ls-files', '-z']).split('\0').filter(Boolean).map(normPath)
const untracked = git(top, ['ls-files', '-z', '--others', '--exclude-standard']).split('\0').filter(Boolean).map(normPath)
const ignored = git(top, ['ls-files', '-z', '--others', '--ignored', '--exclude-standard', '--directory']).split('\0').filter(Boolean).map(normPath)
const files = [...tracked, ...untracked]

const topDirs = [...new Set(files.filter((f) => f.includes('/')).map((f) => f.split('/')[0]))].sort()
const byExt = {}
for (const f of files) byExt[EXT(f)] = (byExt[EXT(f)] || 0) + 1
const head = (() => { try { return git(top, ['rev-parse', 'HEAD']).trim() } catch { return null } })()
const status = git(top, ['status', '--porcelain']).trim()
const branch = (() => { try { return git(top, ['rev-parse', '--abbrev-ref', 'HEAD']).trim() } catch { return null } })()

function refuseSymlink(path) {
  if (existsSync(path) && lstatSync(path).isSymbolicLink()) throw new Error(`Refusing to write through a symlink: ${path}`)
}

const recordDir = safeRecordDir(top, cfg.record_dir) || RECORD_DIRS.find((d) => existsSync(join(top, d)) && !lstatSync(join(top, d)).isSymbolicLink()) || null
const priorRecords = recordDir && existsSync(join(top, recordDir))
  ? readdirSync(join(top, recordDir)).filter((f) => /\.(md|json)$/i.test(f) && f.toLowerCase() !== 'readme.md').sort()
  : []

const stamp = {
  repo: top,
  branch,
  commit: head,
  dirty: status.length > 0,
  files: { tracked: tracked.length, untracked: untracked.length, by_extension: Object.fromEntries(Object.entries(byExt).sort((x, y) => y[1] - x[1]).slice(0, 25)) },
  top_dirs: topDirs,
  root_files: files.filter((f) => !f.includes('/')),
  manifests: files.filter((f) => MANIFESTS.includes(f.split('/').pop()) || /(^|\/)Dockerfile[^/]*$/.test(f) || /\.csproj$|\.tf$/.test(f)).filter((f) => !f.includes('node_modules/')).slice(0, 200),
  ci: files.filter((f) => /^\.github\/workflows\/.+\.ya?ml$/.test(f) || /^\.circleci\//.test(f)),
  agent_config: files.filter((f) => AGENT_CONFIG.some((r) => r.test(f))),
  sensitive: {
    tracked: tracked.filter((f) => isSensitive(f, cfg.sensitive_paths)),
    untracked_not_ignored: untracked.filter((f) => isSensitive(f, cfg.sensitive_paths)),
    ignored_present: ignored.filter((f) => isSensitive(f.replace(/\/$/, ''), cfg.sensitive_paths) || isSensitive(`${f}x`, cfg.sensitive_paths)).slice(0, 100),
  },
  // Agents receive this list so their own path checks match the guard hook's.
  sensitive_globs: [...SENSITIVE_GLOBS, ...cfg.sensitive_paths],
  project_rules: ['CLAUDE.md', 'AGENTS.md', '.claude/CLAUDE.md', 'CONTRIBUTING.md', 'SECURITY.md'].filter((f) => existsSync(join(top, f))),
  record_dir: recordDir,
  prior_records: priorRecords,
  config: cfg,
}

if (a.init) {
  const skillDir = resolve(a['skill-dir'] || join(import.meta.dirname, '..'))
  const now = new Date()
  const runId = now.toISOString().replace(/[-:]/g, '').replace('T', '-').slice(0, 15)
  const base = join(top, '.secaudit')
  const runDir = join(base, runId)
  refuseSymlink(base)
  refuseSymlink(runDir)
  for (const d of ['candidates', 'votes', 'scanners', 'fixcheck', 'ref']) mkdirSync(join(runDir, d), { recursive: true })
  // Self-ignoring folder: nothing under .secaudit is ever committed by accident.
  writeFileSync(join(base, '.gitignore'), '*\n')
  for (const item of ['reference', 'schemas', 'scanners.json']) {
    const src = join(skillDir, item)
    if (!existsSync(src)) throw new Error(`Skill file missing: ${src}`)
    const dest = item === 'reference' ? join(runDir, 'ref') : join(runDir, 'ref', item)
    cpSync(src, dest, { recursive: statSync(src).isDirectory() })
  }
  stamp.run = { id: runId, dir: normPath(runDir), started_utc: now.toISOString() }
  writeFileSync(join(runDir, 'stamp.json'), JSON.stringify(stamp, null, 2))
}

process.stdout.write(`${JSON.stringify(stamp, null, 2)}\n`)
