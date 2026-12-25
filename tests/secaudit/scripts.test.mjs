// Run with: node --test "tests/**/*.test.mjs"
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'

import { decide } from '../../decks/secaudit/secaudit/hooks/guard.mjs'
import { build, foldMerged, foldUnvoted, groupDuplicates, safeRelPath, setStatus, slug, tally } from '../../decks/secaudit/secaudit/scripts/findings.mjs'
import { globToRegExp, isSensitive, redact, relativeTo, safeRecordDir } from '../../decks/secaudit/secaudit/scripts/lib.mjs'
import { cell, markdown, sarif } from '../../decks/secaudit/secaudit/scripts/render.mjs'
import { cleanEnv, dropRunDirResults, findOnPath, localRulesOk, runTools, sanitizeOutput, substitute, withTempCwd } from '../../decks/secaudit/secaudit/scripts/scanners.mjs'

const SKILL = join(import.meta.dirname, '..', '..', 'decks', 'secaudit', 'secaudit')
const tmp = mkdtempSync(join(tmpdir(), 'secaudit-test-'))
after(() => rmSync(tmp, { recursive: true, force: true }))

// Fake secrets are assembled at runtime so the repo's own secret scanner never sees a literal.
const FAKE_GH = ['gh', 'p_', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join('')
const FAKE_AWS = ['AK', 'IA', 'ABCDEFGHIJKLMNOP'].join('')

function gitRepo(name) {
  const dir = join(tmp, name)
  mkdirSync(dir, { recursive: true })
  execFileSync('git', ['init', '-q', '-b', 'main', dir])
  execFileSync('git', ['-C', dir, 'config', 'user.email', 't@example.invalid'])
  execFileSync('git', ['-C', dir, 'config', 'user.name', 'test'])
  execFileSync('git', ['-C', dir, 'config', 'core.hooksPath', '/dev/null-not-used'])
  return dir
}

describe('lib', () => {
  test('sensitive paths', () => {
    for (const p of ['.env', 'app/.env.local', 'config/prod.env', 'certs/server.pem', 'k/id_ed25519', 'infra/terraform.tfstate', 'x/secrets/a.txt', 'credentials.json']) assert.equal(isSensitive(p), true, p)
    for (const p of ['.env.example', 'src/env.ts', 'src/foo.key.ts', 'k/id_ed25519.pub', 'src/credentials/store.ts', 'docs/keys.md', 'src/secrets/manager.ts', 'notsecrets/a.txt']) assert.equal(isSensitive(p), false, p)
    for (const p of ['secrets/token.txt', 'a/b/backups/db.sqlite', 'home/.aws/credentials', 'gcp/service-account-prod.json', 'infra/prod.tfvars']) assert.equal(isSensitive(p), true, p)
    assert.equal(isSensitive('data/export.csv', ['data/**']), true)
  })
  test('glob', () => {
    assert.ok(globToRegExp('**/pnpm-lock.yaml').test('a/b/pnpm-lock.yaml'))
    assert.ok(globToRegExp('.github/workflows/*.yml').test('.github/workflows/ci.yml'))
    assert.ok(!globToRegExp('*.tf').test('dir/main.tf'))
    assert.ok(globToRegExp('**/secrets/**').test('secrets/x'))
    assert.ok(!globToRegExp('**/secrets/**').test('mysecrets/x'))
  })
  test('redact', () => {
    const r = redact(`token ${FAKE_GH} and ${FAKE_AWS} and "password": "hunter2hunter2!"`)
    assert.equal(r.count, 3)
    assert.ok(!r.text.includes(FAKE_GH) && !r.text.includes(FAKE_AWS) && !r.text.includes('hunter2hunter2'))
    assert.equal(redact('nothing here, line 42').count, 0)
    const bare = redact(`API_TOKEN=${'abc' + 'def123456'}\nclient_secret: ${'zz' + 'yyxx9988'}\nAUTH_URL=$AUTH_HOST`)
    assert.equal(bare.count, 2)
    assert.ok(bare.text.includes('AUTH_URL=$AUTH_HOST'))
  })
  test('relativeTo and record_dir', () => {
    assert.equal(relativeTo('D:\\backups\\app\\src\\a.ts', 'D:/backups/app'), 'src/a.ts')
    assert.equal(relativeTo('/etc/passwd', '/repo'), '/etc/passwd')
    const repo = gitRepo('recdir')
    assert.equal(safeRecordDir(repo, 'docs/audits'), 'docs/audits')
    assert.equal(safeRecordDir(repo, null), null)
    assert.throws(() => safeRecordDir(repo, '../elsewhere'))
    assert.throws(() => safeRecordDir(repo, resolve(tmp, 'abs')))
    assert.throws(() => safeRecordDir(repo, '.'))
  })
})

describe('guard hook', () => {
  const d = (tool_name, tool_input) => decide({ tool_name, tool_input, cwd: tmp })
  test('denies reading secrets, allows templates and listing', () => {
    assert.equal(d('Read', { file_path: 'C:\\repo\\.env' })[0], 'deny')
    assert.equal(d('Read', { file_path: '/repo/.env.example' }), null)
    assert.equal(d('Read', { file_path: '/repo/src/app.ts' }), null)
    assert.equal(d('Bash', { command: 'cat .env' })[0], 'deny')
    assert.equal(d('PowerShell', { command: 'Get-Content C:\\repo\\certs\\server.pem' })[0], 'deny')
    assert.equal(d('Bash', { command: 'git ls-files .env' }), null)
    assert.equal(d('PowerShell', { command: 'Test-Path .env' }), null)
    assert.equal(d('Grep', { pattern: 'x', path: 'config/.env' })[0], 'deny')
    assert.equal(d('Write', { file_path: '/repo/.env', content: 'x' })[0], 'deny')
  })
  test('denies hook bypass', () => {
    assert.equal(d('Bash', { command: 'git commit --no-verify -m x' })[0], 'deny')
    assert.equal(d('Bash', { command: 'git commit -nm x' })[0], 'deny')
    assert.equal(d('Bash', { command: 'git commit -m "fix: bound body"' }), null)
  })
  test('quoted search patterns are not paths; quoted paths are', () => {
    assert.equal(d('Bash', { command: 'grep -rn "secrets/" src' }), null)
    assert.equal(d('Bash', { command: 'grep -rn ".env" src' }), null)
    assert.equal(d('Bash', { command: 'grep KEY ".env"' })?.[0], 'deny')
    assert.equal(d('Bash', { command: 'cat ".env"' })?.[0], 'deny')
    assert.equal(d('Bash', { command: 'git commit -m "fix .env loading"' }), null)
  })
  test('globs, history and pipes cannot reach secrets', () => {
    const cmds = ['cat .env*', 'git log -p -- .env', 'find . -name .env | xargs cat', 'find . -name .env -exec cat {} \\;', 'cat < .env', 'node x.mjs --file=.env', 'bash -c "cat .env"', `node -e "require('fs').readFileSync('.env')"`]
    for (const c of cmds) assert.equal(d('Bash', { command: c })?.[0], 'deny', c)
    assert.equal(d('Bash', { command: 'git log --name-only -- .env' }), null)
    assert.equal(d('Bash', { command: 'find . -name ".env*"' }), null)
    assert.equal(d('Bash', { command: 'cat src/secrets/manager.ts' }), null)
    assert.equal(d('Grep', { pattern: 'x', glob: '**/.env*' })?.[0], 'deny')
  })
  test('denies environment dumps', () => {
    for (const c of ['printenv', 'env', 'export -p', 'echo $GITHUB_TOKEN']) assert.equal(d('Bash', { command: c })?.[0], 'deny', c)
    for (const c of ['Get-ChildItem Env:', 'gci env:', 'dir env:', '$env:API_KEY']) assert.equal(d('PowerShell', { command: c })?.[0], 'deny', c)
    assert.equal(d('Bash', { command: 'env FOO=1 node x.js' }), null)
  })
  test('hook bypass rules apply to git only', () => {
    assert.equal(d('Bash', { command: 'git config --get core.hooksPath' }), null)
    assert.equal(d('Bash', { command: 'git config core.hooksPath /dev/null' })?.[0], 'deny')
    assert.equal(d('Bash', { command: 'git -c core.hooksPath=/dev/null commit -m x' })?.[0], 'deny')
    assert.equal(d('Bash', { command: 'HUSKY=0 git commit -m x' })?.[0], 'deny')
    assert.equal(d('Bash', { command: 'grep -rn -- --no-verify docs' }), null)
  })
  test('ask rules are anchored at the command', () => {
    assert.equal(d('Bash', { command: 'grep -rn curl src' }), null)
    assert.equal(d('Bash', { command: 'gh pr list' })?.[0], 'ask')
    assert.equal(d('Bash', { command: 'bash -c "curl x"' })?.[0], 'ask')
  })
  test('folders above the repo do not make files sensitive', () => {
    const r = (file_path) => decide({ tool_name: 'Read', tool_input: { file_path }, cwd: 'D:/backups/app' })
    assert.equal(r('D:/backups/app/src/x.ts'), null)
    assert.equal(r('D:/backups/app/.env')?.[0], 'deny')
  })
  test('asks for network, installs and remote changes', () => {
    for (const c of ['curl https://example.com', 'npm install left-pad', 'npx something', 'pip install x', 'git push origin main', 'gh pr create --fill', 'gh api -X POST repos/o/r/issues', 'Invoke-WebRequest https://x', 'gh api repos/o/r/secret-scanning/alerts']) assert.equal(d('Bash', { command: c })?.[0], 'ask', c)
    assert.equal(d('Bash', { command: 'gh api "repos/o/r/secret-scanning/alerts?hide_secret=true"' })?.[0], 'ask')
    assert.equal(d('Bash', { command: 'node scripts/stamp.mjs . --init' }), null)
    assert.equal(d('Bash', { command: 'git log --oneline -5' }), null)
  })
})

describe('findings', () => {
  const v = (verdict, severity) => ({ verdict, severity, reasoning: 'r', decisive_refs: ['a.js:1'] })
  test('tally rules', () => {
    assert.deepEqual(tally('high', { reachability: v('true_positive', 'high'), impact: v('true_positive', 'medium'), defenses: v('false_positive') }).severity, 'medium')
    assert.equal(tally('high', { reachability: v('true_positive', 'high'), defenses: v('true_positive', 'high') }).status, 'unverified')
    assert.equal(tally('high', { reachability: v('true_positive', 'high'), impact: v('false_positive') }).status, 'unverified')
    assert.equal(tally('high', { reachability: v('needs_validation'), impact: v('needs_validation') }).status, 'unverified')
    assert.equal(tally('medium', { reachability: v('true_positive', 'critical'), impact: v('true_positive', 'critical'), defenses: v('true_positive', 'critical') }).severity, 'medium')
    assert.equal(tally('low', { reachability: v('true_positive', 'low'), impact: v('needs_validation'), defenses: v('false_positive') }).status, 'needs_validation')
    assert.equal(tally('low', { reachability: v('false_positive'), impact: v('false_positive'), defenses: v('true_positive', 'low') }).status, 'rejected')
    const esc = tally('high', { reachability: v('true_positive', 'high'), impact: v('true_positive', 'high'), defenses: v('true_positive', 'high'), escalation1: v('false_positive') })
    assert.equal(esc.status, 'needs_validation')
  })
  test('two agreeing first votes settle the panel (early exit)', () => {
    const yes = tally('high', { reachability: v('true_positive', 'high'), impact: v('true_positive', 'medium') })
    assert.deepEqual([yes.status, yes.severity, yes.confidence, yes.panel], ['confirmed', 'medium', 'medium', '2 of 2'])
    const no = tally('high', { reachability: v('false_positive'), impact: v('false_positive') })
    assert.deepEqual([no.status, no.panel], ['rejected', '0 of 2'])
    assert.equal(tally('high', { reachability: v('true_positive', 'high'), impact: v('true_positive', 'high'), escalation1: v('true_positive', 'high') }).confidence, 'high')
    assert.equal(tally('high', { reachability: v('true_positive', 'high'), impact: v('true_positive', 'high'), defenses: v('false_positive') }).panel, '2 of 3')
  })
  test('severity normalisation, cap and confidence', () => {
    const three = { reachability: v('true_positive', 'HIGH'), impact: v('true_positive', ''), defenses: v('true_positive', 'bogus') }
    assert.equal(tally('High', three).severity, 'high')
    assert.equal(tally('high', three, { cap: 'medium' }).severity, 'medium')
    assert.equal(tally('high', three).confidence, 'medium')
    assert.equal(tally('high', three, { verificationLevel: 'executed' }).confidence, 'high')
    const held = tally('high', { ...three, escalation1: v('true_positive', 'high'), escalation2: v('true_positive', 'medium') })
    assert.equal(held.severity, 'medium')
    assert.equal(held.confidence, 'high')
  })
  test('paths from agents must stay inside the repo', () => {
    assert.equal(safeRelPath('src/a.js'), 'src/a.js')
    assert.equal(safeRelPath('./src/a.js'), 'src/a.js')
    for (const p of ['../x', 'a/../../x', '/etc/passwd', 'C:/Windows/x', 'C:\\x', '']) assert.equal(safeRelPath(p), null, p)
  })
  test('unvoted duplicates fold into the voted group', () => {
    const a = { id: 'a#1', cwe: 'CWE-89', locations: [{ role: 'sink', file: 'src/db.js', line: 10 }] }
    const b = { id: 'b#1', cwe: 'CWE-89', locations: [{ role: 'sink', file: 'src/db.js', line: 17 }] }
    const voted = (id) => id === 'a#1'
    const g = foldUnvoted(groupDuplicates([a, b], voted), voted)
    assert.equal(g.length, 1)
    assert.deepEqual(g[0].dups.map((x) => x.id), ['b#1'])
  })
  test('dedup prefers the voted candidate', () => {
    const a = { id: 'a#1', cwe: 'CWE-89', locations: [{ role: 'sink', file: 'src/db.js', line: 10 }] }
    const b = { id: 'b#1', cwe: 'cwe-89', locations: [{ role: 'sink', file: './src/db.js', line: 12 }] }
    const c = { id: 'c#1', cwe: 'CWE-79', locations: [{ role: 'sink', file: 'src/db.js', line: 11 }] }
    const g = groupDuplicates([a, b, c], (id) => id === 'b#1')
    assert.equal(g.length, 2)
    assert.equal(g[0].c.id, 'b#1')
    assert.deepEqual(g[0].dups.map((x) => x.id), ['a#1'])
  })
  test('build, render and set status', () => {
    const repo = gitRepo('build')
    mkdirSync(join(repo, 'src'))
    writeFileSync(join(repo, 'src', 'db.js'), 'const q = (id) => db.query("SELECT * FROM t WHERE id=" + id)\nconst key = "x"\n')
    const run = join(repo, '.secaudit', 'r1')
    mkdirSync(join(run, 'candidates'), { recursive: true })
    mkdirSync(join(run, 'votes'))
    writeFileSync(join(run, 'stamp.json'), JSON.stringify({ repo, branch: 'main', commit: 'abc', dirty: false, run: { started_utc: '2026-12-02T10:00:00Z' } }))
    const cand = (id, cwe, line, extra) => JSON.stringify({ id, title: `t ${id}`, dimension: 'injection', cwe, locations: [{ role: 'sink', file: 'src/db.js', line, snippet: `snippet ${FAKE_GH}` }], evidence: 'e', attacker: 'U1', attack_scenario: 's', preconditions: [], severity_detail: { impact: 'I3', exploitability: 'E3', reported: 'high' }, confidence: 'medium', suggested_fix: { strategy: 'parameterise' }, ...extra })
    writeFileSync(join(run, 'candidates', 'hunt-db-injection.jsonl'), `${cand('hunt:db:injection#1', 'CWE-89', 1)}\n${cand('hunt:db:injection#2', 'CWE-798', 2)}\nnot json\n`)
    for (const lens of ['reachability', 'impact', 'defenses']) {
      writeFileSync(join(run, 'votes', `${slug('hunt:db:injection#1')}.${lens}.json`), JSON.stringify(v('true_positive', 'high')))
      writeFileSync(join(run, 'votes', `${slug('hunt:db:injection#2')}.${lens}.json`), JSON.stringify(v('false_positive')))
    }
    const rec = build(run)
    assert.equal(rec.counts.raw_candidates, 2)
    assert.equal(rec.counts.confirmed, 1)
    assert.equal(rec.counts.rejected, 1)
    assert.equal(rec.findings[0].number, 1)
    assert.match(rec.findings[0].fingerprint, /^v1:[0-9a-f]{64}$/)
    assert.ok(rec.problems.some((p) => p.includes('invalid JSON')))
    const raw = readFileSync(join(run, 'findings.json'), 'utf8')
    assert.ok(!raw.includes(FAKE_GH), 'secrets are redacted in the record')
    const md = markdown(rec)
    assert.match(md, /\| 1 \| \*\*t hunt:db:injection#1\*\*/)
    assert.match(md, /## Discarded/)
    assert.match(md, /\*\*Verification:\*\* 3 of 3 verifiers confirmed/)
    const s = sarif(rec)
    assert.equal(s.runs[0].results.length, 1)
    assert.equal(s.runs[0].results[0].ruleId, 'CWE-89')
    setStatus(join(run, 'findings.json'), 1, 'fixed', 'done', 'abc123')
    assert.equal(JSON.parse(readFileSync(join(run, 'findings.json'), 'utf8')).findings[0].record_status, 'fixed')
    assert.throws(() => setStatus(join(run, 'findings.json'), 1, 'closed'))
  })
  test('credential findings lose their snippet', () => {
    const repo = gitRepo('cred')
    writeFileSync(join(repo, 'a.js'), 'x\n')
    const run = join(repo, '.secaudit', 'r')
    mkdirSync(join(run, 'candidates'), { recursive: true })
    mkdirSync(join(run, 'votes'))
    writeFileSync(join(run, 'stamp.json'), JSON.stringify({ repo, commit: 'c' }))
    writeFileSync(join(run, 'candidates', 'h.jsonl'), JSON.stringify({ id: 'h#1', title: 'hardcoded key', cwe: 'CWE-798', locations: [{ role: 'sink', file: 'a.js', line: 1, snippet: 'const k = 1' }], severity_detail: { reported: 'high' } }))
    for (const lens of ['reachability', 'impact', 'defenses']) writeFileSync(join(run, 'votes', `${slug('h#1')}.${lens}.json`), JSON.stringify(v('true_positive', 'high')))
    const rec = build(run)
    assert.equal(rec.findings.length, 1)
    assert.equal(rec.findings[0].locations[0].snippet, undefined)
  })
  test('findings at the same location are flagged as possible duplicates', () => {
    const repo = gitRepo('dups')
    writeFileSync(join(repo, 'f.js'), 'a\nb\nc\nd\n')
    const run = join(repo, '.secaudit', 'r')
    mkdirSync(join(run, 'candidates'), { recursive: true })
    mkdirSync(join(run, 'votes'))
    writeFileSync(join(run, 'stamp.json'), JSON.stringify({ repo, commit: 'c' }))
    const c = (id, cwe) => JSON.stringify({ id, title: id, cwe, locations: [{ role: 'sink', file: 'f.js', line: 2 }], severity_detail: { reported: 'medium' } })
    writeFileSync(join(run, 'candidates', 'h.jsonl'), `${c('a#1', 'CWE-306')}\n${c('b#1', 'CWE-862')}\n`)
    for (const id of ['a#1', 'b#1']) for (const lens of ['reachability', 'impact', 'defenses']) writeFileSync(join(run, 'votes', `${slug(id)}.${lens}.json`), JSON.stringify(v('true_positive', 'medium')))
    const rec = build(run)
    assert.equal(rec.findings.length, 2)
    assert.deepEqual(rec.findings[0].possible_duplicates, [2])
    assert.ok(rec.hints.some((p) => p.startsWith('possible duplicates #1 and #2')))
    assert.equal(rec.problems.length, 0, 'a hint is not a build problem')
    assert.match(markdown(rec), /## Hints for the lead/)
  })
  test('same-defect merges fold only into the one verified member', () => {
    const g = (id, cwe, file, line) => ({ c: { id, title: id, cwe }, loc: { file, line }, dups: [] })
    const groups = () => [g('a#1', 'CWE-312', 'src/db.js', 24), g('b#1', 'CWE-256', 'src/db.js', 24), g('c#1', 'CWE-89', 'src/q.js', 3)]
    const clusters = [{ ids: ['a#1', 'b#1'], reason: 'same store' }]
    const one = foldMerged(groups(), clusters, (id) => id !== 'b#1')
    assert.deepEqual(one.map((x) => x.c.id), ['a#1', 'c#1'])
    assert.deepEqual(one[0].merged.map((m) => [m.id, m.cwe, m.location, m.reason]), [['b#1', 'CWE-256', 'src/db.js:24', 'same store']])
    assert.deepEqual(one[0].dups.map((d) => d.id), ['b#1'])
    // Both verified (the workflow refused the cluster) or none verified: nothing is hidden.
    assert.equal(foldMerged(groups(), clusters, () => true).length, 3)
    assert.equal(foldMerged(groups(), clusters, () => false).length, 3)
    // The file is the agent's raw proposal: the workflow's structural checks apply here too.
    const onlyA = (id) => id === 'a#1'
    const big = [{ ids: ['a#1', 'b#1', 'c#1', 'd#1', 'e#1', 'f#1'], reason: 'too many' }]
    assert.equal(foldMerged(groups(), big, onlyA).length, 3)
    const twice = [{ ids: ['a#1', 'b#1'], reason: 'first' }, { ids: ['a#1', 'c#1'], reason: 'reuses a#1' }]
    assert.deepEqual(foldMerged(groups(), twice, onlyA).map((x) => x.c.id), ['a#1', 'c#1'])
    assert.equal(foldMerged(groups(), [{ ids: ['a#1', 'a#1'], reason: 'one id' }], onlyA).length, 3)
  })
  test('merges.json, repository-only evidence and discarded kinds in a build', () => {
    const repo = gitRepo('merge')
    writeFileSync(join(repo, 'f.js'), 'a\nb\nc\nd\ne\nf\n')
    const run = join(repo, '.secaudit', 'r')
    mkdirSync(join(run, 'candidates'), { recursive: true })
    mkdirSync(join(run, 'votes'))
    mkdirSync(join(run, 'scanners'))
    writeFileSync(join(run, 'stamp.json'), JSON.stringify({ repo, commit: 'c' }))
    writeFileSync(join(run, 'scanners', 'summary.json'), JSON.stringify([{ id: 'gitleaks-dir', ran: true, code: 0, seconds: 1, output: join(run, 'scanners', 'gitleaks-dir.json') }]))
    const c = (id, cwe, line, sev) => JSON.stringify({ id, title: id, cwe, locations: [{ role: 'sink', file: 'f.js', line }], severity_detail: { reported: sev } })
    writeFileSync(join(run, 'candidates', 'h.jsonl'), [c('keep#1', 'CWE-89', 1, 'medium'), c('dup#1', 'CWE-943', 5, 'high'), c('scope#1', 'CWE-778', 2, 'low'), c('wrong#1', 'CWE-79', 3, 'low'), c('weak#1', 'CWE-22', 4, 'low')].join('\n'))
    writeFileSync(join(run, 'merges.json'), JSON.stringify({ clusters: [{ ids: ['keep#1', 'dup#1'], reason: 'one query' }, { ids: 'not-a-list' }] }))
    const put = (id, lens, vote) => writeFileSync(join(run, 'votes', `${slug(id)}.${lens}.json`), JSON.stringify(vote))
    for (const lens of ['reachability', 'impact', 'defenses']) {
      put('keep#1', lens, v('true_positive', 'high'))
      put('scope#1', lens, { ...v('false_positive'), exclusion: 'missing audit logs', summary: 'no decision depends on the log' })
      put('wrong#1', lens, { ...v('false_positive'), summary: 'output is escaped at f.js:3' })
      // Run artifacts are other agents' claims, never evidence.
      put('weak#1', lens, { ...v('true_positive', 'low'), decisive_refs: ['threat-model.yaml:12', '.secaudit/r/recon-surface.md:4'] })
    }
    const rec = build(run)
    assert.equal(rec.counts.merged_same_defect, 1)
    assert.equal(rec.counts.after_dedup, 5, 'counted before the merge, like the workflow')
    assert.equal(rec.counts.verified_groups, 4)
    assert.deepEqual(rec.findings[0].merged.map((m) => m.id), ['dup#1'])
    assert.deepEqual(rec.findings[0].duplicates, ['dup#1'])
    assert.equal(rec.findings[0].severity, 'high', 'capped at the highest rating in the merged group, not at the head candidate')
    assert.deepEqual(rec.discarded.map((d) => [d.id, d.kind]), [['scope#1', 'excluded'], ['wrong#1', 'refuted']])
    assert.deepEqual(rec.discarded[0].exclusions, ['missing audit logs'])
    assert.match(rec.discarded[1].reasons[0], /output is escaped/)
    assert.deepEqual(rec.unverified.map((u) => u.id), ['weak#1'])
    assert.equal(rec.problems.filter((p) => p.includes('no decisive_refs in the repository')).length, 3)
    assert.equal(rec.scanners[0].output, 'scanners/gitleaks-dir.json', 'no home path in the committed record')
    const md = markdown(rec)
    assert.match(md, /### #1 · keep#1/)
    assert.match(md, /Also reported as \(merged as the same defect\):\*\* dup#1 \(CWE-943 at `f.js:5`\)/)
    assert.match(md, /### Out of scope by rule[\s\S]*scope#1[\s\S]*### Refuted by the panel[\s\S]*wrong#1/)
  })
  test('a group that was not confirmed but carries merged reports is flagged', () => {
    const repo = gitRepo('mergerej')
    writeFileSync(join(repo, 'f.js'), 'a\nb\n')
    const run = join(repo, '.secaudit', 'r')
    mkdirSync(join(run, 'candidates'), { recursive: true })
    mkdirSync(join(run, 'votes'))
    writeFileSync(join(run, 'stamp.json'), JSON.stringify({ repo, commit: 'c' }))
    const c = (id, cwe, line) => JSON.stringify({ id, title: id, cwe, locations: [{ role: 'sink', file: 'f.js', line }], severity_detail: { reported: 'medium' } })
    writeFileSync(join(run, 'candidates', 'h.jsonl'), `${c('x#1', 'CWE-306', 1)}\n${c('y#1', 'CWE-862', 2)}\n`)
    writeFileSync(join(run, 'merges.json'), JSON.stringify({ clusters: [{ ids: ['x#1', 'y#1'], reason: 'r' }] }))
    for (const lens of ['reachability', 'impact', 'defenses']) writeFileSync(join(run, 'votes', `${slug('x#1')}.${lens}.json`), JSON.stringify(v('false_positive')))
    const rec = build(run)
    assert.equal(rec.counts.rejected, 1)
    assert.deepEqual(rec.discarded[0].merged, ['y#1'])
    assert.ok(rec.problems.some((p) => p.startsWith('x#1 (rejected) carries merged reports y#1')))
    // Excluded by a scope rule instead of refuted: a hint for the lead, not a build problem.
    for (const lens of ['reachability', 'impact', 'defenses']) writeFileSync(join(run, 'votes', `${slug('x#1')}.${lens}.json`), JSON.stringify({ ...v('false_positive'), exclusion: 'missing audit logs' }))
    const ex = build(run)
    assert.equal(ex.problems.filter((p) => p.includes('carries merged')).length, 0)
    assert.ok(ex.hints.some((h) => h.startsWith('x#1 was excluded by rule (missing audit logs)')))
  })
  test('locations outside the repo are reported, never read', () => {
    const repo = gitRepo('escape')
    const run = join(repo, '.secaudit', 'r')
    mkdirSync(join(run, 'candidates'), { recursive: true })
    mkdirSync(join(run, 'votes'))
    writeFileSync(join(run, 'stamp.json'), JSON.stringify({ repo, commit: 'c' }))
    writeFileSync(join(run, 'candidates', 'h.jsonl'), JSON.stringify({ id: 'e#1', title: 't', cwe: 'CWE-22', locations: [{ role: 'sink', file: '../../outside.txt', line: 1 }], severity_detail: { reported: 'low' } }))
    const rec = build(run)
    assert.ok(rec.problems.some((p) => p.includes('not a path inside the repo')))
    assert.ok(rec.problems.some((p) => p.includes('no votes found')))
  })
})

describe('stamp', () => {
  test('init creates a self-ignoring run dir with the reference copy', () => {
    const repo = gitRepo('stamp')
    mkdirSync(join(repo, 'src'))
    writeFileSync(join(repo, 'src', 'a.js'), 'x\n')
    writeFileSync(join(repo, 'package.json'), '{}\n')
    writeFileSync(join(repo, 'server.pem'), 'not really\n')
    execFileSync('git', ['-C', repo, 'add', '.'])
    execFileSync('git', ['-C', repo, 'commit', '-q', '-m', 'init'])
    const out = JSON.parse(execFileSync('node', [join(SKILL, 'scripts', 'stamp.mjs'), repo, '--init', '--skill-dir', SKILL], { encoding: 'utf8' }))
    assert.deepEqual(out.top_dirs, ['src'])
    assert.deepEqual(out.sensitive.tracked, ['server.pem'])
    assert.ok(out.manifests.includes('package.json'))
    assert.ok(existsSync(join(out.run.dir, 'ref', 'hunting.md')))
    assert.ok(existsSync(join(out.run.dir, 'ref', 'schemas', 'candidate.schema.json')))
    assert.equal(readFileSync(join(repo, '.secaudit', '.gitignore'), 'utf8'), '*\n')
    assert.ok(out.sensitive_globs.includes('.env'))
    assert.equal(execFileSync('git', ['-C', repo, 'status', '--porcelain'], { encoding: 'utf8' }).trim(), '')
  })
})

describe('scanners', () => {
  test('registry is well formed', () => {
    const reg = JSON.parse(readFileSync(join(SKILL, 'scanners.json'), 'utf8'))
    const ids = new Set()
    for (const t of reg.tools) {
      assert.ok(t.id && !ids.has(t.id), `unique id ${t.id}`)
      ids.add(t.id)
      assert.ok(Array.isArray(t.bins) && t.bins.length, `${t.id} bins`)
      assert.ok(['none', 'consent'].includes(t.network), `${t.id} network`)
      assert.ok(t.run && Array.isArray(t.run.args), `${t.id} run.args`)
      // Single-brace tokens are ours; double braces are tool templates (e.g. Go's {{json .}}).
      for (const a of t.run.args) assert.ok(!/(?<!\{)\{(?!\{)(?!repo\}|out\}|files\}|config:)[A-Za-z_:.-]+\}(?!\})/.test(a), `${t.id} placeholder ${a}`)
      assert.ok(!t.run.args.includes('--config=auto') && !(t.run.args.join(' ').includes('--config auto')), `${t.id} never uses registry rules`)
    }
  })
  test('scanners run in a throwaway cwd with package-manager downloads off', () => {
    let seen
    withTempCwd((dir) => { seen = dir; assert.ok(existsSync(dir)) })
    assert.equal(existsSync(seen), false)
    const env = cleanEnv()
    assert.equal(env.npm_config_manage_package_manager_versions, 'false')
    assert.equal(env.COREPACK_ENABLE_NETWORK, '0')
  })
  test('placeholders', () => {
    assert.deepEqual(substitute('{out}/x.json', { repo: '/r', out: '/o', config: {} }), { out: '/o/x.json', missing: [] })
    assert.deepEqual(substitute('{config:osv_db}', { repo: '/r', out: '/o', config: {} }).missing, ['config:osv_db'])
  })
  test('output sanitising drops secret fields and SARIF snippets', () => {
    const json = JSON.stringify({ runs: [{ results: [{ ruleId: 'x', Secret: FAKE_GH, locations: [{ physicalLocation: { region: { startLine: 3, snippet: { text: FAKE_AWS } } } }] }] }] })
    const r = sanitizeOutput(json, ['Secret'])
    assert.ok(!r.text.includes(FAKE_GH) && !r.text.includes(FAKE_AWS) && r.text.includes('"startLine": 3'))
    const jsonl = sanitizeOutput(`${JSON.stringify({ Raw: FAKE_GH, File: 'a' })}\n${JSON.stringify({ Raw: 'x', File: 'b' })}\n`, ['Raw'])
    assert.ok(!jsonl.text.includes(FAKE_GH) && jsonl.text.includes('"File":"b"'))
  })
  test('semgrep rules must be local', () => {
    assert.equal(localRulesOk('auto'), false)
    assert.equal(localRulesOk('p/javascript'), false)
    assert.equal(localRulesOk('https://semgrep.dev/c/x'), false)
    assert.equal(localRulesOk(tmp), true)
  })
  test('runs an installed offline scanner end to end, redacted (gitleaks)', { skip: !findOnPath('gitleaks', tmp) && 'gitleaks not installed' }, () => {
    const repo = gitRepo('scan')
    writeFileSync(join(repo, 'config.js'), `const token = "${FAKE_GH}"\n`)
    execFileSync('git', ['-C', repo, 'add', '.'])
    const out = join(tmp, 'scan-out')
    const res = runTools(repo, out, ['gitleaks-dir', 'trivy', 'npm-audit'], [])
    const g = res.find((x) => x.id === 'gitleaks-dir')
    assert.equal(g.ran, true, JSON.stringify(g))
    const report = readFileSync(g.output, 'utf8')
    assert.ok(report.includes('config.js'), 'finding reported')
    assert.ok(!report.includes(FAKE_GH), 'secret not in output')
    assert.equal(res.find((x) => x.id === 'npm-audit').ran, false)
  })
  test('never picks a binary from inside the audited repo', () => {
    const repo = gitRepo('path')
    const bin = join(repo, 'bin')
    mkdirSync(bin)
    const name = process.platform === 'win32' ? 'fakescan.exe' : 'fakescan'
    writeFileSync(join(bin, name), '')
    const old = process.env.PATH
    process.env.PATH = `${bin}${process.platform === 'win32' ? ';' : ':'}${old}`
    try { assert.equal(findOnPath('fakescan', repo), null) } finally { process.env.PATH = old }
  })
})

describe('render', () => {
  test('agent text cannot inject markup', () => {
    const out = cell('<img src=x onerror=1> ![p](http://x) [l](u) `c` a|b')
    assert.ok(!out.includes('<img'), out)
    assert.ok(!out.includes('!['), out)
    assert.ok(!/(^|[^\\])\|/.test(out), out)
    assert.equal(cell('GET /invoices/<id> & more'), 'GET /invoices/&lt;id&gt; &amp; more')
  })
  test('each finding block shows impact, what, exploit scenario, preconditions, fix and verification', () => {
    const rec = {
      stamp: {}, counts: { raw_candidates: 1, after_dedup: 1, votes: 2, confirmed: 1, needs_validation: 0, rejected: 0, unverified: 0, severity_lowered: 1, redactions: 0, by_severity: { critical: 0, high: 0, medium: 1, low: 0, info: 0 } },
      findings: [{
        number: 1, id: 'h#1', status: 'confirmed', record_status: 'open', title: 't', cwe: 'CWE-89', dimension: 'injection', severity: 'medium', reported_severity: 'high', confidence: 'medium', verification_level: 'read', panel: '2 of 2',
        locations: [{ file: 'a.js', line: 1 }], impact: 'Reads every <b>invoice</b>', evidence: 'customer is concatenated at a.js:1', attack_scenario: 'send a quote',
        preconditions: ['Holds any valid token', 'Can reach the | listener'], suggested_fix: { strategy: 'bind the parameter', behaviour_change: 'none' },
        votes: [{ lens: 'reachability', verdict: 'true_positive', severity: 'medium' }, { lens: 'impact', verdict: 'true_positive', severity: 'medium' }], duplicates: [], merged: [],
      }],
      discarded: [], unverified: [], hints: [], problems: [],
    }
    const md = markdown(rec)
    assert.match(md, /- \*\*Impact:\*\* Reads every &lt;b&gt;invoice&lt;\/b&gt;/)
    assert.match(md, /- \*\*What:\*\* customer is concatenated/)
    assert.match(md, /- \*\*Exploit scenario:\*\* send a quote/)
    assert.match(md, /- \*\*Preconditions:\*\*\n  - Holds any valid token\n  - Can reach the \\\| listener/)
    assert.match(md, /- \*\*Fix \(proposed, not verified\):\*\* bind the parameter/)
    assert.match(md, /- \*\*Verification:\*\* 2 of 2 verifiers confirmed \(third vote not needed\); severity lowered from high to medium; read/)
    // A finding without preconditions says so instead of dropping the line.
    rec.findings[0].preconditions = []
    assert.match(markdown(rec), /- \*\*Preconditions:\*\* none stated/)
  })
  test("checklist evidence shows final finding numbers, not the checklist agent's own", () => {
    const rec = {
      stamp: {}, counts: { raw_candidates: 2, after_dedup: 2, merged_same_defect: 1, verified_groups: 1, votes: 3, confirmed: 1, needs_validation: 0, rejected: 0, unverified: 0, severity_lowered: 0, redactions: 0, by_severity: { critical: 0, high: 1, medium: 0, low: 0, info: 0 } },
      findings: [{ number: 1, id: 'hunt:repo:authorization#1', status: 'confirmed', title: 't', cwe: 'CWE-639', severity: 'high', locations: [{ file: 'a.js', line: 1 }], votes: [], duplicates: [], merged: [{ id: 'obvious:checklist-25#5' }] }],
      discarded: [], unverified: [], hints: [], problems: [],
      checklist_25: [{ n: 5, status: 'candidate', evidence: 'no owner check a.js:1 (obvious:checklist-25#5); see also obvious:checklist-25#9' }],
    }
    const md = markdown(rec)
    assert.match(md, /no owner check a.js:1 \(finding #1\); see also obvious:checklist-25#9 \(not a finding\)/)
    assert.match(md, /2 after dedup → 1 after merging 1 as the same defect/)
    // A candidate point whose candidate became a finding is shown as that finding.
    assert.match(md, /\| 5 \| Finding #1 \|/)
  })
  test('finding texts name other findings by their final number', () => {
    const f = (number, id, extra) => ({ number, id, status: 'confirmed', title: 't', cwe: 'CWE-1', severity: 'low', locations: [{ file: 'a.js', line: number }], votes: [], duplicates: [], merged: [], ...extra })
    const rec = {
      stamp: {}, counts: { raw_candidates: 2, after_dedup: 2, votes: 4, confirmed: 2, needs_validation: 0, rejected: 0, unverified: 0, severity_lowered: 0, redactions: 0, by_severity: { critical: 0, high: 0, medium: 0, low: 2, info: 0 } },
      findings: [f(1, 'hunt:repo:session#1', { impact: 'with hunt:repo:session#4 a stolen cookie never expires; unrelated issue#7 stays' }), f(2, 'hunt:repo:session#4')],
      discarded: [{ id: 'sweep:secrets#2', title: 'd', location: 'b.js:1', kind: 'refuted', exclusions: [], reasons: ['impact: no'], merged: [] }], unverified: [], hints: [], problems: [],
    }
    rec.findings[1].evidence = 'see sweep:secrets#2'
    const md = markdown(rec)
    assert.match(md, /with finding #2 a stolen cookie never expires; unrelated issue#7 stays/)
    assert.match(md, /see sweep:secrets#2 \(not a finding\)/)
  })
  test('directory scanner results inside the run folder are dropped', () => {
    const text = JSON.stringify([{ File: 'C:\\r\\.secaudit\\20261209\\ref\\x.md' }, { File: 'notes/config.py' }])
    assert.deepEqual(JSON.parse(dropRunDirResults(text)).map((e) => e.File), ['notes/config.py'])
    assert.equal(dropRunDirResults('not json'), 'not json')
  })
})

describe('workflow scripts', () => {
  test('slug in each workflow is identical to lib slug', () => {
    for (const f of ['secaudit-scan.js', 'secaudit-fixcheck.js']) {
      const src = readFileSync(join(SKILL, 'workflows', f), 'utf8')
      const m = src.match(/const fnv1a = .*\n.*const slug = .*/)
      assert.ok(m, f)
      const wfSlug = new Function(`${m[0]}; return slug`)()
      for (const id of ['hunt:api:injection#3', 'variant:x#1', 'a b/c', 'x'.repeat(200)]) assert.equal(wfSlug(id), slug(id), `${f} ${id}`)
    }
  })
  test('every dimension in the scan workflow has its reference file', () => {
    // Evaluates a block of our own workflow source, never input from an audited repo.
    const src = readFileSync(join(SKILL, 'workflows', 'secaudit-scan.js'), 'utf8')
    const m = src.match(/const TRIGGERED = [\s\S]*?\.map\(\(id, i\) => .*\n/)
    assert.ok(m)
    const dims = new Function(`${m[0]}; return DIMS`)()
    assert.equal(dims.length, 16)
    for (const d of dims) assert.ok(existsSync(join(SKILL, 'reference', 'dimensions', d.file)), d.file)
  })
  test('meta is a pure literal and first statement', () => {
    for (const f of ['secaudit-scan.js', 'secaudit-fixcheck.js']) {
      const src = readFileSync(join(SKILL, 'workflows', f), 'utf8')
      assert.match(src, /^export const meta = \{/)
      assert.ok(!/Date\.now\(\)|Math\.random\(\)|new Date\(\)/.test(src), `${f} avoids non-replayable calls`)
      // Syntax check: wrap the body the way an async runner would.
      const body = src.replace(/^export const meta =/, 'const meta =')
      assert.doesNotThrow(() => new Function('agent', 'parallel', 'pipeline', 'phase', 'log', 'args', 'budget', `return (async () => {${body}\n})`), f)
    }
  })
})
