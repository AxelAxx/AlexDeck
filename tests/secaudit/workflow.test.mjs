// Runs the workflow scripts with every agent replaced by a canned reply, so the orchestration
// (caps, dedup, merges, panels, escalation) is checked without spending a real run.
// Run with: node --test "tests/**/*.test.mjs"
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import { isRepoRef, slug } from '../../decks/secaudit/secaudit/scripts/findings.mjs'

const SKILL = join(import.meta.dirname, '..', '..', 'decks', 'secaudit', 'secaudit')
const AsyncFunction = (async () => {}).constructor
const NO_BUDGET = { total: null, spent: () => 0, remaining: () => Infinity }

// Same contract as the Workflow tool: a failed thunk or stage becomes null, never a rejection.
async function run(file, args, reply, budget = NO_BUDGET) {
  // Evaluates our own workflow source, never input from an audited repository.
  const body = readFileSync(join(SKILL, 'workflows', file), 'utf8').replace(/^export const meta =/, 'const meta =')
  const calls = []
  const logs = []
  const agent = async (prompt, opts = {}) => {
    calls.push({ label: opts.label, prompt, opts })
    return reply(opts.label, prompt, opts)
  }
  const settle = (thunk) => Promise.resolve().then(thunk).catch(() => null)
  const parallel = (thunks) => Promise.all(thunks.map(settle))
  const pipeline = (items, ...stages) => Promise.all(items.map((item, i) => settle(async () => {
    let value = item
    for (const stage of stages) value = await stage(value, item, i)
    return value
  })))
  const fn = new AsyncFunction('agent', 'parallel', 'pipeline', 'phase', 'log', 'args', 'budget', body)
  const result = await fn(agent, parallel, pipeline, () => {}, (m) => logs.push(m), args, budget)
  return { result, calls, logs }
}

const ARGS = { level: 'quick', repo: '/repo', runDir: '/repo/.secaudit/r1', runId: 'r1', commit: 'abc1234', topDirs: ['src'], fileCount: 10 }
const STACK = {
  deployment: 'local-only', languages: ['ts'], guard_active: false,
  triggers: { authentication: true, 'sessions-tokens': false, frontend: false, 'api-surface': true, 'outbound-ssrf': false, 'ai-agents-mcp': false, 'memory-concurrency': false },
}
const component = (id, risk = 'high', dimensions = ['injection', 'authorization']) => ({ id, title: id, paths: ['src'], dimensions, risk })
const cand = (id, cwe, file, line, severity = 'medium', confidence = 'medium') => ({ id, title: `title of ${id}`, dimension: 'injection', cwe, file, line, severity, confidence })
const vote = (verdict, severity, refs = ['src/db.js:10']) => ({ verdict, severity, summary: 's', reasoning: 'r', decisive_refs: refs })
const empty = { candidates: [], files_read: ['src/a.js'], not_reached: [], seams: [] }

// reply(label) built from a table of prefixes; hunters default to "nothing found".
function replies(table) {
  return (label, prompt, opts) => {
    for (const [prefix, value] of Object.entries(table)) {
      if (label === prefix || label.startsWith(prefix)) return typeof value === 'function' ? value(label, prompt, opts) : value
    }
    if (label === 'recon:stack') return STACK
    if (label === 'recon:surface' || label.startsWith('recon:trust')) return 'ok'
    if (label === 'recon:inventory') return { components: [component('api')], skipped: [] }
    if (label.startsWith('critic:')) return { gaps: [] }
    if (label === 'dedup:same-defect') return { clusters: [] }
    if (label.startsWith('verify:')) return vote('false_positive')
    return empty
  }
}
const labels = (calls, prefix) => calls.map((c) => c.label).filter((l) => l.startsWith(prefix))

describe('scan workflow (mocked agents)', () => {
  const A = cand('hunt:repo:injection#1', 'CWE-89', 'src/db.js', 10, 'high', 'high')
  const A2 = cand('hunt:repo:injection#2', 'CWE-89', 'src/db.js', 12, 'medium')
  const C = cand('hunt:repo:crypto-secrets#1', 'CWE-312', 'src/db.js', 24, 'medium', 'high')
  const D = cand('hunt:repo:authentication#1', 'CWE-256', 'src/db.js', 24, 'medium', 'low')
  const E = cand('hunt:repo:authorization#1', 'CWE-639', 'src/routes.js', 6, 'medium')
  const hunters = {
    'hunt:repo:injection': { ...empty, candidates: [A, A2] },
    'hunt:repo:crypto-secrets': { ...empty, candidates: [C] },
    'hunt:repo:authentication': { ...empty, candidates: [D] },
    'hunt:repo:authorization': { ...empty, candidates: [E] },
  }

  test('quick: one hunter per enabled dimension, code dedup, same-defect merge, early-exit panel', async () => {
    const { result, calls } = await run('secaudit-scan.js', ARGS, replies({
      ...hunters,
      'dedup:same-defect': { clusters: [{ ids: [D.id, C.id], reason: 'both: tokens stored in plaintext' }] },
      [`verify:${A.id}:`]: vote('true_positive', 'high'),
    }))
    // 16 dimensions minus the 5 triggers that recon turned off.
    assert.equal(labels(calls, 'hunt:repo:').length, 11)
    assert.deepEqual(labels(calls, 'sweep:secrets').length + labels(calls, 'obvious:checklist-25').length, 2)
    assert.deepEqual(result.counts, { raw: 5, unique: 4, merged: 1, confirmed: 1, needs_validation: 0, rejected: 2, unverified: 0 })
    // A2 folded by file+CWE+line, D by the merge: neither gets a panel.
    // Early exit: C and E are rejected by the first two lenses (2 votes each). A is confirmed
    // high by both, and quick has no escalation, so it still gets the third vote.
    assert.equal(labels(calls, 'verify:').length, 7)
    assert.deepEqual(labels(calls, `verify:${A.id}:`).map((l) => l.split(':').pop()), ['reachability', 'impact', 'defenses'])
    assert.deepEqual(labels(calls, `verify:${C.id}:`).map((l) => l.split(':').pop()), ['reachability', 'impact'])
    assert.equal(labels(calls, `verify:${D.id}`).length, 0)
    assert.equal(labels(calls, `verify:${A2.id}`).length, 0)
    assert.deepEqual(result.merged, [{ into: C.id, ids: [D.id], reason: 'both: tokens stored in plaintext' }])
    // Same-line pairs are listed for an explicit decision; pairs on different lines are not.
    const mergePrompt = calls.find((c) => c.label === 'dedup:same-defect').prompt
    assert.ok([`${C.id} + ${D.id}`, `${D.id} + ${C.id}`].some((p) => mergePrompt.includes(`${p} (src/db.js:24)`)), mergePrompt)
    assert.ok(!mergePrompt.includes(`${A.id} + `))
    const prompt = calls.find((c) => c.label === `verify:${C.id}:impact`).prompt
    assert.match(prompt, /merged into this candidate as the same defect/)
    assert.ok(prompt.includes(D.id))
    assert.ok(prompt.includes(`/repo/.secaudit/r1/votes/${slug(C.id)}.impact.json`))
    const confirmed = result.results.find((r) => r.id === A.id)
    assert.equal(confirmed.status, 'confirmed')
    assert.equal(confirmed.severity, 'high')
    assert.equal(confirmed.panel, '3 of 3')
    assert.equal(result.results.find((r) => r.id === C.id).panel, '0 of 2')
    // quick: no escalation, critic, wildcard or variants.
    assert.equal(calls.filter((c) => /escalation|critic|wildcard|variant/.test(c.label)).length, 0)
    assert.equal(result.agents, calls.length)
  })

  test('code dedup makes the most severe report the head the panel sees', async () => {
    const mild = { ...cand('hunt:repo:crypto-secrets#1', 'CWE-798', 'src/config.ts', 5, 'low'), title: 'key currently unused by any caller' }
    const sharp = cand('sweep:secrets#1', 'CWE-798', 'src/config.ts', 5, 'high')
    const { result, calls } = await run('secaudit-scan.js', ARGS, replies({
      'hunt:repo:crypto-secrets': { ...empty, candidates: [mild] },
      'sweep:secrets': { ...empty, candidates: [sharp] },
    }))
    assert.equal(result.counts.unique, 1)
    assert.equal(labels(calls, `verify:${mild.id}`).length, 0)
    const prompt = calls.find((c) => c.label === `verify:${sharp.id}:impact`).prompt
    assert.ok(prompt.includes(`Also reported as: ${mild.id}`))
    assert.match(prompt, /Only the shape of the value makes it a placeholder/)
  })

  test('the threat model gets a line budget from the repository size', async () => {
    const small = await run('secaudit-scan.js', ARGS, replies({}))
    assert.match(small.calls.find((c) => c.label === 'recon:trust').prompt, /at most 120 lines/)
    const big = await run('secaudit-scan.js', { ...ARGS, fileCount: 5000 }, replies({}))
    assert.match(big.calls.find((c) => c.label === 'recon:trust').prompt, /at most 400 lines/)
  })

  test('coverage is reported as the union of files read, with unread top-level folders', async () => {
    const { result, calls } = await run('secaudit-scan.js', { ...ARGS, topDirs: ['src', 'drizzle'] }, replies({
      'hunt:repo:injection': { ...empty, files_read: ['/repo/src/a.js:12', 'src\\b.js', '/repo/.secaudit/r1/ref/hunting.md', 'C:/Users/x/.claude/y.md'] },
    }))
    // src/a.js is read by every hunter, once with an absolute path and a line: it counts once.
    assert.equal(result.coverage_union.files_read, 2)
    assert.equal(result.coverage_union.files_tracked, 10)
    assert.deepEqual(result.coverage_union.top_dirs_unread, ['drizzle'])
    assert.match(calls.find((c) => c.label === 'obvious:checklist-25').prompt, /"not_verified", never "checked"/)
  })

  test('unreliable merge proposals are ignored', async () => {
    const { result, logs } = await run('secaudit-scan.js', ARGS, replies({
      ...hunters,
      'dedup:same-defect': { clusters: [{ ids: [C.id, 'made-up#9'], reason: 'x' }, { ids: [A.id, E.id], reason: 'y' }, { ids: [E.id, C.id], reason: 'E twice' }] },
    }))
    // Only the well-formed cluster (A, E) is applied; the other two name an unknown or a reused id.
    assert.equal(result.counts.merged, 1)
    assert.equal(result.merged[0].into, A.id)
    assert.equal(logs.filter((l) => l.includes('ignored a cluster')).length, 2)
  })

  test('a vote that cites only run artifacts is retried once, then the candidate is unverified', async () => {
    const { result, calls } = await run('secaudit-scan.js', ARGS, replies({
      'hunt:repo:injection': { ...empty, candidates: [A] },
      [`verify:${A.id}:`]: vote('true_positive', 'high', ['threat-model.yaml:12', '.secaudit/r1/recon-surface.md:3']),
    }))
    // The first two votes fail twice each; a third vote could not complete the panel, so none is asked.
    assert.equal(labels(calls, `verify:${A.id}:`).length, 4)
    assert.equal(labels(calls, `verify:${A.id}:`).filter((l) => l.endsWith(':r1')).length, 2)
    assert.equal(result.results[0].status, 'unverified')
  })

  test('agent cap: the most severe candidates get a full panel, the rest are listed as unverified', async () => {
    const { result, calls } = await run('secaudit-scan.js', { ...ARGS, maxAgents: 25 }, replies(hunters))
    const verified = result.results.filter((r) => r.status !== 'unverified')
    assert.equal(verified.length, 2)
    assert.ok(verified.some((r) => r.id === A.id), 'the high one is verified first')
    for (const r of verified) assert.equal(r.votes.length, 2)
    assert.deepEqual(result.results.filter((r) => r.status === 'unverified').map((r) => r.reason), ['agent cap', 'agent cap'])
    assert.ok(calls.length <= 25)
  })

  test('early exit: the third lens votes only when the first two disagree', async () => {
    const M = cand('hunt:repo:injection#1', 'CWE-89', 'src/db.js', 10, 'medium')
    const base = { 'hunt:repo:injection': { ...empty, candidates: [M] } }
    const agree = await run('secaudit-scan.js', ARGS, replies({ ...base, 'verify:': vote('true_positive', 'medium') }))
    assert.deepEqual(labels(agree.calls, 'verify:').map((l) => l.split(':').pop()), ['reachability', 'impact'])
    assert.deepEqual([agree.result.results[0].status, agree.result.results[0].confidence, agree.result.results[0].panel], ['confirmed', 'medium', '2 of 2'])
    const split = await run('secaudit-scan.js', ARGS, replies({ ...base, [`verify:${M.id}:impact`]: vote('false_positive'), 'verify:': vote('true_positive', 'medium') }))
    assert.deepEqual(labels(split.calls, 'verify:').map((l) => l.split(':').pop()), ['reachability', 'impact', 'defenses'])
    assert.deepEqual([split.result.results[0].status, split.result.results[0].confidence, split.result.results[0].panel], ['confirmed', 'low', '2 of 3'])
    // Two needs_validation votes are not a settled verdict: the third lens still votes.
    const open = await run('secaudit-scan.js', ARGS, replies({ ...base, 'verify:': { ...vote('needs_validation'), blocker: 'is it exposed?' } }))
    assert.equal(labels(open.calls, 'verify:').length, 3)
    assert.equal(open.result.results[0].status, 'needs_validation')
  })

  test('deep keeps three votes per candidate', async () => {
    const M = cand('hunt:api:injection#1', 'CWE-89', 'src/db.js', 10, 'medium')
    const { result, calls } = await run('secaudit-scan.js', { ...ARGS, level: 'deep' }, replies({ 'hunt:api:injection': { ...empty, candidates: [M] } }))
    assert.deepEqual(labels(calls, `verify:${M.id}:`).map((l) => l.split(':').pop()).sort(), ['defenses', 'impact', 'reachability'])
    assert.equal(result.results.find((r) => r.id === M.id).panel, '0 of 3')
  })

  test('token budget exhausted: no panel is started', async () => {
    let afterMerge = false
    const budget = { total: 1_000_000, spent: () => 0, remaining: () => (afterMerge ? 0 : 1_000_000) }
    const { result, calls } = await run('secaudit-scan.js', ARGS, replies({
      ...hunters,
      'dedup:same-defect': () => { afterMerge = true; return { clusters: [] } },
    }), budget)
    assert.equal(labels(calls, 'verify:').length, 0)
    assert.equal(result.counts.unverified, 4)
    assert.ok(result.results.every((r) => r.reason === 'agent cap or token budget'))
  })

  test('standard: matrix with safe unique component ids, critic gaps, escalation and variants', async () => {
    const H = cand('hunt:api:injection#1', 'CWE-89', 'src/db.js', 10, 'high', 'high')
    const V = cand(`variant:${slug(H.id)}#1`, 'CWE-89', 'src/other.js', 40, 'high')
    const { result, calls, logs } = await run('secaudit-scan.js', { ...ARGS, level: 'standard' }, replies({
      'recon:inventory': { components: [component('API'), component('API'), component('Web UI', 'low')], skipped: [] },
      'hunt:api:injection': { ...empty, candidates: [H], seams: ['api -> web: session id'] },
      'critic:1': { gaps: [{ focus: 'src/jobs', dimension: 'injection', reason: 'nobody read it' }, { focus: 'src/ui', dimension: 'frontend', reason: 'dimension is off' }] },
      [`variant:${slug(H.id)}`]: { ...empty, candidates: [V] },
      'verify:': vote('true_positive', 'high'),
    }))
    const hunts = labels(calls, 'hunt:')
    assert.deepEqual([...new Set(hunts.map((l) => l.split(':')[1]))].sort(), ['api', 'api-2', 'web-ui'])
    assert.equal(new Set(hunts).size, hunts.length, 'no two hunters share a label, so no candidates file is overwritten')
    assert.ok(hunts.includes('hunt:web-ui:all'), 'low-risk components get one hunter for all dimensions')
    assert.deepEqual(labels(calls, 'gap:'), ['gap:1:1:injection'])
    for (const special of ['sweep:seams', 'sweep:uncovered', 'wildcard']) assert.equal(labels(calls, special).length, 1, special)
    assert.deepEqual(labels(calls, `verify:${H.id}:escalation`).sort(), [`verify:${H.id}:escalation1`, `verify:${H.id}:escalation2`])
    // standard: two agreeing votes settle a high finding, because escalation re-reads it anyway.
    assert.equal(labels(calls, `verify:${H.id}:defenses`).length, 0)
    assert.equal(labels(calls, `variant:${slug(H.id)}`).length, 1)
    assert.equal(result.counts.confirmed, 2)
    assert.ok(logs.some((l) => l.startsWith('Variants: 1 seeds, 1 new candidates')))
    assert.equal(result.guard_active_in_subagents, false)
  })

  test('recon failures stop the run before any hunter', async () => {
    await assert.rejects(run('secaudit-scan.js', ARGS, replies({ 'recon:trust': null })), /recon:trust failed twice/)
    await assert.rejects(run('secaudit-scan.js', { ...ARGS, level: 'huge' }, replies({})), /unknown level/)
  })

  test('the verifier prompt rates a real-looking committed secret high even when nothing here uses it', async () => {
    const K = cand('sweep:secrets#1', 'CWE-798', 'src/config.ts', 5, 'high')
    const { calls } = await run('secaudit-scan.js', ARGS, replies({ 'sweep:secrets': { ...empty, candidates: [K] } }))
    const prompt = calls.find((c) => c.label === `verify:${K.id}:impact`).prompt
    assert.match(prompt, /neither refutes it nor lowers its severity/)
    assert.ok(!/unused consumer lowers severity/.test(prompt))
  })

  test('early-exit rule is the same in the workflow and in findings.mjs', () => {
    const rule = (f) => readFileSync(join(SKILL, f), 'utf8').match(/const settledByTwo = (.*)/)[1]
    assert.equal(rule('workflows/secaudit-scan.js'), rule('scripts/findings.mjs'))
  })

  test('repository-ref rule is the same in the workflow and in findings.mjs', () => {
    const src = readFileSync(join(SKILL, 'workflows', 'secaudit-scan.js'), 'utf8')
    const m = src.match(/const RUN_ARTIFACT = .*\n.*const isRepoRef = .*/)
    assert.ok(m)
    const wf = new Function(`${m[0]}; return isRepoRef`)()
    const refs = ['src/a.ts:10', 'src/a.ts:10-14', 'abc1234:src/a.ts:5', 'docs/threat-model.yaml:3', 'src/candidates/list.ts:9', 'threat-model.yaml:219-221', 'threat-model.yaml actors S1', '.secaudit/r1/threat-model.yaml:62', 'C:/x/.secaudit/r1/recon-stack.md:4', 'candidates/hunt-a.jsonl:1', './threat-model.yaml:7', 'src/a.ts', '', null, 'candidates/models.py:12']
    for (const r of refs) assert.equal(wf(r), isRepoRef(r), String(r))
    // The last one is a repository that has its own candidates/ folder: still valid evidence.
    assert.deepEqual(refs.map((r) => isRepoRef(r)), [true, true, true, true, true, false, false, false, false, false, false, false, false, false, true])
  })
})

describe('fixcheck workflow (mocked agents)', () => {
  test('a fix passes only when closure, bypass and behaviour all pass', async () => {
    const args = { repo: '/repo', runDir: '/repo/.secaudit/r1', baseCommit: 'abc', fixed: [{ id: 'a#1', title: 't', cwe: 'CWE-89', file: 'src/db.js', line: 10, commits: ['c1'] }, { id: 'b#1', title: 't', cwe: 'CWE-22', file: 'src/f.js', line: 3 }] }
    const ok = { verdict: 'pass', reasoning: 'r', decisive_refs: ['src/db.js:10'] }
    const { result, calls } = await run('secaudit-fixcheck.js', args, (label) => (label === 'fixcheck:b#1:bypass' ? null : ok))
    assert.equal(calls.length, 6)
    assert.deepEqual(result.results.map((r) => [r.id, r.pass]), [['a#1', true], ['b#1', false]])
    assert.ok(calls[0].prompt.includes(`/repo/.secaudit/r1/fixcheck/${slug('a#1')}.`))
  })
  test('the behaviour lens is told which behaviour changes the user approved', async () => {
    const args = { repo: '/repo', runDir: '/r', baseCommit: 'abc', fixed: [{ id: 'a#1', title: 't', cwe: 'CWE-89', file: 'src/db.js', line: 10, approved_behaviour: ['% and _ match literally'] }] }
    const { calls } = await run('secaudit-fixcheck.js', args, () => ({ verdict: 'pass', reasoning: 'r', decisive_refs: ['src/db.js:10'] }))
    assert.match(calls.find((c) => c.label.endsWith(':behaviour')).prompt, /approved at triage: % and _ match literally/)
    assert.doesNotMatch(calls.find((c) => c.label.endsWith(':closure')).prompt, /approved at triage/)
  })
})
