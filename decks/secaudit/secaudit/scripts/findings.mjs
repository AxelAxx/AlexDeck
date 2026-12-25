#!/usr/bin/env node
// Turn a run directory (candidates + votes) into the record JSON, deterministically.
//   node findings.mjs build <runDir>
//   node findings.mjs set <findings.json> <number> <status> [--note "..."] [--ref <commit/PR>]
//   node findings.mjs slug <id>      (file stem agents must use for votes/<stem>.<lens>.json)
// All counts in the record come from here, never from the model.
import { createHash } from 'node:crypto'
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { isAbsolute, join, resolve } from 'node:path'
import { isSensitive, normPath, parseArgs, redact, slug, stripControl, tildify } from './lib.mjs'

export const SEV = ['info', 'low', 'medium', 'high', 'critical']
const rank = (s) => SEV.indexOf(s)
const PANEL = ['reachability', 'impact', 'defenses']
// Credential findings never carry code snippets: the snippet would be the secret. Exposure CWEs
// (logs, files, debug output) are included because their snippet is often the leaked value.
const CREDENTIAL_CWES = new Set(['CWE-798', 'CWE-259', 'CWE-321', 'CWE-522', 'CWE-312', 'CWE-256', 'CWE-260', 'CWE-547', 'CWE-532', 'CWE-538', 'CWE-540', 'CWE-615', 'CWE-200'])
export const STATUSES = ['open', 'fixed', 'accepted', 'needs_validation', 'discarded']
const CONFIDENCE = ['low', 'medium', 'high']

export { slug }
// Must stay identical to isRepoRef in workflows/secaudit-scan.js. Evidence is repository code:
// the threat model, recon notes and candidate records are other agents' claims, so a ref into the
// run directory proves nothing (first calibration: 26 of 75 votes cited the threat model).
const RUN_ARTIFACT = /\.secaudit[\\/]|^(\.[\\/])?(threat-model\.yaml|recon-[a-z]+\.md|checklist-25\.json|merges\.json|candidates[\\/][^\\/:]+\.jsonl)/i
export const isRepoRef = (r) => typeof r === 'string' && /:\d+/.test(r) && !RUN_ARTIFACT.test(r.trim())
const norm = (f) => normPath(f).toLowerCase()
const cweKey = (c) => String(c || '').toUpperCase().replace(/\s+/g, '')
const isCredential = (c) => CREDENTIAL_CWES.has(cweKey(c.cwe))

export const severityOf = (s) => {
  const v = String(s || '').trim().toLowerCase()
  return SEV.includes(v) ? v : null
}

// Candidate paths come from agents: only repo-relative paths that stay inside the repo are read.
export function safeRelPath(file) {
  const p = normPath(file || '')
  if (!p || isAbsolute(p) || /^[A-Za-z]:/.test(p) || p.split('/').includes('..')) return null
  return p
}

export function primaryLocation(c) {
  const locs = c.locations || []
  return locs.find((l) => l.role === 'sink' || l.role === 'missing-check') || locs[0] || { file: c.file, line: c.line }
}

export function fingerprint(repo, c, sensitiveGlobs = []) {
  const loc = primaryLocation(c)
  const file = safeRelPath(loc.file)
  // Secret files and credential findings are fingerprinted without their content: hashing the
  // lines around a secret would make the fingerprint a guessable digest of it.
  if (!file || isCredential(c) || isSensitive(file, sensitiveGlobs)) {
    return `v1:${createHash('sha256').update(`${cweKey(c.cwe)}|${norm(file || String(loc.file))}`).digest('hex')}`
  }
  let window = c.title || ''
  try {
    const lines = readFileSync(join(repo, file), 'utf8').split(/\r?\n/)
    window = lines.slice(Math.max(0, loc.line - 4), loc.line + 3).join('\n').replace(/\s+/g, ' ').trim()
  } catch { /* file gone: fall back to the title */ }
  return `v1:${createHash('sha256').update(`${cweKey(c.cwe)}|${norm(file)}|${window}`).digest('hex')}`
}

// Same rule as the workflow: same file, same CWE, primary lines within 3.
export function groupDuplicates(cands, hasVotes) {
  const groups = []
  for (const c of cands) {
    const loc = primaryLocation(c)
    const g = groups.find((x) => norm(x.loc.file) === norm(loc.file) && cweKey(x.c.cwe) === cweKey(c.cwe) && Math.abs(x.loc.line - loc.line) <= 3)
    if (!g) { groups.push({ c, loc, dups: [] }); continue }
    if (!hasVotes(g.c.id) && hasVotes(c.id)) { g.dups.push(g.c); g.c = c; g.loc = loc } else g.dups.push(c)
  }
  return groups
}

// Groups without any vote (their verifier failed, or the workflow merged them differently) fold
// into a voted group on the same file and CWE nearby, so a duplicate never shows up as
// "unverified" next to its own verdict.
export function foldUnvoted(groups, hasVotes) {
  const voted = groups.filter((g) => hasVotes(g.c.id))
  return groups.filter((g) => {
    if (hasVotes(g.c.id)) return true
    const host = voted.find((x) => norm(x.loc.file) === norm(g.loc.file) && cweKey(x.c.cwe) === cweKey(g.c.cwe) && Math.abs(x.loc.line - g.loc.line) <= 10)
    if (!host) return true
    host.dups.push(g.c, ...g.dups)
    return false
  })
}

// Same-defect merges proposed by the workflow's dedup agent (<run>/merges.json). Honoured only
// when exactly one member of a cluster was verified: then the others are that defect's other
// reports. Anything else (no file, a cluster the workflow refused, a failed panel) leaves the
// groups apart, so a bad merges file can only produce "unverified" entries, never hide one.
// The file holds the agent's raw proposal, so the workflow's structural checks are repeated
// here: 2 to 5 members, and an id belongs to the first cluster that names it.
export function foldMerged(groups, clusters, hasVotes) {
  const idsOf = (g) => [g.c.id, ...g.dups.map((d) => d.id)]
  const gone = new Set()
  const taken = new Set()
  for (const cl of clusters) {
    const ids = new Set(cl.ids)
    if (ids.size < 2 || ids.size > 5 || [...ids].some((id) => taken.has(id))) continue
    ids.forEach((id) => taken.add(id))
    const members = groups.filter((g) => !gone.has(g) && idsOf(g).some((id) => ids.has(id)))
    const hosts = members.filter((g) => hasVotes(g.c.id))
    if (hosts.length !== 1) continue
    const host = hosts[0]
    for (const g of members) {
      if (g === host) continue
      host.merged = [...(host.merged || []), { id: g.c.id, title: g.c.title, cwe: cweKey(g.c.cwe), location: `${normPath(g.loc.file || '')}:${g.loc.line}`, reason: cl.reason || null }]
      host.dups.push(g.c, ...g.dups)
      gone.add(g)
    }
  }
  return groups.filter((g) => !gone.has(g))
}

// Early exit (quick and standard): the workflow asks reachability and impact first and skips
// defenses when they agree, because two equal verdicts already decide a 2-of-3 vote. Must stay
// identical to settledByTwo in workflows/secaudit-scan.js. The rule does not know the level: two
// agreeing first votes also settle a panel whose third vote was asked for and failed, and the
// record says "2 of 2" either way.
export const settledByTwo = (a, b) => Boolean(a && b && a.verdict === b.verdict && (a.verdict === 'true_positive' || a.verdict === 'false_positive'))

export function tally(reportedIn, votes, opts = {}) {
  const reported = severityOf(reportedIn) || 'medium'
  const panel = PANEL.map((l) => votes[l]).filter(Boolean)
  const early = !votes[PANEL[2]] && settledByTwo(votes[PANEL[0]], votes[PANEL[1]])
  if (panel.length < PANEL.length && !early) return { status: 'unverified', severity: null, confidence: null }
  const tp = panel.filter((v) => v.verdict === 'true_positive')
  const nv = panel.filter((v) => v.verdict === 'needs_validation')
  let status = 'rejected'
  if (tp.length >= 2) status = 'confirmed'
  else if (nv.length >= 2 || (tp.length === 1 && nv.length === 1)) status = 'needs_validation'
  const panelText = `${tp.length} of ${panel.length}`
  if (status !== 'confirmed') return { status, severity: null, confidence: null, panel: panelText }
  // A missing or malformed vote severity counts as the reported one: verifiers can only lower it.
  const s = tp.map((v) => rank(severityOf(v.severity) || reported)).sort((a, b) => a - b)
  const cap = rank(severityOf(opts.cap) || reported)
  let severity = SEV[Math.min(s[Math.floor((s.length - 1) / 2)], cap)]
  const esc = ['escalation1', 'escalation2'].map((l) => votes[l]).filter(Boolean)
  if (esc.some((v) => v.verdict === 'false_positive')) return { status: 'needs_validation', severity: null, confidence: null, panel: panelText, escalation: 'refuted-by-escalation' }
  const escSev = esc.map((v) => severityOf(v.severity)).filter(Boolean).map(rank)
  if (escSev.length) severity = SEV[Math.min(rank(severity), ...escSev)]
  // Unanimous (3 of 3, or 2 of 2 on an early exit) starts at medium; a dissent starts at low.
  let conf = tp.length === panel.length ? 1 : 0
  // Independent evidence beyond reading raises confidence one step.
  if (esc.length || ['tool-assisted', 'executed'].includes(opts.verificationLevel)) conf++
  return { status, severity, confidence: CONFIDENCE[Math.min(conf, 2)], panel: panelText, escalation: esc.length ? 'held' : null }
}

// Facts only the scan workflow knows (the lead saves its return value as scan-result.json);
// copied by code so the record does not depend on the lead transcribing them.
function scanFacts(r) {
  if (!r || typeof r !== 'object') return null
  return { agents: r.agents ?? null, guard_active_in_subagents: r.guard_active_in_subagents ?? null, coverage_union: r.coverage_union ?? null, missing_dirs: r.missing_dirs ?? [], skipped: r.skipped ?? [] }
}

// Scanner outputs live in the scratch run directory: keep their path relative to it, so the
// committed record never carries the user's home path.
function scannerSummary(list, runDir) {
  if (!Array.isArray(list)) return list
  const base = `${normPath(resolve(runDir))}/`.toLowerCase()
  return list.map((s) => {
    if (typeof s?.output !== 'string') return s
    const out = normPath(s.output)
    return { ...s, output: out.toLowerCase().startsWith(base) ? out.slice(base.length) : tildify(out) }
  })
}

// "excluded": every rejecting verifier applied a scope rule, so the claim may be true and worth
// hardening. "refuted": at least one found the claim wrong on the facts.
function discardKind(f) {
  const against = f.votes.filter((x) => PANEL.includes(x.lens) && x.verdict === 'false_positive')
  return against.length && against.every((x) => x.exclusion) ? 'excluded' : 'refuted'
}

function readJsonl(path, problems) {
  return readFileSync(path, 'utf8').split(/\r?\n/).filter((l) => l.trim()).flatMap((l, i) => {
    try { return [JSON.parse(l)] } catch (e) { problems.push(`${path}:${i + 1}: invalid JSON (${e.message})`); return [] }
  })
}

function scrub(value, counter) {
  if (typeof value === 'string') { const r = redact(stripControl(value)); counter.n += r.count; return r.text }
  if (Array.isArray(value)) return value.map((v) => scrub(v, counter))
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, scrub(v, counter)]))
  return value
}

export function build(runDir) {
  const stamp = JSON.parse(readFileSync(join(runDir, 'stamp.json'), 'utf8'))
  const repo = stamp.repo
  const sensitiveGlobs = stamp.sensitive_globs || []
  const problems = []
  const candDir = join(runDir, 'candidates')
  const cands = existsSync(candDir) ? readdirSync(candDir).filter((f) => f.endsWith('.jsonl')).sort().flatMap((f) => readJsonl(join(candDir, f), problems).map((c) => ({ ...c, _file: f }))) : []
  const votes = {}
  const voteDir = join(runDir, 'votes')
  for (const f of existsSync(voteDir) ? readdirSync(voteDir).filter((x) => x.endsWith('.json')) : []) {
    const m = f.match(/^(.*)\.([a-z0-9]+)\.json$/)
    if (!m) continue
    try {
      const v = JSON.parse(readFileSync(join(voteDir, f), 'utf8'))
      const refs = Array.isArray(v.decisive_refs) ? v.decisive_refs.filter(isRepoRef) : []
      if (!refs.length) { problems.push(`votes/${f}: no decisive_refs in the repository (vote ignored)`); continue }
      ;(votes[m[1]] ||= {})[m[2]] = { ...v, decisive_refs: refs }
    } catch (e) { problems.push(`votes/${f}: invalid JSON (${e.message})`) }
  }
  const valid = cands.filter((c) => {
    const ok = c.id && c.title && c.cwe && (c.locations?.length || (c.file && c.line))
    if (!ok) problems.push(`${c._file}: candidate ${c.id || '(no id)'} lacks id/title/cwe/locations`)
    return ok
  })
  const hasVotes = (id) => Boolean(votes[slug(id)])
  const mergesFile = existsSync(join(runDir, 'merges.json')) ? (() => { try { return JSON.parse(readFileSync(join(runDir, 'merges.json'), 'utf8')) } catch (e) { problems.push(`merges.json: invalid JSON (${e.message}); no same-defect merges applied`); return null } })() : null
  const clusters = (Array.isArray(mergesFile?.clusters) ? mergesFile.clusters : []).filter((cl) => Array.isArray(cl?.ids) && cl.ids.every((id) => typeof id === 'string'))
  // Same order as the workflow: code dedup, then the same-defect merges, then the unvoted
  // leftovers. Folding unvoted groups first swallowed merged members by proximity, so the
  // record counted 20 after dedup and 3 merges where the workflow counted 22 and 5.
  const beforeMerge = groupDuplicates(valid, hasVotes)
  const afterMerge = foldMerged(beforeMerge, clusters, hasVotes)
  const groups = foldUnvoted(afterMerge, hasVotes)
  for (const g of groups) if (!hasVotes(g.c.id)) problems.push(`${g.c.id}: no votes found (expected votes/${slug(g.c.id)}.<lens>.json)`)
  const counter = { n: 0 }
  const reportedOf = (x) => severityOf(x.severity_detail?.reported || x.severity)
  const out = groups.map(({ c, dups, merged }) => {
    const v = votes[slug(c.id)] || {}
    const reported = reportedOf(c) || 'medium'
    if (!reportedOf(c)) problems.push(`${c.id}: missing or invalid reported severity (treated as medium)`)
    // Never above what any reporter in the duplicate group claimed.
    const cap = SEV[Math.max(...[c, ...dups].map((x) => rank(reportedOf(x) || 'medium')))]
    const t = tally(reported, v, { cap, verificationLevel: c.verification_level })
    const credential = isCredential(c)
    const locations = (c.locations || [{ role: 'sink', file: c.file, line: c.line }]).map((l) => {
      const rel = safeRelPath(l.file)
      const loc = { ...l, file: rel || normPath(l.file || '') }
      if (credential) delete loc.snippet
      if (!rel) { problems.push(`${c.id}: location ${loc.file} is not a path inside the repo`); return loc }
      // Sensitive files are never opened, not even to count lines.
      if (isSensitive(rel, sensitiveGlobs)) { delete loc.snippet; return loc }
      const abs = join(repo, rel)
      if (!existsSync(abs)) problems.push(`${c.id}: location ${rel} does not exist`)
      else if (loc.line > readFileSync(abs, 'utf8').split(/\r?\n/).length) problems.push(`${c.id}: ${rel}:${loc.line} is past the end of the file`)
      return loc
    })
    const f = {
      id: c.id, fingerprint: fingerprint(repo, { ...c, locations }, sensitiveGlobs), title: c.title, dimension: c.dimension, cwe: cweKey(c.cwe),
      standards: c.standards || [], status: t.status, severity: t.severity, reported_severity: cap, confidence: t.confidence,
      verification_level: c.verification_level || 'read', panel: t.panel || null, escalation: t.escalation || null,
      locations, evidence: c.evidence, attacker: c.attacker, attack_scenario: c.attack_scenario, preconditions: c.preconditions || [],
      impact: c.impact || null, severity_detail: c.severity_detail || null, suggested_fix: c.suggested_fix || null,
      prior: c.prior || null, variant_of: c.variant_of || null, scanner: c.scanner || null,
      reporters: [c._file.replace(/\.jsonl$/, ''), ...dups.map((d) => d._file.replace(/\.jsonl$/, ''))],
      duplicates: dups.map((d) => d.id), merged: merged || [],
      votes: Object.entries(v).map(([lens, x]) => ({ lens, verdict: x.verdict, severity: severityOf(x.severity), summary: x.summary || null, reasoning: x.reasoning, decisive_refs: x.decisive_refs, exclusion: x.exclusion || null, blocker: x.blocker || null })),
    }
    return scrub(f, counter)
  })
  const order = (f) => [{ confirmed: 0, needs_validation: 1, unverified: 2, rejected: 3 }[f.status], -rank(f.severity || 'info'), -CONFIDENCE.indexOf(f.confidence || 'low')]
  out.sort((a, b) => { const x = order(a), y = order(b); for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return x[i] - y[i]; return a.id.localeCompare(b.id) })
  let n = 0
  for (const f of out) if (f.status === 'confirmed' || f.status === 'needs_validation') { f.number = ++n; f.record_status = f.status === 'confirmed' ? 'open' : 'needs_validation' }
  // Second net behind the workflow's same-defect merge: two numbered findings anchored on the
  // same line under different CWEs. A hint, not a problem: two real bugs can share a line (on
  // the first real run a 3-line window flagged 13 pairs and only 2 were duplicates).
  const hints = []
  const numbered = out.filter((f) => f.number)
  for (const a of numbered) {
    for (const b of numbered) {
      if (b.number <= a.number) continue
      const la = a.locations[0]
      const lb = b.locations[0]
      if (norm(la.file) !== norm(lb.file) || la.line !== lb.line) continue
      ;(a.possible_duplicates ||= []).push(b.number)
      ;(b.possible_duplicates ||= []).push(a.number)
      hints.push(`possible duplicates #${a.number} and #${b.number} (${la.file}:${la.line}, ${a.cwe} / ${b.cwe}): show them as one finding in the record if they share a root cause`)
    }
  }
  // A merge is a claim by one agent. Confirmed groups show their merged reports in the record;
  // a refuted or unverified group could be burying a different, real defect. A group excluded
  // by a scope rule is usually fine (second calibration: the only such problem was a correct
  // merge of two "no audit log" reports), so it becomes a hint.
  for (const f of out) {
    if (!f.merged.length || f.status === 'confirmed') continue
    if (f.status === 'rejected' && discardKind(f) === 'excluded') { hints.push(`${f.id} was excluded by rule (${[...new Set(f.votes.map((x) => x.exclusion).filter(Boolean))].join('; ')}) and carries merged reports ${f.merged.map((m) => m.id).join(', ')}: check the same rule covers them`); continue }
    problems.push(`${f.id} (${f.status}) carries merged reports ${f.merged.map((m) => m.id).join(', ')}: check they describe the same defect; if not, delete that cluster from merges.json and re-run the panel for them`)
  }
  const count = (s) => out.filter((f) => f.status === s).length
  const bySev = Object.fromEntries(SEV.slice().reverse().map((s) => [s, out.filter((f) => f.status === 'confirmed' && f.severity === s).length]))
  const voteCount = Object.values(votes).reduce((a, v) => a + Object.keys(v).length, 0)
  const lowered = out.filter((f) => f.status === 'confirmed' && rank(f.severity) < rank(f.reported_severity)).length
  const readOptional = (p) => {
    if (!existsSync(p)) return null
    try { return JSON.parse(readFileSync(p, 'utf8')) } catch (e) { problems.push(`${normPath(p)}: invalid JSON (${e.message})`); return null }
  }
  // The record is committed: never leak the user's home path into it.
  const run = stamp.run ? { ...stamp.run, dir: tildify(stamp.run.dir) } : null
  const record = {
    secaudit: 1,
    stamp: { repo: tildify(stamp.repo), branch: stamp.branch, commit: stamp.commit, dirty: stamp.dirty, run },
    counts: { raw_candidates: valid.length, after_dedup: beforeMerge.length, merged_same_defect: beforeMerge.length - afterMerge.length, verified_groups: groups.length, votes: voteCount, confirmed: count('confirmed'), by_severity: bySev, needs_validation: count('needs_validation'), rejected: count('rejected'), unverified: count('unverified'), severity_lowered: lowered, redactions: counter.n },
    findings: out.filter((f) => f.status === 'confirmed' || f.status === 'needs_validation'),
    discarded: out.filter((f) => f.status === 'rejected').map((f) => {
      const against = f.votes.filter((x) => PANEL.includes(x.lens) && x.verdict === 'false_positive')
      const exclusions = [...new Set(against.map((x) => x.exclusion).filter(Boolean))]
      const kind = discardKind(f)
      return { id: f.id, title: f.title, cwe: f.cwe, location: `${f.locations[0].file}:${f.locations[0].line}`, kind, exclusions, merged: f.merged.map((m) => m.id), reasons: f.votes.filter((x) => x.verdict !== 'true_positive').map((x) => `${x.lens}: ${x.exclusion ? `[${x.exclusion}] ` : ''}${x.summary || String(x.reasoning).slice(0, 400)}`) }
    }),
    unverified: out.filter((f) => f.status === 'unverified').map((f) => ({ id: f.id, title: f.title, votes_present: f.votes.map((x) => x.lens) })),
    checklist_25: readOptional(join(runDir, 'checklist-25.json')),
    scan: scanFacts(readOptional(join(runDir, 'scan-result.json'))),
    scanners: scannerSummary(readOptional(join(runDir, 'scanners', 'summary.json')), runDir),
    hints,
    problems: problems.map((p) => tildify(p)),
  }
  writeFileSync(join(runDir, 'findings.json'), JSON.stringify(record, null, 2))
  return record
}

export function setStatus(file, number, status, note, ref) {
  if (!STATUSES.includes(status)) throw new Error(`status must be one of ${STATUSES.join(', ')}`)
  const rec = JSON.parse(readFileSync(file, 'utf8'))
  const f = rec.findings.find((x) => x.number === Number(number))
  if (!f) throw new Error(`no finding #${number}`)
  f.record_status = status
  if (note) f.status_note = redact(stripControl(note)).text
  if (ref) f.status_ref = redact(stripControl(ref)).text
  writeFileSync(file, JSON.stringify(rec, null, 2))
  return f
}

if (process.argv[1] && process.argv[1].endsWith('findings.mjs')) {
  const a = parseArgs(process.argv.slice(2))
  const [cmd, target, num, status] = a._
  if (cmd === 'build' && target) {
    const r = build(resolve(target))
    process.stdout.write(`${JSON.stringify({ counts: r.counts, problems: r.problems, hints: r.hints, findings: r.findings.map((f) => ({ number: f.number, severity: f.severity, status: f.status, title: f.title, at: `${f.locations[0].file}:${f.locations[0].line}` })) }, null, 2)}\n`)
  } else if (cmd === 'slug' && target) {
    process.stdout.write(`${slug(target)}\n`)
  } else if (cmd === 'set' && target && num && status) {
    const f = setStatus(resolve(target), num, status, a.note, a.ref)
    process.stdout.write(`#${f.number} -> ${f.record_status}\n`)
  } else {
    process.stderr.write('usage: node findings.mjs build <runDir> | slug <id> | set <findings.json> <number> <status> [--note ...] [--ref ...]\n')
    process.exit(2)
  }
}
