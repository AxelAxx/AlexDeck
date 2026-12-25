#!/usr/bin/env node
// Render findings.json into a Markdown draft of the record and/or SARIF 2.1.0.
//   node render.mjs <findings.json> [--md <out.md>] [--sarif <out.sarif>]
// The draft carries the computed tables; the lead adds the narrative (verdict, coverage,
// checklist) per reference/record.md, in the project's language. Output that still looks like
// it contains a secret is redacted, with a warning on stderr.
import { readFileSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { parseArgs, redact, stripControl } from './lib.mjs'

// Text comes from agents that read untrusted code: neutralise HTML, links, images and code
// spans so a crafted title cannot inject markup or a tracking image into the rendered record.
// HTML entities on purpose, although the raw Markdown then reads `&lt;id&gt;`: a backslash
// escape keeps a literal `<img` that a viewer outside CommonMark could still render.
export const cell = (s) => stripControl(String(s ?? ''))
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  .replace(/([\\`[\]!|])/g, '\\$1')
  .replace(/\r?\n+/g, ' ').trim()
const codeSpan = (s) => `\`${stripControl(String(s ?? '')).replace(/[`\r\n|]/g, "'")}\``
export const loc = (f) => f.locations.map((l) => codeSpan(`${l.file}:${l.line}`)).slice(0, 4).join(', ')
const SARIF_LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' }

// How the finding was confirmed, from computed fields only (never from agent prose).
function verification(f) {
  const parts = []
  if (f.panel) parts.push(`${cell(f.panel)} verifiers confirmed${/ of 2$/.test(f.panel) ? ' (third vote not needed)' : ''}`)
  const against = (f.votes || []).filter((v) => ['reachability', 'impact', 'defenses'].includes(v.lens) && v.verdict !== 'true_positive')
  if (against.length) parts.push(`dissent: ${against.map((v) => `${cell(v.lens)} (${cell(v.verdict)}${v.summary ? `: ${cell(v.summary)}` : ''})`).join(', ')}`)
  if (f.reported_severity && f.severity && f.reported_severity !== f.severity) parts.push(`severity lowered from ${cell(f.reported_severity)} to ${cell(f.severity)}`)
  if (f.escalation === 'held') parts.push('escalation held')
  parts.push(cell(f.verification_level || 'read'))
  return parts.join('; ')
}

// The table is an index: the first real draft put the whole attack and fix in one cell per
// finding and nobody could read it. Each finding gets its own block below the table.
// Agents name each other's candidates by their run ids (hunt:repo:x#2, obvious:checklist-25#3);
// the record numbers findings differently, so known ids are rewritten to the final number.
export function renumberer(rec) {
  const numberOf = new Map()
  for (const f of rec.findings) for (const id of [f.id, ...(f.duplicates || []), ...(f.merged || []).map((m) => m.id)]) if (f.number) numberOf.set(id, f.number)
  const dropped = new Set((rec.discarded || []).flatMap((d) => [d.id, ...(d.merged || [])]))
  const rewrite = (s) => String(s ?? '').replace(/[a-z][\w-]*(?::[\w.-]+)*#\d+/gi, (id) => (numberOf.has(id) ? `finding #${numberOf.get(id)}` : dropped.has(id) || id.startsWith('obvious:checklist-25#') ? `${id} (not a finding)` : id))
  const findingsIn = (s) => [...new Set([...String(s ?? '').matchAll(/[a-z][\w-]*(?::[\w.-]+)*#\d+/gi)].map((m) => numberOf.get(m[0])).filter(Boolean))]
  return { rewrite, findingsIn }
}

export function markdown(rec) {
  const c = rec.counts
  const sev = c.by_severity
  const { rewrite, findingsIn } = renumberer(rec)
  const t = (s) => cell(rewrite(s))
  const confirmed = rec.findings.filter((f) => f.status === 'confirmed')
  const lines = [
    `# Security audit draft · ${rec.stamp.run?.started_utc?.slice(0, 10) || ''}`,
    '',
    `- **Code audited:** ${rec.stamp.branch || '?'} at \`${rec.stamp.commit || '?'}\`${rec.stamp.dirty ? ' (dirty tree)' : ''}`,
    `- **Counts (computed):** ${c.raw_candidates} raw candidates → ${c.after_dedup} after dedup${c.merged_same_defect ? ` → ${c.verified_groups ?? c.after_dedup - c.merged_same_defect} after merging ${c.merged_same_defect} as the same defect` : ''} → ${c.votes} panel votes → ${c.confirmed} confirmed, ${c.needs_validation} needs validation, ${c.rejected} rejected, ${c.unverified} unverified; ${c.severity_lowered} severities lowered by the panel; ${c.redactions} redactions.`,
    '',
    '## Verdict',
    `**${sev.critical} critical, ${sev.high} high, ${sev.medium} medium, ${sev.low} low** (${sev.info} info).`,
    '',
    '## Findings',
  ]
  if (confirmed.length) {
    lines.push('', '| # | Finding | Location | Severity | Confidence | Status |', '| --- | --- | --- | --- | --- | --- |')
    for (const f of confirmed) {
      lines.push(`| ${f.number} | **${cell(f.title)}** (${cell(f.cwe)}) | ${loc(f)} | ${cell(f.severity)} | ${cell(f.confidence)}, ${cell(f.verification_level)} | ${cell(f.record_status)}${f.status_ref ? ` (${cell(f.status_ref)})` : ''} |`)
    }
    for (const f of confirmed) {
      lines.push('', `### #${f.number} · ${cell(f.title)}`, '')
      lines.push(`- **Severity:** ${cell(f.severity)}${f.reported_severity && f.reported_severity !== f.severity ? ` (reported ${cell(f.reported_severity)})` : ''} · ${cell(f.cwe)} · ${cell(f.dimension)} · confidence ${cell(f.confidence)}, ${cell(f.verification_level)}`)
      if (f.impact) lines.push(`- **Impact:** ${t(f.impact)}`)
      lines.push(`- **Where:** ${loc(f)}`)
      if (f.evidence) lines.push(`- **What:** ${t(f.evidence)}`)
      if (f.attack_scenario) lines.push(`- **Exploit scenario:** ${t(f.attack_scenario)}`)
      // Who the attacker must be and what must be reachable: the reader decides from these
      // whether the finding applies to their deployment, so an empty list is said, not hidden.
      const pre = (Array.isArray(f.preconditions) ? f.preconditions : []).map(t).filter(Boolean)
      if (pre.length) lines.push('- **Preconditions:**', ...pre.map((p) => `  - ${p}`))
      else lines.push('- **Preconditions:** none stated')
      if (f.suggested_fix?.strategy) lines.push(`- **Fix (proposed, not verified):** ${t(f.suggested_fix.strategy)}${f.suggested_fix.behaviour_change ? ` Behaviour change: ${t(f.suggested_fix.behaviour_change)}` : ''}`)
      lines.push(`- **Verification:** ${verification(f)}`)
      if (f.merged?.length) lines.push(`- **Also reported as (merged as the same defect):** ${f.merged.map((m) => `${cell(m.title)} (${cell(m.cwe)} at ${codeSpan(m.location)})`).join('; ')}`)
      if (f.possible_duplicates?.length) lines.push(`- **Possible duplicate of:** ${f.possible_duplicates.map((n) => `#${n}`).join(', ')}`)
    }
  }
  const nv = rec.findings.filter((f) => f.status === 'needs_validation')
  if (nv.length) {
    lines.push('', '## Needs validation', '', '| # | Candidate | Location | Open question |', '| --- | --- | --- | --- |')
    for (const f of nv) {
      // Verifiers word the same open question differently: the shortest one is enough here.
      const blockers = f.votes.map((v) => v.blocker).filter(Boolean).sort((a, b) => a.length - b.length)
      lines.push(`| ${f.number} | ${cell(f.title)} (${cell(f.cwe)}) | ${loc(f)} | ${cell(blockers[0] || f.votes.map((v) => v.summary || v.reasoning).join(' / ').slice(0, 300))} |`)
    }
  }
  if (rec.discarded.length) {
    lines.push('', '## Discarded')
    const kinds = [['excluded', 'Out of scope by rule (not refuted: hardening candidates)'], ['refuted', 'Refuted by the panel']]
    for (const [kind, title] of kinds) {
      const rows = rec.discarded.filter((d) => (d.kind || 'refuted') === kind)
      if (!rows.length) continue
      lines.push('', `### ${title}`, '', '| Candidate | Why |', '| --- | --- |')
      for (const d of rows) lines.push(`| ${cell(d.title)} (${codeSpan(d.location)}) | ${cell((kind === 'excluded' && d.exclusions?.length ? d.exclusions : d.reasons).join(' · ').slice(0, 500))} |`)
    }
  }
  if (rec.unverified.length) lines.push('', '## Unverified (panel incomplete)', '', ...rec.unverified.map((u) => `- ${cell(u.title)} — votes present: ${u.votes_present.join(', ') || 'none'}`))
  if (rec.checklist_25) {
    lines.push('', '## Checklist (25 points)', '', '| # | Status | Evidence |', '| --- | --- | --- |')
    // A "candidate" point whose candidates became findings is shown as those findings.
    const status = (p) => { const nums = p.status === 'candidate' ? findingsIn(p.evidence) : []; return nums.length ? nums.map((n) => `Finding #${n}`).join(', ') : p.status }
    for (const p of rec.checklist_25) lines.push(`| ${p.n} | ${cell(status(p))} | ${t(p.evidence)} |`)
  }
  if (rec.scanners) {
    lines.push('', '## Scanners', '', '| Tool | Ran | Result |', '| --- | --- | --- |')
    for (const s of rec.scanners) lines.push(`| ${cell(`${s.id} ${s.version || ''}`)} | ${s.ran ? 'yes' : 'no'} | ${cell(s.ran ? `exit ${s.code}, ${s.seconds}s${s.timed_out ? ', timed out (incomplete)' : ''}, output ${s.output}` : s.skipped_reason)} |`)
  }
  if (rec.hints?.length) lines.push('', '## Hints for the lead (decide when writing the record)', '', ...rec.hints.map((p) => `- ${cell(p)}`))
  if (rec.problems.length) lines.push('', '## Build problems (fix before publishing)', '', ...rec.problems.map((p) => `- ${cell(p)}`))
  return `${lines.join('\n')}\n`
}

export function sarif(rec) {
  const rules = new Map()
  const results = rec.findings.filter((f) => f.status === 'confirmed').map((f) => {
    rules.set(f.cwe, { id: f.cwe, name: f.cwe, helpUri: `https://cwe.mitre.org/data/definitions/${f.cwe.replace('CWE-', '')}.html` })
    return {
      ruleId: f.cwe,
      level: SARIF_LEVEL[f.severity] || 'warning',
      message: { text: stripControl(`${f.title}. ${f.attack_scenario || ''}`) },
      partialFingerprints: { secauditFingerprint: f.fingerprint },
      properties: { severity: f.severity, confidence: f.confidence, dimension: f.dimension, number: f.number, status: f.record_status },
      locations: f.locations.slice(0, 5).map((l) => ({ physicalLocation: { artifactLocation: { uri: l.file }, region: { startLine: l.line, ...(l.end_line ? { endLine: l.end_line } : {}) } } })),
    }
  })
  return { $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0', runs: [{ tool: { driver: { name: 'secaudit', informationUri: 'https://code.claude.com/docs/en/skills', rules: [...rules.values()] } }, results }] }
}

function safeWrite(path, text) {
  const r = redact(text)
  if (r.count) {
    process.stderr.write(`render: ${r.count} likely secret(s) found in the output and redacted; check findings.json before publishing.\n`)
  }
  writeFileSync(path, r.text)
}

if (process.argv[1] && process.argv[1].endsWith('render.mjs')) {
  const a = parseArgs(process.argv.slice(2))
  if (!a._[0] || (!a.md && !a.sarif)) {
    process.stderr.write('usage: node render.mjs <findings.json> [--md <out.md>] [--sarif <out.sarif>]\n')
    process.exit(2)
  }
  const rec = JSON.parse(readFileSync(resolve(a._[0]), 'utf8'))
  if (a.md) safeWrite(resolve(a.md), markdown(rec))
  if (a.sarif) safeWrite(resolve(a.sarif), `${JSON.stringify(sarif(rec), null, 2)}\n`)
  process.stdout.write('ok\n')
}
