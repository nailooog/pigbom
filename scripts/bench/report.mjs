#!/usr/bin/env node
/**
 * Render benchmark results (benchmarks/results/*.json) as Markdown and compare
 * them with the committed baseline.
 *
 * Usage:
 *   node scripts/bench/report.mjs                 # render latest results
 *   node scripts/bench/report.mjs --update-baseline
 *   node scripts/bench/report.mjs --check         # exit 1 on large regressions
 * Env:
 *   BENCH_MAX_REGRESSION_PCT  allowed regression percentage (default 50)
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

const ROOT = process.cwd()
const RESULTS = join(ROOT, 'benchmarks', 'results')
const args = new Set(process.argv.slice(2))
const threshold = Number(process.env.BENCH_MAX_REGRESSION_PCT ?? 50)

function readJson(name) {
  const path = join(RESULTS, name)
  if (!existsSync(path)) return null
  return JSON.parse(readFileSync(path, 'utf8'))
}

const engine = readJson('latest.json')
const detection = readJson('detection.json')
const browser = readJson('browser.json')
const baseline = readJson('baseline.json')

if (!engine) {
  console.error('no benchmark results found; run `npm run bench` first')
  process.exit(1)
}

function fmt(value, digits = 0) {
  if (value === null || value === undefined) return '—'
  return typeof value === 'number' ? value.toFixed(digits) : String(value)
}

function pct(latest, base) {
  if (!base || !latest || base <= 0) return '—'
  const delta = ((latest - base) / base) * 100
  const sign = delta > 0 ? '+' : ''
  return `${sign}${delta.toFixed(1)}%`
}

function projectLine(record) {
  return `| ${record.name} | ${record.ref ?? '—'} | ${fmt(record.archiveMiB, 2)} | ${fmt(record.components)} | ${fmt(record.manifests)} | ${fmt(record.scanMs)} | ${fmt(record.bestMs)} | ${fmt(record.throughputMBps, 2)} | ${fmt(record.rssDeltaMb, 1)} |`
}

const env = engine.environment ?? {}
const lines = []
lines.push('# Pig BOM benchmark results')
lines.push('')
lines.push(`Generated: ${engine.generatedAt}`)
lines.push('')
lines.push('## Environment')
lines.push('')
lines.push(`- Node ${env.node ?? '?'} on ${env.platform ?? '?'}/${env.arch ?? '?'}`)
lines.push(`- CPU: ${env.cpu ?? '?'} (${env.cores ?? '?'} cores), ${env.totalMemoryMiB ?? '?'} MiB RAM`)
lines.push(`- Vulnerability database: ${engine.database?.totalRecords ?? '?'} advisories, built ${engine.database?.generatedAt ?? '?'}`)
lines.push(`- Warm passes per project: ${engine.passes}`)
lines.push('')
lines.push('## Scan performance — real project archives')
lines.push('')
lines.push('| Project | Ref | Archive MiB | Components | Manifests | Median ms | Best ms | MiB/s | RSS Δ MiB |')
lines.push('| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |')
for (const record of engine.projects) lines.push(projectLine(record))
lines.push('')
lines.push(`Totals: **${engine.totals.uniqueComponents} unique components** in ${engine.totals.components} component entries, ` +
  `${engine.totals.archiveMiB} MiB of archives, **${engine.totals.scanMs} ms** aggregate scan time.`)
lines.push('')
const matching = engine.matching
lines.push('## Vulnerability matching — real components')
lines.push('')
lines.push(`- Components queried: **${matching.components}**`)
lines.push(`- Shards fetched: **${matching.fetchedShards}** (${matching.requestedShards} requested, ${matching.cacheHits} cache hits)`)
lines.push(`- Wall time: **${matching.matchMs} ms**`)
lines.push(`- Advisories: **${matching.advisories}** across **${matching.affectedPackages} packages** (${matching.warnings} warnings)`)
lines.push('')
if (Object.keys(matching.advisoriesBySeverity).length > 0) {
  lines.push('| Severity | Advisories |')
  lines.push('| --- | ---: |')
  for (const [severity, count] of Object.entries(matching.advisoriesBySeverity)) {
    lines.push(`| ${severity} | ${count} |`)
  }
  lines.push('')
}
if (detection) {
  lines.push('## Detection regression set — real packages with known advisories')
  lines.push('')
  lines.push(`- Cases: **${detection.cases}** · detected: **${detection.detected}** (${detection.detectedRatio}%)`)
  lines.push(`- Advisories found: **${detection.advisories}** (avg ${detection.averageMatchesPerCase} per case)`)
  lines.push(`- Batch matching time: **${detection.totalMs} ms** (${detection.averageMsPerCase} ms per case)`)
  lines.push(`- Clean-version false positives: **${detection.cleanFalsePositives} / ${detection.cleanControls}**`)
  lines.push('')
  lines.push('| Ecosystem | Package | Version | Advisories | Top advisory |')
  lines.push('| --- | --- | --- | ---: | --- |')
  for (const item of detection.details) {
    lines.push(`| ${item.ecosystem} | ${item.package} | ${item.version} | ${item.matched} | ${item.topAdvisory ?? '—'} |`)
  }
  lines.push('')
}
if (browser) {
  lines.push('## Browser end-to-end — production build')
  lines.push('')
  lines.push('| Project | Components | Load ms | Scan → workspace ms | Vulnerability query ms | Table switch ms | Rendered rows |')
  lines.push('| --- | ---: | ---: | ---: | ---: | ---: | ---: |')
  for (const item of browser.projects) {
    lines.push(`| ${item.id} | ${fmt(item.components)} | ${fmt(item.loadMs)} | ${fmt(item.scanMs)} | ${fmt(item.vulnMs)} | ${fmt(item.tableSwitchMs)} | ${fmt(item.tableRows)} |`)
  }
  lines.push('')
}
if (baseline) {
  lines.push('## Baseline comparison')
  lines.push('')
  lines.push('| Project | Baseline median ms | Latest median ms | Δ |')
  lines.push('| --- | ---: | ---: | ---: |')
  const baseById = new Map((baseline.engine?.projects ?? []).map((record) => [record.id, record]))
  for (const record of engine.projects) {
    const base = baseById.get(record.id)
    lines.push(`| ${record.name} | ${base ? fmt(base.scanMs) : '—'} | ${fmt(record.scanMs)} | ${pct(record.scanMs, base?.scanMs)} |`)
  }
  lines.push('')
  const baseMatch = baseline.engine?.matching?.matchMs
  lines.push(`Matching wall time: ${baseMatch ? `${fmt(baseMatch)} ms → ${fmt(matching.matchMs)} ms (${pct(matching.matchMs, baseMatch)})` : '—'}`)
  const baseDetect = baseline.detection?.totalMs
  if (detection) {
    lines.push(`Detection batch time: ${baseDetect ? `${fmt(baseDetect)} ms → ${fmt(detection.totalMs)} ms (${pct(detection.totalMs, baseDetect)})` : '—'}`)
  }
  lines.push('')
}

const markdown = `${lines.join('\n')}\n`
mkdirSync(RESULTS, { recursive: true })
writeFileSync(join(RESULTS, 'latest.md'), markdown)
console.log(markdown)

if (args.has('--update-baseline')) {
  writeFileSync(
    join(RESULTS, 'baseline.json'),
    `${JSON.stringify({ schema: 1, updatedAt: new Date().toISOString(), engine, detection, browser }, null, 2)}\n`,
  )
  console.log('baseline updated: benchmarks/results/baseline.json')
}

if (args.has('--check') && baseline) {
  const regressions = []
  const baseById = new Map((baseline.engine?.projects ?? []).map((record) => [record.id, record]))
  for (const record of engine.projects) {
    const base = baseById.get(record.id)
    if (!base || !base.scanMs) continue
    const delta = ((record.scanMs - base.scanMs) / base.scanMs) * 100
    if (delta > threshold) regressions.push(`${record.id} scan ${fmt(base.scanMs)} → ${fmt(record.scanMs)} ms (${delta.toFixed(1)}%)`)
  }
  const baseMatch = baseline.engine?.matching?.matchMs
  if (baseMatch) {
    const delta = ((matching.matchMs - baseMatch) / baseMatch) * 100
    if (delta > threshold) regressions.push(`matching ${fmt(baseMatch)} → ${fmt(matching.matchMs)} ms (${delta.toFixed(1)}%)`)
  }
  if (detection && baseline.detection?.totalMs) {
    const delta = ((detection.totalMs - baseline.detection.totalMs) / baseline.detection.totalMs) * 100
    if (delta > threshold) regressions.push(`detection ${fmt(baseline.detection.totalMs)} → ${fmt(detection.totalMs)} ms (${delta.toFixed(1)}%)`)
  }
  if (regressions.length > 0) {
    console.error(`\nPerformance regressions above ${threshold}%:`)
    for (const regression of regressions) console.error(`  - ${regression}`)
    process.exit(1)
  }
  console.log(`\nNo regressions above ${threshold}% vs baseline.`)
}
