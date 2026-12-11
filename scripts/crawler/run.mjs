#!/usr/bin/env node
/**
 * Pig BOM vulnerability data crawler.
 *
 * Orchestrates the per-feed sources, normalizes every advisory into the frozen
 * `VulnRecord` shape, deduplicates the alias graph across feeds, and writes:
 *
 *   <out>/sources/<source>.ndjson   normalized records per feed (raw counts)
 *   <out>/merged.ndjson             canonical deduplicated records
 *   <out>/sources.json              provenance / per-source statistics
 *   <out>/run.json                  run summary for CI
 *
 * Usage:
 *   node scripts/crawler/run.mjs --full
 *   node scripts/crawler/run.mjs --incremental --sources osv,nvd
 *   node scripts/crawler/run.mjs --seed
 *   node scripts/crawler/run.mjs --ecosystems npm,pypi --max-records 500
 *
 * The output is consumed by `scripts/data/build.mjs` (`npm run data:build`).
 */

import path from 'node:path'
import { writeFile } from 'node:fs/promises'
import { pathToFileURL } from 'node:url'
import { DEFAULT_CRAWL_OUTPUT_DIR, REPO_ROOT } from './lib/env.mjs'
import { childLogger, formatBytes, formatDuration, setLogLevel } from './lib/log.mjs'
import { ensureDir, fileSize, readNdjson, removePath, writeNdjson } from './lib/ndjson.mjs'
import { mergeRecords, normalizeEnrichmentRecord, normalizeRecord } from './lib/normalize.mjs'
import { isSeedPackage } from './lib/ecosystems.mjs'
import { normalizeEcosystemString } from './lib/bucket.mjs'
import { DEFAULT_SOURCE_IDS, SEED_SOURCE_IDS, SOURCE_MODULES } from './sources/index.mjs'

const HOUR_MS = 60 * 60 * 1000

/** Default output directory for a crawl. */
export function defaultOutputDir(seed) {
  return seed ? path.join(DEFAULT_CRAWL_OUTPUT_DIR, 'seed') : DEFAULT_CRAWL_OUTPUT_DIR
}

/** Parse a comma separated list option. */
function parseList(value) {
  if (!value) return null
  const list = String(value)
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean)
  return list.length > 0 ? list : null
}

/** Parse CLI arguments into crawler options. */
export function parseArgs(argv) {
  const options = {
    mode: 'incremental',
    seed: false,
    sources: null,
    ecosystems: null,
    maxRecords: null,
    outDir: null,
    cacheMaxAgeMs: null,
    osvMode: null,
    osvApiStrategy: null,
    nvdWindowDays: 14,
    nvdMaxPages: 3,
    nvdFull: false,
    logLevel: 'info',
    strict: false,
    failFast: false,
  }
  for (const raw of argv) {
    if (!raw.startsWith('--')) continue
    const [flag, inlineValue] = raw.slice(2).split('=')
    const nextValue = () => {
      if (inlineValue !== undefined) return inlineValue
      const index = argv.indexOf(raw)
      const candidate = argv[index + 1]
      if (candidate && !candidate.startsWith('--')) return candidate
      return undefined
    }
    switch (flag) {
      case 'full':
        options.mode = 'full'
        options.nvdFull = true
        break
      case 'incremental':
        options.mode = 'incremental'
        break
      case 'seed':
        options.seed = true
        options.mode = 'seed'
        break
      case 'sources':
        options.sources = parseList(nextValue())
        break
      case 'ecosystems':
      case 'ecosystem':
        options.ecosystems = parseList(nextValue())
        break
      case 'max-records':
        options.maxRecords = Number.parseInt(nextValue() ?? '', 10) || null
        break
      case 'out':
      case 'out-dir':
        options.outDir = path.resolve(nextValue() ?? '') || null
        break
      case 'cache-max-age':
        options.cacheMaxAgeMs = (Number.parseFloat(nextValue() ?? '') || 0) * HOUR_MS
        break
      case 'osv-mode':
        options.osvMode = nextValue() === 'api' ? 'api' : 'bulk'
        break
      case 'osv-api-strategy':
        options.osvApiStrategy = nextValue() === 'batch' ? 'batch' : 'query'
        break
      case 'nvd-window-days':
        options.nvdWindowDays = Number.parseInt(nextValue() ?? '', 10) || 14
        break
      case 'nvd-max-pages':
        options.nvdMaxPages = Number.parseInt(nextValue() ?? '', 10) || 3
        break
      case 'log-level':
        options.logLevel = nextValue() ?? 'info'
        break
      case 'strict':
        options.strict = true
        break
      case 'fail-fast':
        options.failFast = true
        break
      default:
        break
    }
  }
  return options
}

/** Keep only affected entries whose package is part of the curated seed list. */
export function filterSeedRecord(record) {
  if (!record || !Array.isArray(record.affected)) return null
  const affected = record.affected.filter((entry) => isSeedPackage(entry.package.ecosystem, entry.package.name))
  if (affected.length === 0) return null
  return { ...record, affected }
}

/**
 * The committed seed database is capped at 8 MiB.  In addition to the global
 * record limits, seed mode applies tighter per-record caps (short details, few
 * references) because the seed is for demos/local development, not the full
 * production dataset.  Match-relevant fields (ids, aliases, affected ranges,
 * severity, fixed versions) are never trimmed here.
 */
export function pruneSeedRecord(record) {
  if (!record) return record
  const pruned = { ...record }
  if (pruned.details) pruned.details = pruned.details.slice(0, 1500)
  if (pruned.references) pruned.references = pruned.references.slice(0, 5)
  if (pruned.aliases) pruned.aliases = pruned.aliases.slice(0, 10)
  delete pruned.database_specific
  pruned.affected = (record.affected ?? []).map((entry) => ({
    ...entry,
    ...(entry.ranges
      ? { ranges: entry.ranges.slice(0, 6).map((range) => ({ ...range, events: range.events.slice(0, 40) })) }
      : {}),
    ...(entry.versions ? { versions: entry.versions.slice(0, 100) } : {}),
  }))
  return pruned
}

/**
 * Run the crawler pipeline.
 *
 * @param {ReturnType<typeof parseArgs> & {signal?: AbortSignal}} options
 */
export async function runCrawler(options = {}) {
  const startedAt = Date.now()
  const logger = options.log ?? childLogger('crawler')
  const seed = options.seed === true
  const outDir = options.outDir ?? defaultOutputDir(seed)
  const sourcesDir = path.join(outDir, 'sources')
  const cacheMaxAgeMs =
    options.cacheMaxAgeMs ?? (seed ? 24 * HOUR_MS : options.mode === 'full' ? 6 * HOUR_MS : 1 * HOUR_MS)
  const sourceIds = options.sources ?? (seed ? SEED_SOURCE_IDS : DEFAULT_SOURCE_IDS)
  // Normalize ecosystem aliases (e.g. "rubygems" -> "gem", "crates.io" -> "cargo").
  const ecosystems = options.ecosystems
    ? [...new Set(options.ecosystems.map((value) => normalizeEcosystemString(value)).filter(Boolean))]
    : null

  await removePath(outDir)
  await ensureDir(sourcesDir)

  logger.info('run.start', {
    mode: options.mode ?? (seed ? 'seed' : 'incremental'),
    seed,
    sources: sourceIds,
    ecosystems: ecosystems ?? 'all',
    maxRecords: options.maxRecords ?? null,
    outDir: path.relative(REPO_ROOT, outDir),
    node: process.version,
  })

  const sourceStats = []
  for (const sourceId of sourceIds) {
    const module = SOURCE_MODULES[sourceId]
    const log = childLogger(sourceId)
    const startedSource = Date.now()
    const outputFile = path.join(sourcesDir, `${sourceId}.ndjson`)
    const records = []
    let raw = 0
    let dropped = 0
    let malwareSkipped = 0
    let failed = false
    let errorMessage
    const ctx = {
      seed,
      ecosystems,
      maxRecords: options.maxRecords ?? null,
      cacheMaxAgeMs,
      signal: options.signal,
      log,
      emitted: 0,
      options: {
        osvMode: options.osvMode ?? (seed ? 'api' : 'bulk'),
        osvApiStrategy: options.osvApiStrategy ?? (seed ? 'query' : 'batch'),
        nvdWindowDays: options.nvdWindowDays,
        nvdMaxPages: options.nvdMaxPages,
        nvdFull: options.nvdFull === true,
        nvdApiKey: process.env.NVD_API_KEY ?? '',
      },
    }
    try {
      for await (const item of module.crawl(ctx)) {
        raw += 1
        if (options.maxRecords && records.length >= options.maxRecords) break
        if (
          (sourceId === 'osv' || sourceId === 'ghsa') &&
          item &&
          typeof item === 'object' &&
          typeof item.id === 'string' &&
          item.id.startsWith('MAL-')
        ) {
          malwareSkipped += 1
          dropped += 1
          continue
        }
        const normalized =
          module.kind === 'enrichment'
            ? normalizeEnrichmentRecord(item, sourceId)
            : normalizeRecord(item, sourceId)
        if (!normalized) {
          dropped += 1
          continue
        }
        const filtered = seed ? filterSeedRecord(normalized) : normalized
        if (!filtered) {
          dropped += 1
          continue
        }
        records.push(seed ? pruneSeedRecord(filtered) : filtered)
      }
      await writeNdjson(outputFile, records)
    } catch (error) {
      failed = true
      errorMessage = String(error)
      log.error('source.failed', { error: errorMessage, stack: error?.stack })
      if (options.failFast) throw error
    }
    const durationMs = Date.now() - startedSource
    const bytes = await fileSize(outputFile)
    const stat = {
      id: sourceId,
      name: module.info.name,
      url: module.info.url,
      license: module.info.license,
      kind: module.kind,
      records: records.length,
      raw,
      dropped,
      malwareSkipped,
      failed,
      ...(errorMessage ? { error: errorMessage.slice(0, 500) } : {}),
      bytes,
      durationMs,
      outputFile,
    }
    sourceStats.push(stat)
    log.info('source.done', {
      records: records.length,
      raw,
      dropped,
      malwareSkipped,
      bytes: formatBytes(bytes),
      durationMs: formatDuration(durationMs),
      failed,
    })
  }

  const successful = sourceStats.filter((stat) => !stat.failed && stat.records > 0)
  if (successful.length === 0) {
    logger.error('run.no_data', { sources: sourceStats.map((stat) => ({ id: stat.id, failed: stat.failed })) })
    if (!options.allowEmpty) {
      const error = new Error('crawler produced no records from any source')
      error.sourceStats = sourceStats
      throw error
    }
  }

  // Merge: read source files in priority order (sources.json order irrelevant,
  // merge priority comes from the record.sources field).
  const allRecords = []
  for (const stat of sourceStats) {
    if (stat.failed) continue
    for await (const record of readNdjson(stat.outputFile)) allRecords.push(record)
  }
  const merged = mergeRecords(allRecords)
  const mergedFile = path.join(outDir, 'merged.ndjson')
  await writeNdjson(mergedFile, merged)

  const updatedAt = new Date().toISOString()
  const generatedAt = options.generatedAt ?? updatedAt
  const sourcesMeta = successful.map((stat) => ({
    id: stat.id,
    name: stat.name,
    url: stat.url,
    license: stat.license,
    records: stat.records,
    updatedAt,
  }))
  const sourcesFile = path.join(outDir, 'sources.json')
  const sourcesJson = {
    schemaVersion: 1,
    generatedAt,
    seed,
    mode: options.mode ?? (seed ? 'seed' : 'incremental'),
    sources: sourcesMeta,
    failedSources: sourceStats.filter((stat) => stat.failed).map((stat) => ({ id: stat.id, error: stat.error })),
  }
  await writeFile(sourcesFile, JSON.stringify(sourcesJson, null, 2))

  const mergedBytes = await fileSize(mergedFile)
  const packagePairs = new Set()
  let affectedEntries = 0
  for (const record of merged) {
    for (const entry of record.affected ?? []) {
      affectedEntries += 1
      packagePairs.add(`${entry.package.ecosystem}:${entry.package.name}`)
    }
  }
  const runSummary = {
    schemaVersion: 1,
    generatedAt,
    seed,
    mode: options.mode ?? (seed ? 'seed' : 'incremental'),
    sources: sourceStats.map((stat) => ({
      id: stat.id,
      records: stat.records,
      raw: stat.raw,
      dropped: stat.dropped,
      failed: stat.failed,
      bytes: stat.bytes,
      durationMs: stat.durationMs,
    })),
    sourcesMeta,
    rawRecords: allRecords.length,
    mergedRecords: merged.length,
    affectedEntries,
    packagePairs: packagePairs.size,
    mergedBytes,
    durationMs: Date.now() - startedAt,
  }
  await writeFile(path.join(outDir, 'run.json'), JSON.stringify(runSummary, null, 2))

  logger.info('run.done', {
    rawRecords: allRecords.length,
    mergedRecords: merged.length,
    packages: packagePairs.size,
    mergedBytes: formatBytes(mergedBytes),
    durationMs: formatDuration(Date.now() - startedAt),
  })

  const anyFailed = sourceStats.some((stat) => stat.failed)
  if (options.strict && anyFailed) {
    const error = new Error('one or more crawler sources failed (--strict)')
    error.sourceStats = sourceStats
    throw error
  }

  return {
    outDir,
    mergedFile,
    sourcesFile,
    sourceStats,
    sourcesMeta,
    merged,
    summary: runSummary,
  }
}

/** CLI entry point. */
async function main() {
  const options = parseArgs(process.argv.slice(2))
  setLogLevel(options.logLevel)
  try {
    const result = await runCrawler(options)
    process.stdout.write(
      `${JSON.stringify({
        event: 'crawler.summary',
        mergedRecords: result.summary.mergedRecords,
        packages: result.summary.packagePairs,
        mergedBytes: result.summary.mergedBytes,
        sources: result.summary.sourcesMeta.map((source) => ({ id: source.id, records: source.records })),
        durationMs: result.summary.durationMs,
      })}\n`,
    )
  } catch (error) {
    process.stderr.write(`${JSON.stringify({ event: 'crawler.error', error: String(error), stack: error?.stack })}\n`)
    process.exitCode = 1
  }
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href
if (isMain) main()
