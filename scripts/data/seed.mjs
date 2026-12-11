#!/usr/bin/env node
/**
 * Build the small, committed seed database used for local development, the
 * first page load and the demo project.
 *
 * Steps:
 *  1. crawl the curated `SEED_PACKAGES` list from live sources
 *     (OSV REST API for the full curated list, plus RustSec / Go vulndb / PyPA /
 *     RubySec / FriendsOfPHP feeds filtered to the same package list),
 *  2. normalize + deduplicate into canonical advisories,
 *  3. build the same sharded layout as the CI full database into
 *     `public/data/vuln/`,
 *  4. verify the result (`verify.mjs --seed`) and print the committed stats.
 *
 * Usage:
 *   npm run data:seed
 *   npm run data:seed -- --generated-at 2026-01-01T00:00:00.000Z
 *   npm run data:seed -- --from-crawl .crawl-output/seed   # rebuild only
 */

import path from 'node:path'
import { writeFile } from 'node:fs/promises'
import { pathToFileURL } from 'node:url'
import { DEFAULT_VULN_DATA_DIR } from '../crawler/lib/env.mjs'
import { childLogger, formatBytes, formatDuration, setLogLevel } from '../crawler/lib/log.mjs'
import { readNdjson, writeNdjson } from '../crawler/lib/ndjson.mjs'
import { SEED_SOURCE_IDS } from '../crawler/sources/index.mjs'
import { pruneSeedRecord, runCrawler } from '../crawler/run.mjs'
import { buildDatabase } from './build.mjs'
import { verifyDatabase } from '../crawler/verify.mjs'

/** Parse CLI arguments for the seed builder. */
export function parseArgs(argv) {
  const options = {
    outDir: DEFAULT_VULN_DATA_DIR,
    crawlDir: path.resolve('.crawl-output/seed'),
    generatedAt: null,
    sources: SEED_SOURCE_IDS,
    fromCrawl: false,
    cacheMaxAgeHours: 24,
    logLevel: 'info',
    help: false,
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
      case 'out':
        options.outDir = path.resolve(nextValue() ?? DEFAULT_VULN_DATA_DIR)
        break
      case 'crawl-dir':
        options.crawlDir = path.resolve(nextValue() ?? '.crawl-output/seed')
        break
      case 'generated-at':
        options.generatedAt = nextValue() ?? null
        break
      case 'sources':
        options.sources = (nextValue() ?? '')
          .split(',')
          .map((source) => source.trim())
          .filter(Boolean)
        break
      case 'from-crawl':
        options.fromCrawl = true
        break
      case 'cache-max-age':
        options.cacheMaxAgeHours = Number.parseFloat(nextValue() ?? '24') || 24
        break
      case 'help':
        options.help = true
        break
      case 'log-level':
        options.logLevel = nextValue() ?? 'info'
        break
      default:
        break
    }
  }
  return options
}

/** Build (or rebuild) the committed seed database. */
export async function buildSeed(options = {}) {
  const startedAt = Date.now()
  const log = options.log ?? childLogger('seed')
  const outDir = options.outDir ?? DEFAULT_VULN_DATA_DIR
  const crawlDir = options.crawlDir ?? path.resolve('.crawl-output/seed')
  const generatedAt = options.generatedAt ?? new Date().toISOString()

  if (!options.fromCrawl) {
    log.info('seed.crawl_start', { sources: options.sources ?? SEED_SOURCE_IDS })
    await runCrawler({
      seed: true,
      mode: 'seed',
      sources: options.sources ?? SEED_SOURCE_IDS,
      outDir: crawlDir,
      generatedAt,
      cacheMaxAgeMs: (options.cacheMaxAgeHours ?? 24) * 60 * 60 * 1000,
      log,
    })
  } else {
    log.info('seed.reuse_crawl', { crawlDir })
  }

  // Apply the seed-specific size caps to the nested crawl output (also works
  // for --from-crawl rebuilds that were produced by an older crawl).
  const mergedFile = path.join(crawlDir, 'merged.ndjson')
  const prunedFile = path.join(crawlDir, 'merged.seed.ndjson')
  let recordCount = 0
  const prunedRecords = []
  for await (const record of readNdjson(mergedFile)) {
    const pruned = pruneSeedRecord(record)
    if (!pruned) continue
    prunedRecords.push(pruned)
    recordCount += 1
  }
  if (prunedRecords.length === 0) throw new Error('no records left after seed pruning')
  await writeNdjson(prunedFile, prunedRecords)
  log.info('seed.pruned', { records: recordCount })

  const built = await buildDatabase({
    inputDir: crawlDir,
    outDir,
    seed: true,
    generatedAt,
    log,
    mergedFile: prunedFile,
  })

  const verification = await verifyDatabase({
    dbDir: outDir,
    seed: true,
    log,
  })
  if (!verification.ok) {
    throw new Error(`seed verification failed with ${verification.errors.length} error(s)`)
  }

  const seedManifestFile = path.join(outDir, 'build.json')
  const manifest = JSON.parse(await (await import('node:fs/promises')).readFile(seedManifestFile, 'utf8'))
  const durations = Date.now() - startedAt
  const summary = {
    outDir: path.relative(process.cwd(), outDir),
    generatedAt,
    totalRecords: built.summary.totalRecords,
    ecosystems: built.summary.ecosystems,
    shardCount: built.summary.shardCount,
    bytes: await directoryBytes(outDir),
    sources: manifest.sources,
    durationMs: durations,
  }
  log.info('seed.done', {
    records: summary.totalRecords,
    ecosystems: Object.keys(summary.ecosystems).length,
    bytes: formatBytes(summary.bytes),
    durationMs: formatDuration(durations),
  })
  return { ...built, verification, summary }
}

/** Recursively sum file sizes of a directory. */
async function directoryBytes(directory) {
  const { readdir, stat } = await import('node:fs/promises')
  let total = 0
  async function walk(current) {
    const entries = await readdir(current, { withFileTypes: true })
    for (const entry of entries) {
      const full = path.join(current, entry.name)
      if (entry.isDirectory()) await walk(full)
      else total += (await stat(full)).size
    }
  }
  await walk(directory)
  return total
}

/** CLI entry point. */
async function main() {
  const options = parseArgs(process.argv.slice(2))
  if (options.help) {
    process.stdout.write(
      'Usage: node scripts/data/seed.mjs [--out public/data/vuln] [--crawl-dir .crawl-output/seed] ' +
        '[--generated-at ISO] [--sources osv,rustsec,...] [--from-crawl] [--cache-max-age hours] [--log-level info]\n',
    )
    return
  }
  setLogLevel(options.logLevel)
  try {
    const result = await buildSeed(options)
    process.stdout.write(
      `${JSON.stringify({
        event: 'seed.summary',
        outDir: result.summary.outDir,
        records: result.summary.totalRecords,
        shards: result.summary.shardCount,
        bytes: result.summary.bytes,
        percentOfSeedBudget: Math.round((result.summary.bytes / (8 * 1024 * 1024)) * 1000) / 10,
        ecosystems: Object.fromEntries(
          Object.entries(result.summary.ecosystems).map(([ecosystem, info]) => [
            ecosystem,
            { records: info.records, packages: info.packages },
          ]),
        ),
        sources: result.summary.sources.map((source) => ({ id: source.id, records: source.records })),
        durationMs: result.summary.durationMs,
      })}\n`,
    )
  } catch (error) {
    process.stderr.write(`${JSON.stringify({ event: 'seed.error', error: String(error), stack: error?.stack })}\n`)
    process.exitCode = 1
  }
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href
if (isMain) main()
