#!/usr/bin/env node
/**
 * Offline vulnerability database builder.
 *
 * Reads the canonical, deduplicated records produced by
 * `scripts/crawler/run.mjs` (`merged.ndjson`, `sources.json`) and writes the
 * content-addressed shard layout consumed by the client:
 *
 *   public/data/vuln/meta.json
 *   public/data/vuln/build.json
 *   public/data/vuln/<ecosystem>/<bucket>.json
 *
 * Every shard is written (including empty buckets) so the client never has to
 * special-case 404s; files are minified with deterministic key order and records
 * sorted severity-desc / id-asc so repeated builds of the same input produce
 * byte-identical output.
 *
 * Usage:
 *   node scripts/data/build.mjs [--in .crawl-output] [--out public/data/vuln]
 *                               [--generated-at ISO] [--seed] [--no-clean]
 */

import path from 'node:path'
import { createHash } from 'node:crypto'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { pathToFileURL } from 'node:url'
import {
  DB_MIN_CLIENT_VERSION,
  DEFAULT_BUCKET_COUNTS,
  DEFAULT_VULN_DATA_DIR,
  LIMITS,
  SCHEMA_VERSION,
  SOURCE_INFO,
} from '../crawler/lib/env.mjs'
import { bucketForNormalized, normalizePackageName } from '../crawler/lib/bucket.mjs'
import { readNdjson, removePath, fileSize } from '../crawler/lib/ndjson.mjs'
import { severityRank } from '../crawler/lib/normalize.mjs'
import { childLogger, formatBytes, formatDuration, setLogLevel } from '../crawler/lib/log.mjs'

/** Sort records inside a package bucket: most severe first, then by id. */
export function compareRecords(a, b) {
  const severity = severityRank(a.severity) - severityRank(b.severity)
  if (severity !== 0) return severity
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0
}

/** Parse CLI arguments. */
export function parseArgs(argv) {
  const options = {
    inputDir: path.resolve('.crawl-output'),
    outDir: DEFAULT_VULN_DATA_DIR,
    generatedAt: null,
    seed: false,
    clean: true,
    selfCheck: true,
    bucketCounts: DEFAULT_BUCKET_COUNTS,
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
      case 'in':
      case 'input':
        options.inputDir = path.resolve(nextValue() ?? '.crawl-output')
        break
      case 'out':
      case 'output':
        options.outDir = path.resolve(nextValue() ?? DEFAULT_VULN_DATA_DIR)
        break
      case 'generated-at':
        options.generatedAt = nextValue() ?? null
        break
      case 'seed':
        options.seed = true
        break
      case 'no-clean':
        options.clean = false
        break
      case 'no-self-check':
        options.selfCheck = false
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

/**
 * Store each advisory record scoped to the package/ecosystem of the bucket it
 * is written into.  The client only ever evaluates `affected[]` entries whose
 * ecosystem and package match the component being looked up, so shipping the
 * other packages' entries in every copy would multiply shard size for
 * multi-package advisories (Go module advisories, GHSA multi-package records).
 * The record's metadata (id, severity, summary, references, ...) is unchanged.
 */
export function scopeRecordToPackage(record, ecosystem, normalizedPackageName) {
  const entries = (record.affected ?? []).filter((entry) => {
    if (!entry || entry.package?.ecosystem !== ecosystem) return false
    return normalizePackageName(ecosystem, entry.package.name) === normalizedPackageName
  })
  if (entries.length === 0 || entries.length === record.affected.length) return record
  return { ...record, affected: entries }
}

/** Read `sources.json` if present, otherwise derive approximate provenance. */
async function loadSources(inputDir, records) {
  const sourcesFile = path.join(inputDir, 'sources.json')
  try {
    const parsed = JSON.parse(await readFile(sourcesFile, 'utf8'))
    if (parsed && Array.isArray(parsed.sources)) {
      return { sources: parsed.sources, generatedAt: parsed.generatedAt, seed: parsed.seed === true }
    }
  } catch {
    /* fall through to derivation */
  }
  const counts = new Map()
  for (const record of records) {
    for (const source of record.sources ?? []) counts.set(source, (counts.get(source) ?? 0) + 1)
  }
  const updatedAt = new Date().toISOString()
  const sources = [...counts.entries()].map(([id, count]) => {
    const info = SOURCE_INFO[id] ?? SOURCE_INFO.other
    return { id, name: info.name, url: info.url, license: info.license, records: count, updatedAt }
  })
  return { sources, generatedAt: updatedAt, seed: false }
}

/**
 * Build the sharded offline database.
 *
 * @param {ReturnType<typeof parseArgs> & {log?: object}} options
 */
export async function buildDatabase(options = {}) {
  const startedAt = Date.now()
  const log = options.log ?? childLogger('build')
  const inputDir = options.inputDir ?? path.resolve('.crawl-output')
  const outDir = options.outDir ?? DEFAULT_VULN_DATA_DIR
  const bucketCounts = options.bucketCounts ?? DEFAULT_BUCKET_COUNTS
  const seed = options.seed === true
  const generatedAt = options.generatedAt ?? new Date().toISOString()
  if (!Number.isFinite(Date.parse(generatedAt))) throw new Error(`invalid --generated-at timestamp: ${generatedAt}`)

  const mergedFile = options.mergedFile ?? path.join(inputDir, 'merged.ndjson')
  await fileSize(mergedFile)
  if ((await fileSize(mergedFile)) === 0) throw new Error(`no merged records found at ${mergedFile}`)

  // ---- Group records by ecosystem and normalized package name ---------------
  const ecosystems = new Map()
  const recordsByEcosystem = new Map()
  const packagePairs = new Map()
  const uniqueIds = new Set()
  const allRecords = []
  for await (const record of readNdjson(mergedFile)) {
    if (!record || !record.id || !Array.isArray(record.affected) || record.affected.length === 0) continue
    allRecords.push(record)
    uniqueIds.add(record.id)
    let recordEcosystems = null
    for (const entry of record.affected) {
      const ecosystem = entry?.package?.ecosystem
      const rawName = entry?.package?.name
      if (!ecosystem || !rawName || !bucketCounts[ecosystem]) continue
      const name = normalizePackageName(ecosystem, rawName)
      if (!name) continue
      let packages = ecosystems.get(ecosystem)
      if (!packages) {
        packages = new Map()
        ecosystems.set(ecosystem, packages)
      }
      let packageRecords = packages.get(name)
      if (!packageRecords) {
        packageRecords = new Map()
        packages.set(name, packageRecords)
        packagePairs.set(ecosystem, (packagePairs.get(ecosystem) ?? 0) + 1)
      }
      packageRecords.set(record.id, record)
      if (!recordEcosystems) recordEcosystems = new Set()
      recordEcosystems.add(ecosystem)
    }
    for (const ecosystem of recordEcosystems ?? []) {
      if (!recordsByEcosystem.has(ecosystem)) recordsByEcosystem.set(ecosystem, new Set())
      recordsByEcosystem.get(ecosystem).add(record.id)
    }
  }
  if (allRecords.length === 0) throw new Error('no matchable records found in merged.ndjson')

  // ---- Clean output and write shards ----------------------------------------
  if (options.clean !== false) await removePath(outDir)
  await mkdir(outDir, { recursive: true })

  const ecosystemMeta = {}
  let shardCount = 0
  let totalBytes = 0
  const writtenFiles = []
  const sortedEcosystems = [...ecosystems.keys()].sort()
  for (const ecosystem of sortedEcosystems) {
    const packages = ecosystems.get(ecosystem)
    const count = Math.max(1, Math.floor(bucketCounts[ecosystem]))
    const buckets = Array.from({ length: count }, () => new Map())
    for (const [packageName, recordMap] of packages) {
      const index = bucketForNormalized(packageName, count)
      const records = [...recordMap.values()]
        .map((record) =>
          options.scopeAffectedPerPackage === false ? record : scopeRecordToPackage(record, ecosystem, packageName),
        )
        .sort(compareRecords)
      buckets[index].set(packageName, records)
    }
    await mkdir(path.join(outDir, ecosystem), { recursive: true })
    for (let bucket = 0; bucket < count; bucket += 1) {
      const bucketPackages = buckets[bucket]
      const packagesObject = {}
      const names = [...bucketPackages.keys()].sort()
      for (const name of names) packagesObject[name] = bucketPackages.get(name)
      const shard = {
        schema: SCHEMA_VERSION,
        ecosystem,
        bucket,
        generatedAt,
        packages: packagesObject,
      }
      const serialized = JSON.stringify(shard)
      const filePath = path.join(outDir, ecosystem, `${bucket}.json`)
      await writeFile(filePath, serialized)
      totalBytes += Buffer.byteLength(serialized)
      shardCount += 1
      if (bucketPackages.size > 0) writtenFiles.push({ ecosystem, bucket, packages: bucketPackages.size, bytes: Buffer.byteLength(serialized) })
    }
    ecosystemMeta[ecosystem] = {
      buckets: count,
      records: recordsByEcosystem.get(ecosystem)?.size ?? 0,
      packages: packages.size,
    }
    log.info('build.ecosystem', {
      ecosystem,
      buckets: count,
      records: ecosystemMeta[ecosystem].records,
      packages: ecosystemMeta[ecosystem].packages,
    })
  }

  // ---- meta.json ------------------------------------------------------------
  const { sources, generatedAt: sourcesGeneratedAt } = await loadSources(inputDir, allRecords)
  const meta = {
    schema: SCHEMA_VERSION,
    generatedAt,
    sources: sources.map((source) => {
      const info = SOURCE_INFO[source.id] ?? SOURCE_INFO.other
      return {
        id: source.id,
        name: source.name ?? info.name,
        url: source.url ?? info.url,
        updatedAt: source.updatedAt ?? sourcesGeneratedAt ?? generatedAt,
        records: source.records ?? 0,
        ...(source.license ?? info.license ? { license: source.license ?? info.license } : {}),
      }
    }),
    ecosystems: ecosystemMeta,
    totalRecords: uniqueIds.size,
    minClientVersion: DB_MIN_CLIENT_VERSION,
  }
  const metaJson = JSON.stringify(meta)
  const metaBytes = Buffer.byteLength(metaJson)
  await writeFile(path.join(outDir, 'meta.json'), metaJson)

  // ---- build.json (no secrets, optional metadata) ---------------------------
  const checksum = createHash('sha256').update(metaJson).digest('hex')
  const manifest = {
    schemaVersion: SCHEMA_VERSION,
    generatedAt,
    seed,
    generator: 'pigbom-crawler',
    generatorVersion: '1.1.0',
    totalRecords: uniqueIds.size,
    shardCount,
    ecosystems: ecosystemMeta,
    sources: meta.sources.map((source) => ({ id: source.id, records: source.records })),
    bytes: {
      total: totalBytes + metaBytes,
      shards: totalBytes,
      meta: metaBytes,
    },
    checksum: { algorithm: 'sha256', target: 'meta.json', value: checksum },
    limits: { maxDatabaseBytes: LIMITS.maxDatabaseBytes, maxSeedDatabaseBytes: LIMITS.maxSeedDatabaseBytes },
  }
  await writeFile(path.join(outDir, 'build.json'), JSON.stringify(manifest, null, 2))

  const totalDatabaseBytes = totalBytes + metaBytes
  if (seed && totalDatabaseBytes > LIMITS.maxSeedDatabaseBytes) {
    throw new Error(
      `seed database is ${formatBytes(totalDatabaseBytes)}, exceeding the ${formatBytes(LIMITS.maxSeedDatabaseBytes)} budget`,
    )
  }
  if (!seed && totalDatabaseBytes > LIMITS.maxDatabaseBytes) {
    log.warn('build.over_budget', { bytes: totalDatabaseBytes, budget: LIMITS.maxDatabaseBytes })
  }

  const summary = {
    outDir,
    generatedAt,
    seed,
    totalRecords: uniqueIds.size,
    mergedRecords: allRecords.length,
    shardCount,
    nonEmptyShards: writtenFiles.length,
    totalBytes: totalDatabaseBytes,
    metaBytes,
    shardBytes: totalBytes,
    ecosystems: ecosystemMeta,
    checksum,
    durationMs: Date.now() - startedAt,
  }
  log.info('build.done', {
    totalRecords: summary.totalRecords,
    shards: shardCount,
    bytes: formatBytes(totalDatabaseBytes),
    durationMs: formatDuration(summary.durationMs),
  })
  return { meta, manifest, summary }
}

/** CLI entry point. */
async function main() {
  const options = parseArgs(process.argv.slice(2))
  if (options.help) {
    process.stdout.write(
      'Usage: node scripts/data/build.mjs [--in .crawl-output] [--out public/data/vuln] ' +
        '[--generated-at ISO] [--seed] [--no-clean] [--no-self-check] [--log-level info]\n',
    )
    return
  }
  setLogLevel(options.logLevel)
  try {
    const result = await buildDatabase(options)
    process.stdout.write(
      `${JSON.stringify({
        event: 'build.summary',
        outDir: result.summary.outDir,
        seed: result.summary.seed,
        totalRecords: result.summary.totalRecords,
        shards: result.summary.shardCount,
        bytes: result.summary.totalBytes,
        ecosystems: Object.fromEntries(
          Object.entries(result.summary.ecosystems).map(([ecosystem, info]) => [
            ecosystem,
            { records: info.records, packages: info.packages, buckets: info.buckets },
          ]),
        ),
      })}\n`,
    )
  } catch (error) {
    process.stderr.write(`${JSON.stringify({ event: 'build.error', error: String(error), stack: error?.stack })}\n`)
    process.exitCode = 1
  }
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href
if (isMain) main()
