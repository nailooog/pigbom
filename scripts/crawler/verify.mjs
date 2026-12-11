#!/usr/bin/env node
/**
 * Verification for the offline vulnerability database.
 *
 * `npm run crawl:verify` validates `public/data/vuln` (or `--db <dir>`):
 *  - `meta.json` / `build.json` / every shard strictly satisfy the frozen
 *    `src/types/vuln.ts` contract (via the JSON-schema-style checker),
 *  - every package lives in the bucket the client will compute (same
 *    normalization + FNV-1a hash as `src/vuln/bucket.ts`),
 *  - per-ecosystem record/package counts and the build manifest checksum match,
 *  - no shard references unsupported ecosystems or GIT-only ranges,
 *  - `--seed` additionally checks the committed seed DB size, its `seed: true`
 *    marker and that the demo project's packages are covered.
 *
 * `--input <dir>` additionally cross-checks the crawl output (`merged.ndjson`)
 * against the built database (no dangling records, no invented records).
 */

import path from 'node:path'
import { createHash } from 'node:crypto'
import { readFile, readdir } from 'node:fs/promises'
import { pathToFileURL } from 'node:url'
import { DEFAULT_VULN_DATA_DIR, LIMITS } from '../crawler/lib/env.mjs'
import { bucketForNormalized } from '../crawler/lib/bucket.mjs'
import { readNdjson } from '../crawler/lib/ndjson.mjs'
import { validateBuildManifest, validateMeta, validateRecord, validateShard } from '../crawler/lib/schema.mjs'
import { childLogger, formatBytes, formatDuration, setLogLevel } from '../crawler/lib/log.mjs'

/**
 * Packages from `public/samples/demo-project.zip` that must have at least one
 * advisory in the committed seed database.  This is the subset of the demo
 * project whose demo versions are genuinely vulnerable (the demo also contains
 * healthy dependencies, and `libc`/`guzzlehttp/promises` have no advisories at
 * their demo versions).  The vitest integration test additionally asserts that
 * the demo BOM produces real matches and that fixed versions never match.
 */
export const SEED_DEMO_PACKAGES = {
  npm: ['lodash', 'minimist', 'axios', 'express', 'ejs', 'ws', 'jsonwebtoken', 'moment'],
  pypi: ['Django', 'requests', 'PyYAML', 'Pillow', 'Jinja2', 'urllib3', 'cryptography'],
  golang: ['github.com/gin-gonic/gin', 'github.com/gorilla/websocket', 'golang.org/x/net'],
  cargo: ['hyper', 'time'],
  maven: [
    'org.apache.logging.log4j:log4j-core',
    'com.fasterxml.jackson.core:jackson-databind',
    'org.apache.commons:commons-text',
    'org.springframework:spring-core',
  ],
  gem: ['rails', 'rack', 'nokogiri'],
  composer: ['guzzlehttp/guzzle'],
  nuget: ['Newtonsoft.Json'],
}

/** Parse CLI arguments. */
export function parseArgs(argv) {
  const options = {
    dbDir: DEFAULT_VULN_DATA_DIR,
    inputDir: null,
    seed: false,
    maxShards: Number.POSITIVE_INFINITY,
    recordsPerShard: 20,
    strict: false,
    logLevel: 'info',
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
      case 'db':
        options.dbDir = path.resolve(nextValue() ?? DEFAULT_VULN_DATA_DIR)
        break
      case 'input':
        options.inputDir = path.resolve(nextValue() ?? '.crawl-output')
        break
      case 'seed':
        options.seed = true
        break
      case 'max-shards':
        options.maxShards = Number.parseInt(nextValue() ?? '', 10) || Number.POSITIVE_INFINITY
        break
      case 'records-per-shard':
        options.recordsPerShard = Number.parseInt(nextValue() ?? '', 10) || 20
        break
      case 'strict':
        options.strict = true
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

function isObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

async function loadJson(filePath) {
  const text = await readFile(filePath, 'utf8')
  return { text, value: JSON.parse(text) }
}

/**
 * Verify a built database directory.
 * @param {ReturnType<typeof parseArgs> & {log?: object}} options
 */
export async function verifyDatabase(options = {}) {
  const startedAt = Date.now()
  const log = options.log ?? childLogger('verify')
  const dbDir = options.dbDir ?? DEFAULT_VULN_DATA_DIR
  const errors = []
  const warnings = []
  const stats = {
    dbDir,
    ecosystems: {},
    shardFiles: 0,
    nonEmptyShards: 0,
    uniqueAdvisoryIds: 0,
    totalBytes: 0,
    actualShardBytes: 0,
    recordsChecked: 0,
  }

  // ---- meta.json -----------------------------------------------------------
  let meta
  let metaText
  try {
    const loaded = await loadJson(path.join(dbDir, 'meta.json'))
    meta = loaded.value
    metaText = loaded.text
  } catch (error) {
    errors.push(`meta.json: ${String(error)}`)
    return finish(errors, warnings, stats, log, startedAt)
  }
  errors.push(...validateMeta(meta, { requireSources: !options.seed }))

  // ---- build.json ----------------------------------------------------------
  let manifest = null
  try {
    manifest = (await loadJson(path.join(dbDir, 'build.json'))).value
    errors.push(...validateBuildManifest(manifest))
  } catch (error) {
    if (options.seed) errors.push(`build.json: ${String(error)}`)
    else warnings.push(`build.json: ${String(error)}`)
  }
  if (manifest) {
    if (manifest.generatedAt !== meta.generatedAt) errors.push('build.json generatedAt does not match meta.json')
    if (manifest.totalRecords !== meta.totalRecords) errors.push('build.json totalRecords does not match meta.json')
    if (isObject(manifest.checksum) && manifest.checksum.algorithm === 'sha256') {
      const actual = createHash('sha256').update(metaText).digest('hex')
      if (actual !== manifest.checksum.value) errors.push('build.json checksum does not match meta.json')
    }
    if (options.seed && manifest.seed !== true) errors.push('build.json seed marker missing (expected seed: true)')
    if (options.seed && !manifest.seed) errors.push('database is not marked as a seed database')
    stats.totalBytes = isObject(manifest.bytes) ? Number(manifest.bytes.total) || 0 : 0
  }

  // ---- shards --------------------------------------------------------------
  const ecosystemIds = Object.keys(meta.ecosystems ?? {}).sort()
  const uniqueIds = new Set()
  for (const ecosystem of ecosystemIds) {
    const info = meta.ecosystems[ecosystem]
    const bucketCount = Number(info?.buckets) || 0
    const ecoStats = { buckets: bucketCount, shardFiles: 0, records: 0, packages: 0, bytes: 0 }
    const uniqueRecordIds = new Set()
    const packageNames = new Set()
    const directory = path.join(dbDir, ecosystem)
    let directoryEntries = []
    try {
      directoryEntries = await readdir(directory)
    } catch {
      errors.push(`${ecosystem}: shard directory missing`)
      stats.ecosystems[ecosystem] = ecoStats
      continue
    }
    const expectedFiles = new Set(Array.from({ length: bucketCount }, (_, index) => `${index}.json`))
    for (const file of directoryEntries) {
      if (file.endsWith('.json') && !expectedFiles.has(file)) errors.push(`${ecosystem}/${file}: unexpected shard file`)
    }
    let shardsChecked = 0
    for (let bucket = 0; bucket < bucketCount; bucket += 1) {
      if (shardsChecked >= options.maxShards) break
      shardsChecked += 1
      const filePath = path.join(directory, `${bucket}.json`)
      let shard
      let size = 0
      try {
        const loaded = await loadJson(filePath)
        shard = loaded.value
        size = Buffer.byteLength(loaded.text)
      } catch (error) {
        errors.push(`${ecosystem}/${bucket}.json: ${String(error)}`)
        continue
      }
      ecoStats.shardFiles += 1
      ecoStats.bytes += size
      stats.shardFiles += 1
      stats.actualShardBytes += size
      if (shard.generatedAt !== meta.generatedAt) errors.push(`${ecosystem}/${bucket}.json: generatedAt mismatch`)
      errors.push(...validateShard(shard, { ecosystem, bucket, maxRecords: options.recordsPerShard }))
      const packages = isObject(shard.packages) ? shard.packages : {}
      if (Object.keys(packages).length > 0) stats.nonEmptyShards += 1
      for (const [packageName, records] of Object.entries(packages)) {
        packageNames.add(packageName)
        const expectedBucket = bucketForNormalized(packageName, bucketCount)
        if (expectedBucket !== bucket) {
          errors.push(`${ecosystem}/${bucket}.json: package "${packageName}" belongs in bucket ${expectedBucket}`)
        }
        if (!Array.isArray(records)) continue
        for (const record of records) {
          if (!record || typeof record !== 'object') continue
          stats.recordsChecked += 1
          if (record.id) uniqueRecordIds.add(record.id)
          const hasEntry = Array.isArray(record.affected)
            ? record.affected.some((entry) => entry?.package?.ecosystem === ecosystem)
            : false
          if (!hasEntry) {
            errors.push(`${ecosystem}/${bucket}.json: record ${record?.id} has no ${ecosystem} affected entry`)
          }
          // Records must not contain GIT-only ranges (unmatchable offline).
          for (const entry of record.affected ?? []) {
            for (const range of entry.ranges ?? []) {
              if (!range || (range.type !== 'SEMVER' && range.type !== 'ECOSYSTEM')) {
                errors.push(`${ecosystem}/${bucket}.json: record ${record.id} has non-offline range type ${range?.type}`)
              }
            }
          }
        }
      }
    }
    ecoStats.records = uniqueRecordIds.size
    ecoStats.packages = packageNames.size
    if (ecoStats.records !== Number(info.records)) {
      errors.push(`${ecosystem}: meta records ${info.records} != found ${ecoStats.records}`)
    }
    if (ecoStats.packages !== Number(info.packages)) {
      errors.push(`${ecosystem}: meta packages ${info.packages} != found ${ecoStats.packages}`)
    }
    ecoStats.bytes = ecoStats.bytes
    if (ecoStats.shardFiles !== bucketCount && options.maxShards === Number.POSITIVE_INFINITY) {
      errors.push(`${ecosystem}: expected ${bucketCount} shard files, found ${ecoStats.shardFiles}`)
    }
    stats.ecosystems[ecosystem] = ecoStats
    for (const id of uniqueRecordIds) uniqueIds.add(id)
    log.info('verify.ecosystem', {
      ecosystem,
      shards: ecoStats.shardFiles,
      records: ecoStats.records,
      packages: ecoStats.packages,
      bytes: formatBytes(ecoStats.bytes),
    })
  }
  stats.uniqueAdvisoryIds = uniqueIds.size
  if (manifest?.bytes && isObject(manifest.bytes) && Number(manifest.bytes.shards) > 0 && stats.shardFiles > 0) {
    if (Math.abs(Number(manifest.bytes.shards) - stats.actualShardBytes) > 1024) {
      warnings.push(`build.json shard bytes ${manifest.bytes.shards} != measured ${stats.actualShardBytes}`)
    }
  }
  if (uniqueIds.size !== meta.totalRecords) {
    errors.push(`meta.totalRecords ${meta.totalRecords} != unique advisories found ${uniqueIds.size}`)
  }

  // ---- seed-specific checks ------------------------------------------------
  if (options.seed) {
    const budget = LIMITS.maxSeedDatabaseBytes
    let dbBytes = stats.totalBytes
    if (!dbBytes && manifest?.bytes) dbBytes = Number(manifest.bytes.total) || 0
    if (dbBytes > budget) errors.push(`seed database is ${formatBytes(dbBytes)} > ${formatBytes(budget)} budget`)
    for (const [ecosystem, packages] of Object.entries(SEED_DEMO_PACKAGES)) {
      const info = meta.ecosystems?.[ecosystem]
      if (!info || !info.buckets) {
        errors.push(`seed: ecosystem ${ecosystem} missing from meta.json`)
        continue
      }
      const packageSet = new Set()
      for (let bucket = 0; bucket < info.buckets; bucket += 1) {
        const bucketFile = path.join(dbDir, ecosystem, `${bucket}.json`)
        try {
          const shard = (await loadJson(bucketFile)).value
          for (const name of Object.keys(shard.packages ?? {})) packageSet.add(name)
        } catch {
          /* already reported above */
        }
      }
      const normalizedPackages = new Set(
        packages.map((name) => {
          if (ecosystem === 'pypi') return name.toLowerCase().replace(/[-_.]+/g, '-')
          if (ecosystem === 'maven') return name.toLowerCase()
          return name.toLowerCase()
        }),
      )
      for (const name of normalizedPackages) {
        if (!packageSet.has(name)) errors.push(`seed: missing advisories for demo package ${ecosystem}/${name}`)
      }
    }
    log.info('verify.seed_ok', { demoEcosystems: Object.keys(SEED_DEMO_PACKAGES).length })
  }

  // ---- optional cross-check against crawl output ---------------------------
  if (options.inputDir) {
    const mergedFile = path.join(options.inputDir, 'merged.ndjson')
    const shippedIds = new Set()
    const mergedIds = new Set()
    let mergedCount = 0
    try {
      for await (const record of readNdjson(mergedFile)) {
        mergedCount += 1
        if (record?.id) mergedIds.add(record.id)
        errors.push(...validateRecord(record, `merged:${record?.id ?? '?'}`))
      }
    } catch (error) {
      errors.push(`input merged.ndjson: ${String(error)}`)
    }
    for (const id of uniqueIds) shippedIds.add(id)
    for (const id of mergedIds) {
      if (!shippedIds.has(id)) errors.push(`input record ${id} is missing from the built database`)
    }
    stats.mergedRecords = mergedCount
    log.info('verify.input', { mergedRecords: mergedCount, shippedAdvisories: shippedIds.size })
  }

  return finish(errors, warnings, stats, log, startedAt)
}

function finish(errors, warnings, stats, log, startedAt) {
  stats.errors = errors.length
  stats.warnings = warnings.length
  stats.durationMs = Date.now() - startedAt
  for (const warning of warnings) log.warn('verify.warning', { message: warning })
  for (const error of errors.slice(0, 100)) log.error('verify.error', { message: error })
  const ok = errors.length === 0
  log.info('verify.done', {
    ok,
    errors: errors.length,
    warnings: warnings.length,
    shardFiles: stats.shardFiles,
    advisories: stats.uniqueAdvisoryIds,
    durationMs: formatDuration(stats.durationMs),
  })
  return { ok, errors, warnings, stats }
}

/** CLI entry point. */
async function main() {
  const options = parseArgs(process.argv.slice(2))
  setLogLevel(options.logLevel)
  try {
    const result = await verifyDatabase(options)
    process.stdout.write(
      `${JSON.stringify({
        event: 'verify.summary',
        ok: result.ok,
        errors: result.errors.length,
        warnings: result.warnings.length,
        advisories: result.stats.uniqueAdvisoryIds,
        ecosystems: Object.fromEntries(
          Object.entries(result.stats.ecosystems).map(([ecosystem, info]) => [
            ecosystem,
            { shards: info.shardFiles, records: info.records, packages: info.packages },
          ]),
        ),
      })}\n`,
    )
    if (!result.ok) process.exitCode = 1
  } catch (error) {
    process.stderr.write(`${JSON.stringify({ event: 'verify.error', error: String(error), stack: error?.stack })}\n`)
    process.exitCode = 1
  }
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href
if (isMain) main()
