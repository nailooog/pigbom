/**
 * Pig BOM vulnerability engine — client side.
 *
 * {@link queryVulnerabilities} matches a list of BOM components against the
 * static, sharded offline vulnerability database that ships with the app (and
 * is refreshed daily by the `sync-vulns` workflow):
 *
 * ```
 * data/vuln/meta.json                     <- fetched first (provenance + shard counts)
 * data/vuln/<ecosystem>/<bucket>.json     <- fetched lazily, only buckets the BOM needs
 * ```
 *
 * Behaviour guarantees:
 *  - **No BOM data ever leaves the browser.**  Network traffic is limited to
 *    GETs for `meta.json` and shard files from the configured `dataUrl`.
 *  - Only components with a non-empty version and a known ecosystem are
 *    looked up; buckets are computed with the same canonical name
 *    normalization / FNV-1a hash as the database builder (`./bucket.ts`).
 *  - `meta.json` is loaded first.  On network failure, a cached `meta.json` +
 *    cached shards are used for offline matching (with a warning); with no
 *    cache at all the call resolves with an empty result and a
 *    `VULN_DB_UNAVAILABLE` warning so the UI can offer a retry.
 *  - Shards are fetched with bounded concurrency (6 by default), a per-request
 *    timeout and 2 retries, and cached both in memory and IndexedDB keyed by
 *    the database `generatedAt` (stale generations are never used).
 *  - Matches are deduplicated by (component ref, advisory id), withdrawn
 *    advisories are ignored, severity is normalized, and results are sorted
 *    critical -> low then by package name.
 *  - Progress (`onProgress`, throttled) and incremental results (`onPartial`,
 *    after every shard) are reported while the query runs.
 */

import type { BomComponent, Ecosystem } from '@/types/bom'
import type {
  VulnDbMeta,
  VulnMatch,
  VulnQueryOptions,
  VulnQueryProgress,
  VulnQueryResult,
  VulnShard,
} from '@/types/vuln'
import {
  bucketFor,
  componentFullName,
  normalizeEcosystemString,
  normalizePackageName,
  shardCacheKey,
} from './bucket'
import { DEFAULT_REQUEST_TIMEOUT_MS, DEFAULT_RETRIES, fetchJson } from './fetch'
import {
  getMemoryShard,
  idbGetMeta,
  idbGetShard,
  idbPutMeta,
  idbPutShard,
  pruneStaleShards,
  setMemoryShard,
} from './cache'
import { matchComponent, mergeMatch, sortMatches } from './match'
import { CLIENT_VERSION, compareClientVersions, isClientVersionCompatible } from './version'

export { compareVersions, versionAffected, versionsEqual } from '@/core/version'
export type { VersionAffectedResult } from '@/core/version'
export { normalizeSeverity, severityFromCvssScore, severityFromString } from './severity'
export { sortMatches, matchComponent, isWithdrawn } from './match'
export {
  bucketFor,
  bucketForNormalized,
  componentFullName,
  fnv1a32,
  isKnownEcosystem,
  normalizeEcosystemString,
  normalizePackageName,
  packageFullName,
} from './bucket'
export { resolveDataUrl } from './url'
export { CLIENT_VERSION, compareClientVersions, isClientVersionCompatible } from './version'

/** Default number of parallel shard downloads. */
export const DEFAULT_CONCURRENCY = 6

/** Warning code: the database could not be loaded at all (UI should offer retry). */
export const WARN_DB_UNAVAILABLE = 'VULN_DB_UNAVAILABLE'
/** Warning code: network failed but cached data was used. */
export const WARN_DB_OFFLINE_CACHED = 'VULN_DB_OFFLINE_CACHED'
/** Warning code: individual shards failed to load (partial results). */
export const WARN_SHARDS_UNAVAILABLE = 'VULN_SHARDS_UNAVAILABLE'
/** Warning code: shard files referenced by meta.json are missing. */
export const WARN_SHARDS_MISSING = 'VULN_SHARDS_MISSING'
/** Warning code: the database requires a newer client than this build. */
export const WARN_DB_TOO_NEW = 'VULN_DB_TOO_NEW'

import { resolveDataUrl } from './url'

/* -------------------------------------------------------------------------- */
/* Helpers                                                                    */
/* -------------------------------------------------------------------------- */

function now(): number {
  if (typeof performance !== 'undefined' && typeof performance.now === 'function') return performance.now()
  return Date.now()
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

/** Validate `meta.json` shape (extra keys are tolerated for forward compatibility). */
export function isVulnDbMeta(value: unknown): value is VulnDbMeta {
  if (!isObject(value)) return false
  if (value.schema !== 1) return false
  if (typeof value.generatedAt !== 'string' || value.generatedAt.trim() === '') return false
  if (!Array.isArray(value.sources)) return false
  if (!isObject(value.ecosystems)) return false
  if (typeof value.totalRecords !== 'number') return false
  return true
}

/**
 * Validate a shard document; malformed data is ignored instead of crashing.
 *
 * When `expectedGeneratedAt` is provided, a shard from another database
 * generation is rejected as well (stale network/CDN caches and IndexedDB
 * entries must never be mixed into the current database).
 */
export function isVulnShard(
  value: unknown,
  ecosystem: Ecosystem,
  bucket: number,
  expectedGeneratedAt?: string,
): value is VulnShard {
  if (!isObject(value)) return false
  if (value.schema !== 1) return false
  if (value.ecosystem !== ecosystem) return false
  if (value.bucket !== bucket) return false
  if (typeof value.generatedAt !== 'string') return false
  if (expectedGeneratedAt && value.generatedAt !== expectedGeneratedAt) return false
  return isObject(value.packages)
}

function bucketCount(meta: VulnDbMeta, ecosystem: Ecosystem): number {
  const info = meta.ecosystems?.[ecosystem] as { buckets?: unknown } | undefined
  const buckets = info && typeof info.buckets === 'number' ? info.buckets : 0
  return Number.isFinite(buckets) && buckets > 0 ? Math.floor(buckets) : 0
}

function emptyShard(ecosystem: Ecosystem, bucket: number, generatedAt: string): VulnShard {
  return { schema: 1, ecosystem, bucket, generatedAt, packages: {} }
}

interface ShardGroup {
  ecosystem: Ecosystem
  bucket: number
  components: Array<{
    component: BomComponent
    ecosystem: Ecosystem
    normalizedName: string
  }>
}

type MetaSource = 'network' | 'cache' | 'none'

interface MetaLoadResult {
  meta: VulnDbMeta | null
  source: MetaSource
}

/** Fetch and validate `meta.json`, storing it in the offline cache. */
async function fetchMeta(baseUrl: string, signal?: AbortSignal): Promise<VulnDbMeta | null> {
  const response = await fetchJson(`${baseUrl}meta.json`, {
    signal,
    timeoutMs: DEFAULT_REQUEST_TIMEOUT_MS,
    retries: DEFAULT_RETRIES,
  })
  if (!response.ok || !isVulnDbMeta(response.data)) return null
  const meta = response.data
  void idbPutMeta(baseUrl, meta)
  void pruneStaleShards(meta.generatedAt)
  return meta
}

/** Load metadata from the network, falling back to the persistent cache. */
async function loadMeta(baseUrl: string, signal?: AbortSignal): Promise<MetaLoadResult> {
  try {
    const meta = await fetchMeta(baseUrl, signal)
    if (meta) return { meta, source: 'network' }
  } catch (error) {
    // Abort requests must not be downgraded to an empty result.
    if (isObject(error) && (error as { name?: string }).name === 'AbortError') throw error
  }
  try {
    const cached = await idbGetMeta(baseUrl)
    if (cached) return { meta: cached, source: 'cache' }
  } catch {
    /* ignore cache errors */
  }
  return { meta: null, source: 'none' }
}

/** Run `worker` over `items` with at most `limit` concurrent executions. */
async function runWithConcurrency<T>(items: readonly T[], limit: number, worker: (item: T) => Promise<void>): Promise<void> {
  if (items.length === 0) return
  const concurrency = Math.max(1, Math.min(Math.floor(limit), items.length))
  let next = 0
  const runners: Promise<void>[] = []
  for (let slot = 0; slot < concurrency; slot += 1) {
    runners.push(
      (async () => {
        while (true) {
          const index = next
          next += 1
          if (index >= items.length) return
          await worker(items[index] as T)
        }
      })(),
    )
  }
  await Promise.all(runners)
}

function emptyResult(
  startedAt: number,
  meta: VulnDbMeta | null,
  warnings: string[],
  onProgress?: (progress: VulnQueryProgress) => void,
  matched = 0,
): VulnQueryResult {
  try {
    onProgress?.({ phase: 'done', loaded: 0, total: 0, fetched: 0, cacheHits: 0, matched })
  } catch {
    /* user callbacks must never break the engine */
  }
  return {
    matches: [],
    meta,
    warnings,
    stats: {
      requestedShards: 0,
      fetchedShards: 0,
      cacheHits: 0,
      durationMs: Math.max(0, Math.round(now() - startedAt)),
      matchedPackages: 0,
      matchedVulnerabilities: 0,
    },
  }
}

/* -------------------------------------------------------------------------- */
/* Public API                                                                 */
/* -------------------------------------------------------------------------- */

/**
 * Load `meta.json` from the database (network first, then the IndexedDB cache).
 *
 * Returns `null` when no database is reachable and nothing is cached.  Rejects
 * with an `AbortError` when `signal` is aborted.
 */
export async function loadVulnMeta(dataUrl?: string, signal?: AbortSignal): Promise<VulnDbMeta | null> {
  const baseUrl = resolveDataUrl(dataUrl)
  const result = await loadMeta(baseUrl, signal)
  if (result.meta && !isClientVersionCompatible(result.meta.minClientVersion)) return null
  return result.meta
}

/**
 * Match BOM components against the offline vulnerability database.
 *
 * Never uploads BOM data; only GET requests to `dataUrl` are made.  Resolves
 * with an empty result plus a machine-prefixed warning when the database is
 * unavailable, and degrades gracefully on partial shard failures.
 */
export async function queryVulnerabilities(
  components: BomComponent[],
  options?: VulnQueryOptions,
): Promise<VulnQueryResult> {
  const startedAt = now()
  const baseUrl = resolveDataUrl(options?.dataUrl)
  const warnings: string[] = []
  const signal = options?.signal
  const onProgress = options?.onProgress
  const onPartial = options?.onPartial
  const concurrency = Math.max(1, Math.floor(options?.concurrency ?? DEFAULT_CONCURRENCY))

  const progress: VulnQueryProgress = {
    phase: 'loading-meta',
    loaded: 0,
    total: 0,
    fetched: 0,
    cacheHits: 0,
    matched: 0,
  }
  let lastProgressAt = 0
  const emitProgress = (force = false): void => {
    if (!onProgress) return
    const current = now()
    if (!force && current - lastProgressAt < 100) return
    lastProgressAt = current
    try {
      onProgress({ ...progress })
    } catch {
      /* ignore user callback errors */
    }
  }

  // ---- Resolve the components that can possibly match -----------------------
  const eligible: Array<{ component: BomComponent; ecosystem: Ecosystem; fullName: string }> = []
  if (Array.isArray(components)) {
    for (const component of components) {
      if (!component || typeof component !== 'object') continue
      const version = typeof component.version === 'string' ? component.version.trim() : ''
      if (!version) continue
      const ecosystem = normalizeEcosystemString(component.type)
      if (!ecosystem || ecosystem === 'other') continue
      const fullName = componentFullName(component)
      if (!fullName) continue
      eligible.push({ component, ecosystem, fullName })
    }
  }

  emitProgress(true)
  if (eligible.length === 0) {
    // Nothing to look up: don't touch the network at all.
    return emptyResult(startedAt, null, warnings, onProgress)
  }

  // ---- Metadata ------------------------------------------------------------
  const metaResult = await loadMeta(baseUrl, signal)
  const meta = metaResult.meta
  if (!meta) {
    warnings.push(
      `${WARN_DB_UNAVAILABLE}: The offline vulnerability database could not be loaded. Check your connection and retry.`,
    )
    return emptyResult(startedAt, null, warnings, onProgress)
  }
  // Forward compatibility: a database declaring a newer minClientVersion must
  // not be interpreted by an older client (schemas/generations may differ).
  if (!isClientVersionCompatible(meta.minClientVersion)) {
    warnings.push(
      `${WARN_DB_TOO_NEW}: The vulnerability database requires Pig BOM ${meta.minClientVersion} or newer, but this client is ${CLIENT_VERSION}. Reload the app to get the matching version; results may be incomplete.`,
    )
    return emptyResult(startedAt, meta, warnings, onProgress)
  }
  if (metaResult.source === 'cache') {
    warnings.push(
      `${WARN_DB_OFFLINE_CACHED}: The vulnerability database could not be refreshed from the network; using cached data from ${meta.generatedAt}. Results may be outdated.`,
    )
  }
  if (metaResult.source === 'network') progress.phase = 'fetching'

  // ---- Determine the unique shards the BOM needs ---------------------------
  const groups = new Map<string, ShardGroup>()
  for (const item of eligible) {
    const count = bucketCount(meta, item.ecosystem)
    if (count === 0) continue
    const bucket = bucketFor(item.ecosystem, item.fullName, count)
    const key = `${item.ecosystem}:${bucket}`
    let group = groups.get(key)
    if (!group) {
      group = { ecosystem: item.ecosystem, bucket, components: [] }
      groups.set(key, group)
    }
    group.components.push({
      component: item.component,
      ecosystem: item.ecosystem,
      normalizedName: normalizePackageName(item.ecosystem, item.fullName),
    })
  }
  const shardGroups = [...groups.values()]
  progress.total = shardGroups.length
  progress.phase = 'fetching'
  emitProgress(true)

  const matchesByKey = new Map<string, VulnMatch>()
  const matchedRefs = new Set<string>()
  const matchedIds = new Set<string>()
  let fetchedShards = 0
  let cacheHits = 0
  let failedShards = 0
  let missingShards = 0
  const offline = metaResult.source === 'cache'

  const processShard = (group: ShardGroup, shard: VulnShard): void => {
    const packages = shard.packages
    if (!isObject(packages)) return
    for (const item of group.components) {
      const records = packages[item.normalizedName]
      if (!Array.isArray(records) || records.length === 0) continue
      const componentMatches = matchComponent(item.component, item.normalizedName, records)
      for (const match of componentMatches) {
        const key = `${match.ref}\u0000${match.vuln.id}`
        const existing = matchesByKey.get(key)
        if (existing) {
          matchesByKey.set(key, mergeMatch(existing, match))
        } else {
          matchesByKey.set(key, match)
          matchedRefs.add(match.ref)
          matchedIds.add(match.vuln.id)
        }
      }
    }
  }

  const loadShard = async (group: ShardGroup): Promise<void> => {
    const { ecosystem, bucket } = group
    let shard: VulnShard | null = null

    const memory = getMemoryShard(ecosystem, bucket, meta.generatedAt)
    if (memory && isVulnShard(memory.shard, ecosystem, bucket, meta.generatedAt)) {
      shard = memory.shard
      cacheHits += 1
    } else {
      const cached = await idbGetShard(ecosystem, bucket, meta.generatedAt)
      if (cached && isVulnShard(cached.shard, ecosystem, bucket, meta.generatedAt)) {
        shard = cached.shard
        cacheHits += 1
        setMemoryShard(ecosystem, bucket, cached)
      }
    }

    if (!shard && !offline) {
      const url = `${baseUrl}${ecosystem}/${bucket}.json`
      const response = await fetchJson(url, {
        signal,
        timeoutMs: DEFAULT_REQUEST_TIMEOUT_MS,
        retries: DEFAULT_RETRIES,
      })
      if (response.ok) {
        fetchedShards += 1
        if (isVulnShard(response.data, ecosystem, bucket, meta.generatedAt)) {
          shard = response.data
          const entry = { generatedAt: meta.generatedAt, shard }
          setMemoryShard(ecosystem, bucket, entry)
          void idbPutShard(ecosystem, bucket, entry)
        } else {
          failedShards += 1
        }
      } else if (response.notFound) {
        // The builder writes every bucket, so a 404 means a stale/corrupted
        // database.  Treat it as an empty bucket but surface a warning.
        missingShards += 1
        shard = emptyShard(ecosystem, bucket, meta.generatedAt)
      } else {
        failedShards += 1
      }
    } else if (!shard) {
      // Offline: the shard was never cached for this database generation.
      failedShards += 1
    }

    if (shard) processShard(group, shard)

    progress.loaded += 1
    progress.fetched = fetchedShards
    progress.cacheHits = cacheHits
    progress.matched = matchesByKey.size
    emitProgress()
    if (onPartial) {
      try {
        onPartial(sortMatches([...matchesByKey.values()]))
      } catch {
        /* ignore user callback errors */
      }
    }
  }

  await runWithConcurrency(shardGroups, concurrency, loadShard)

  progress.phase = 'matching'
  progress.loaded = shardGroups.length
  progress.fetched = fetchedShards
  progress.cacheHits = cacheHits
  progress.matched = matchesByKey.size
  emitProgress(true)

  if (failedShards > 0) {
    warnings.push(
      `${WARN_SHARDS_UNAVAILABLE}: ${failedShards} of ${progress.total} vulnerability data shards could not be loaded; results may be incomplete.`,
    )
  }
  if (missingShards > 0) {
    warnings.push(
      `${WARN_SHARDS_MISSING}: ${missingShards} vulnerability data shards were missing from the database; results may be incomplete.`,
    )
  }

  const matches = sortMatches([...matchesByKey.values()])
  progress.phase = 'done'
  progress.matched = matches.length
  emitProgress(true)

  return {
    matches,
    meta,
    warnings,
    stats: {
      requestedShards: progress.total,
      fetchedShards,
      cacheHits,
      durationMs: Math.max(0, Math.round(now() - startedAt)),
      matchedPackages: matchedRefs.size,
      matchedVulnerabilities: matchedIds.size,
    },
  }
}

/** Key used by the persistent shard cache (exported for tests). */
export function vulnShardCacheKey(ecosystem: Ecosystem, bucket: number, generatedAt?: string): string {
  return shardCacheKey(ecosystem, bucket, generatedAt)
}
