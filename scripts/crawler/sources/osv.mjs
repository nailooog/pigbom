/**
 * Source 1 — OSV.dev.
 *
 * Primary path: the bulk ecosystem archives published by OSV on Google Cloud
 * Storage (`https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip`).
 * Each archive contains one JSON advisory per file in the OSV schema; records
 * are streamed out of the ZIP one at a time so the ~220 MiB npm archive does not
 * have to be inflated in full.
 *
 * Fallback path (also used by `data:seed`): the OSV REST API.
 * `POST /v1/querybatch` resolves the advisory ids for a package list and
 * `GET /v1/vulns/{id}` fetches the full records.  The fallback is limited to
 * the curated package list because the full ecosystem cannot be enumerated
 * through the API; this limitation is documented in docs/vulnerability-data.md.
 *
 * Feed metadata: https://osv.dev — data licenses vary per advisory
 * (GHSA: CC-BY-4.0, PyPA/RubySec: CC0-1.0, ...).
 */

import { childLogger } from '../lib/log.mjs'
import { configureHost, fetchBuffer, fetchJson, postJson } from '../lib/http.mjs'
import { zipEntries } from '../lib/zip.mjs'
import { OSV_API_ECOSYSTEM, OSV_ARCHIVE_ECOSYSTEMS, SEED_PACKAGES } from '../lib/ecosystems.mjs'

export const id = 'osv'
export const kind = 'advisory'
export const info = {
  id: 'osv',
  name: 'OSV.dev',
  url: 'https://osv.dev',
  license: 'Per-advisory; OSV.dev code Apache-2.0',
}

const API_BASE = 'https://api.osv.dev'
const BATCH_SIZE = 100
const DETAIL_CONCURRENCY = 6

/** Fetch full advisory documents for a list of OSV ids. */
async function* fetchOsvDetails(ids, ctx, log) {
  const sorted = [...ids].sort()
  for (let offset = 0; offset < sorted.length; offset += DETAIL_CONCURRENCY) {
    if (ctx.maxRecords && ctx.emitted >= ctx.maxRecords) return
    const batch = sorted.slice(offset, offset + DETAIL_CONCURRENCY)
    const results = await Promise.all(
      batch.map(async (idValue) => {
        try {
          const record = await fetchJson(`${API_BASE}/v1/vulns/${encodeURIComponent(idValue)}`, {
            label: `osv:api:${idValue}`,
            timeoutMs: 60_000,
            retries: 3,
            signal: ctx.signal,
          })
          return record
        } catch (error) {
          log.warn('osv.detail_failed', { id: idValue, error: String(error) })
          return null
        }
      }),
    )
    for (const record of results) {
      if (!record || !record.id) continue
      ctx.emitted += 1
      yield record
    }
  }
}

/** Resolve advisory ids for packages via `/v1/querybatch` (paginated). */
async function resolveOsvIds(packages, ecosystem, ctx, log) {
  const osvEcosystem = OSV_API_ECOSYSTEM[ecosystem]
  if (!osvEcosystem) return new Set()
  const ids = new Set()
  for (let offset = 0; offset < packages.length; offset += BATCH_SIZE) {
    const chunk = packages.slice(offset, offset + BATCH_SIZE)
    let pageToken
    do {
      const body = {
        queries: chunk.map((name) => ({ package: { name, ecosystem: osvEcosystem } })),
      }
      if (pageToken) body.page_token = pageToken
      let response
      try {
        response = await postJson(`${API_BASE}/v1/querybatch`, body, {
          label: `osv:batch:${ecosystem}:${offset}`,
          timeoutMs: 90_000,
          retries: 3,
          signal: ctx.signal,
        })
      } catch (error) {
        log.warn('osv.batch_failed', { ecosystem, offset, error: String(error) })
        break
      }
      for (const result of response?.results ?? []) {
        for (const vuln of result?.vulns ?? []) {
          if (vuln?.id) ids.add(vuln.id)
        }
      }
      pageToken = response?.next_page_token
      if (!ctx.seed && ids.size > 50_000) return ids
    } while (pageToken)
    log.info('osv.batch_progress', { ecosystem, packages: Math.min(offset + BATCH_SIZE, packages.length), ids: ids.size })
  }
  return ids
}

/**
 * Query the full records for one package via `POST /v1/query`.
 * Unlike `/v1/querybatch` (which only returns ids and needs a second request per
 * advisory), this returns complete advisory documents directly — much faster for
 * the curated seed list.
 */
async function fetchPackageVulns(packageName, ecosystem, ctx, log) {
  const osvEcosystem = OSV_API_ECOSYSTEM[ecosystem]
  if (!osvEcosystem) return []
  try {
    const response = await postJson(
      `${API_BASE}/v1/query`,
      { package: { name: packageName, ecosystem: osvEcosystem } },
      { label: `osv:query:${ecosystem}:${packageName}`, timeoutMs: 90_000, retries: 3, signal: ctx.signal },
    )
    return Array.isArray(response?.vulns) ? response.vulns : []
  } catch (error) {
    log.warn('osv.query_failed', { ecosystem, package: packageName, error: String(error) })
    return null
  }
}

/** Query the curated package list with full-record `/v1/query` calls. */
async function* crawlEcosystemViaQuery(ctx, ecosystem, packages, log) {
  const seen = new Set()
  let failed = 0
  let packagesQueried = 0
  for (let offset = 0; offset < packages.length; offset += DETAIL_CONCURRENCY) {
    if (ctx.maxRecords && ctx.emitted >= ctx.maxRecords) return { failed, packagesQueried }
    const chunk = packages.slice(offset, offset + DETAIL_CONCURRENCY)
    const results = await Promise.all(chunk.map((name) => fetchPackageVulns(name, ecosystem, ctx, log)))
    for (const records of results) {
      if (records === null) {
        failed += 1
        continue
      }
      packagesQueried += 1
      for (const record of records) {
        if (!record || !record.id || seen.has(record.id)) continue
        if (ctx.maxRecords && ctx.emitted >= ctx.maxRecords) return { failed, packagesQueried }
        seen.add(record.id)
        ctx.emitted += 1
        yield record
      }
    }
    if (offset % 100 === 0) {
      log.info('osv.query_progress', { ecosystem, packages: Math.min(offset + DETAIL_CONCURRENCY, packages.length), records: seen.size })
    }
  }
  return { failed, packagesQueried }
}

/**
 * API fallback: query the curated package list for one ecosystem.
 *
 * Uses full-record `/v1/query` calls by default (seed builder) and falls back to
 * the required `querybatch` + `/v1/vulns/{id}` pair when package queries fail,
 * or when the caller explicitly requests the batch strategy.
 */
async function* crawlEcosystemViaApi(ctx, ecosystem, log, { reason }) {
  const packages = SEED_PACKAGES[ecosystem]
  if (!packages || packages.length === 0) {
    log.warn('osv.api_no_packages', { ecosystem, reason })
    return
  }
  const strategy = ctx.options?.osvApiStrategy
  if (strategy !== 'batch') {
    log.info('osv.api_start', { ecosystem, packages: packages.length, reason, strategy: 'query' })
    const before = ctx.emitted
    const generator = crawlEcosystemViaQuery(ctx, ecosystem, packages, log)
    let outcome = { failed: 0, packagesQueried: 0 }
    while (true) {
      const next = await generator.next()
      if (next.done) {
        outcome = next.value ?? outcome
        break
      }
      yield next.value
    }
    log.info('osv.api_done', {
      ecosystem,
      records: ctx.emitted - before,
      failedPackages: outcome.failed,
      packagesQueried: outcome.packagesQueried,
      strategy: 'query',
    })
    if (outcome.packagesQueried > 0) return
    log.warn('osv.query_unusable_fallback_batch', { ecosystem })
  }

  log.info('osv.api_start', { ecosystem, packages: packages.length, reason, strategy: 'batch' })
  const ids = await resolveOsvIds(packages, ecosystem, ctx, log)
  log.info('osv.api_ids', { ecosystem, ids: ids.size })
  const before = ctx.emitted
  yield* fetchOsvDetails(ids, ctx, log)
  log.info('osv.api_done', { ecosystem, records: ctx.emitted - before, strategy: 'batch' })
}

/** Crawl one ecosystem from its bulk archive. Returns the number of records. */
async function* crawlArchive(ctx, ecosystem, log) {
  const url = OSV_ARCHIVE_ECOSYSTEMS[ecosystem]
  let buffer
  try {
    buffer = await fetchBuffer(url, {
      label: `osv:${ecosystem}`,
      timeoutMs: 300_000,
      retries: 3,
      cacheMaxAgeMs: ctx.cacheMaxAgeMs,
      signal: ctx.signal,
    })
  } catch (error) {
    // A bulk archive failure in a full crawl is a coverage regression: the API
    // fallback only knows the curated package list.  Record it so `--strict`
    // (used by the release workflow) refuses to publish a degraded database.
    log.warn('osv.bulk_failed', { ecosystem, error: String(error) })
    ctx.fallbacks?.push({ source: 'osv', ecosystem, reason: 'bulk-download-failed' })
    yield* crawlEcosystemViaApi(ctx, ecosystem, log, { reason: 'bulk-download-failed' })
    return
  }

  let count = 0
  let invalid = 0
  // Central-directory filter: malware advisory payloads are skipped without
  // inflating them at all (they dominate the npm/PyPI archives).
  for (const { entry, data } of zipEntries(buffer, { filter: (name) => !name.startsWith('MAL-') })) {
    if (ctx.maxRecords && ctx.emitted >= ctx.maxRecords) return
    let raw
    try {
      raw = JSON.parse(data.toString('utf8'))
    } catch {
      invalid += 1
      continue
    }
    if (!raw || typeof raw !== 'object' || !raw.id) {
      invalid += 1
      continue
    }
    // MAL-* advisories enumerate every malicious version of every package
    // (226k+ npm entries); they are excluded from the compact offline DB, see
    // docs/vulnerability-data.md "Malware advisories".
    if (typeof raw.id === 'string' && raw.id.startsWith('MAL-')) continue
    count += 1
    ctx.emitted += 1
    yield raw
    if (count % 10_000 === 0) log.info('osv.archive_progress', { ecosystem, records: count, entry: entry.name })
  }
  log.info('osv.archive_done', { ecosystem, records: count, invalid, bytes: buffer.length })
}

/**
 * Async generator of raw OSV advisory documents.
 * @param {object} ctx crawl context (see run.mjs)
 */
export async function* crawl(ctx) {
  const log = ctx.log ?? childLogger('osv')
  configureHost('api.osv.dev', { maxConcurrent: 6, minIntervalMs: 0 })
  const mode = ctx.seed ? 'api' : ctx.options?.osvMode ?? 'bulk'
  const ecosystems = (ctx.ecosystems && ctx.ecosystems.length > 0 ? ctx.ecosystems : Object.keys(OSV_ARCHIVE_ECOSYSTEMS)).filter(
    (ecosystem) => OSV_ARCHIVE_ECOSYSTEMS[ecosystem],
  )
  log.info('osv.start', { mode, ecosystems, seed: Boolean(ctx.seed) })

  if (mode === 'api') {
    for (const ecosystem of ecosystems) {
      if (ctx.maxRecords && ctx.emitted >= ctx.maxRecords) return
      yield* crawlEcosystemViaApi(ctx, ecosystem, log, { reason: 'api-mode' })
    }
    return
  }

  for (const ecosystem of ecosystems) {
    if (ctx.maxRecords && ctx.emitted >= ctx.maxRecords) return
    yield* crawlArchive(ctx, ecosystem, log)
  }
}
