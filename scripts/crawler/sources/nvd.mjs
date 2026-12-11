/**
 * Source 2 — NVD CVE API 2.0 (https://nvd.nist.gov/developers/vulnerabilities).
 *
 * NVD is used strictly as an *enrichment* feed: it provides authoritative CVSS
 * metrics, descriptions and references for CVE ids that package-aware feeds
 * (OSV, RustSec, Go, PyPA, RubySec, PHP) already mapped to packages.  It never
 * creates `affected` entries of its own — a CVE without package data cannot
 * produce a package match.
 *
 * Incremental crawling uses a watermark stored in `.crawl-cache/`: each run
 * fetches `lastModStartDate = previous watermark` (or now - windowDays) until
 * now.  Requests are rate limited per NVD's guidance (5 requests / 30s without
 * an API key, 50 / 30s with one) and the optional `NVD_API_KEY` secret is read
 * from the environment.
 */

import { mkdir, readFile, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { CRAWL_CACHE_DIR } from '../lib/env.mjs'
import { childLogger } from '../lib/log.mjs'
import { configureHost, fetchJson } from '../lib/http.mjs'

export const id = 'nvd'
export const kind = 'enrichment'
export const info = {
  id: 'nvd',
  name: 'NVD CVE API 2.0',
  url: 'https://nvd.nist.gov/developers/vulnerabilities',
  license: 'Public domain (NIST)',
}

const API_BASE = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
const MAX_WINDOW_DAYS = 35
const RESULTS_PER_PAGE = 2000
const MAX_PAGES_DEFAULT = 3
const WATERMARK_FILE = path.join(CRAWL_CACHE_DIR, 'nvd-watermark.json')

function toNvdDate(date) {
  // NVD expects "YYYY-MM-DDTHH:MM:SS.sss+00:00".
  return `${date.toISOString().slice(0, 23)}+00:00`
}

async function readWatermark() {
  try {
    const raw = JSON.parse(await readFile(WATERMARK_FILE, 'utf8'))
    if (raw && typeof raw.lastModEndDate === 'string') {
      const time = Date.parse(raw.lastModEndDate)
      if (Number.isFinite(time)) return new Date(time)
    }
  } catch {
    /* no watermark yet */
  }
  return null
}

async function writeWatermark(date) {
  try {
    await mkdir(CRAWL_CACHE_DIR, { recursive: true })
    await writeFile(
      WATERMARK_FILE,
      JSON.stringify({ lastModEndDate: date.toISOString(), updatedAt: new Date().toISOString() }),
    )
  } catch {
    /* watermark is best effort */
  }
}

/** Extract the best CVSS metric from an NVD vulnerability object. */
function extractCvss(cve) {
  const metrics = cve.metrics ?? {}
  const candidates = [
    ...(metrics.cvssMetricV31 ?? []),
    ...(metrics.cvssMetricV30 ?? []),
    ...(metrics.cvssMetricV40 ?? []),
    ...(metrics.cvssMetricV2 ?? []),
  ]
  let best
  for (const metric of candidates) {
    const data = metric.cvssData ?? {}
    const score = Number(data.baseScore)
    if (!Number.isFinite(score)) continue
    const vector = typeof data.vectorString === 'string' ? data.vectorString : undefined
    const version = typeof data.version === 'string' ? data.version : undefined
    if (!best || score > best.score) best = { score, ...(vector ? { vector } : {}), ...(version ? { version } : {}) }
  }
  return best
}

function extractDescription(cve) {
  const descriptions = Array.isArray(cve.descriptions) ? cve.descriptions : []
  const english = descriptions.find((entry) => entry?.lang === 'en')
  return english?.value ?? descriptions[0]?.value
}

function extractCwes(cve) {
  const weaknesses = Array.isArray(cve.weaknesses) ? cve.weaknesses : []
  const result = new Set()
  for (const weakness of weaknesses) {
    for (const description of weakness?.description ?? []) {
      if (description?.lang && description.lang !== 'en') continue
      const value = typeof description?.value === 'string' ? description.value : ''
      const match = /^CWE-(\d+)$/i.exec(value.trim())
      if (match) result.add(`CWE-${match[1]}`)
    }
  }
  return [...result]
}

function extractReferences(cve) {
  const references = Array.isArray(cve.references) ? cve.references : []
  const result = []
  for (const reference of references) {
    if (typeof reference?.url !== 'string') continue
    result.push({ type: 'WEB', url: reference.url })
    if (result.length >= 10) break
  }
  return result
}

/** Convert one NVD CVE to the intermediate enrichment shape. */
export function convertNvdCve(cve) {
  if (!cve || typeof cve.id !== 'string') return null
  const status = String(cve.vulnStatus ?? '').toLowerCase()
  if (status === 'rejected' || status === 'withdrawn') return null
  const description = extractDescription(cve)
  if (!description) return null
  const cvss = extractCvss(cve)
  const summary = description.length > 300 ? `${description.slice(0, 297).trim()}...` : description
  return {
    id: cve.id,
    aliases: [],
    summary,
    details: description,
    ...(cvss ? { cvss } : {}),
    cwes: extractCwes(cve),
    references: extractReferences(cve),
    published: cve.published,
    modified: cve.lastModified,
    database_specific: { source: 'nvd' },
  }
}

/**
 * Async generator of NVD enrichment records.
 * @param {object} ctx crawl context
 */
export async function* crawl(ctx) {
  const log = ctx.log ?? childLogger('nvd')
  const apiKey = ctx.options?.nvdApiKey || process.env.NVD_API_KEY || ''
  const hasKey = Boolean(apiKey)
  configureHost('services.nvd.nist.gov', { maxConcurrent: 1, minIntervalMs: hasKey ? 650 : 6100 })

  const windowDays = Math.min(Math.max(Number(ctx.options?.nvdWindowDays ?? 14) || 14, 1), MAX_WINDOW_DAYS)
  const maxPages = Math.max(1, Number(ctx.options?.nvdMaxPages ?? MAX_PAGES_DEFAULT) || MAX_PAGES_DEFAULT)
  const now = new Date()
  const watermark = ctx.options?.nvdFull ? null : await readWatermark()
  const defaultStart = new Date(now.getTime() - windowDays * 24 * 60 * 60 * 1000)
  let start = watermark && watermark < now ? watermark : defaultStart
  // Never ask for more than the API's maximum window in one run.
  const maxStart = new Date(now.getTime() - MAX_WINDOW_DAYS * 24 * 60 * 60 * 1000)
  if (start < maxStart) start = maxStart

  log.info('nvd.start', {
    windowDays,
    start: start.toISOString(),
    end: now.toISOString(),
    maxPages,
    apiKey: hasKey ? 'configured' : 'absent',
  })

  let emitted = 0
  let totalResults = 0
  let pages = 0
  let completed = false
  try {
    for (let page = 0; page < maxPages; page += 1) {
      if (ctx.maxRecords && ctx.emitted >= ctx.maxRecords) break
      const params = new URLSearchParams({
        lastModStartDate: toNvdDate(start),
        lastModEndDate: toNvdDate(now),
        resultsPerPage: String(RESULTS_PER_PAGE),
        startIndex: String(page * RESULTS_PER_PAGE),
      })
      const url = `${API_BASE}?${params.toString()}`
      let response
      try {
        response = await fetchJson(url, {
          label: `nvd:page:${page}`,
          timeoutMs: 180_000,
          retries: 3,
          cacheMaxAgeMs: ctx.cacheMaxAgeMs,
          headers: hasKey ? { apiKey } : {},
          signal: ctx.signal,
        })
      } catch (error) {
        log.warn('nvd.page_failed', { page, error: String(error) })
        break
      }
      if (!response || !Array.isArray(response.vulnerabilities)) {
        log.warn('nvd.invalid_response', { page })
        break
      }
      totalResults = Number(response.totalResults ?? 0) || totalResults
      pages += 1
      for (const item of response.vulnerabilities) {
        if (ctx.maxRecords && ctx.emitted >= ctx.maxRecords) break
        const enrichment = convertNvdCve(item?.cve)
        if (!enrichment) continue
        emitted += 1
        ctx.emitted += 1
        yield enrichment
      }
      log.info('nvd.page_done', {
        page,
        pageSize: response.vulnerabilities.length,
        totalResults,
        records: emitted,
      })
      if ((page + 1) * RESULTS_PER_PAGE >= totalResults) {
        completed = true
        break
      }
    }
  } finally {
    if (completed && emitted > 0) await writeWatermark(now)
  }
  log.info('nvd.done', { records: emitted, pages, totalResults, completed })
}
