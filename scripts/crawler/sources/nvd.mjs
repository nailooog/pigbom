/**
 * Source 2 — NVD CVE API 2.0 (https://nvd.nist.gov/developers/vulnerabilities).
 *
 * NVD is used strictly as an *enrichment* feed: it provides authoritative CVSS
 * metrics, descriptions and references for CVE ids that package-aware feeds
 * (OSV, RustSec, Go, PyPA, RubySec, PHP) already mapped to packages.  It never
 * creates `affected` entries of its own — a CVE without package data cannot
 * produce a package match.
 *
 * Incremental crawling uses a watermark stored in `.crawl-cache/`:
 *
 *  1. the run window is `[previous watermark, now]` (or `now - windowDays` on a
 *     first/full run), capped to NVD's 120-day maximum range,
 *  2. the window is split into sub-intervals when it contains more CVEs than a
 *     single interval can page through (`maxPages * 2000`), so pagination can
 *     always complete instead of silently truncating at page 3,
 *  3. the watermark advances to the end of the last *fully processed*
 *     sub-interval — even when a run is stopped early by the time budget or a
 *     transient NVD error, the next run resumes from there.
 *
 * Requests are rate limited per NVD's guidance (5 requests / 30 s without an
 * API key, 50 / 30 s with one) and the optional `NVD_API_KEY` secret is read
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

const DAY_MS = 24 * 60 * 60 * 1000
const API_BASE = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
const MAX_WINDOW_DAYS = 35
export const RESULTS_PER_PAGE = 2000
export const DEFAULT_WINDOW_DAYS = 7
export const DEFAULT_MAX_PAGES_PER_INTERVAL = 5
export const DEFAULT_TIME_BUDGET_MS = 15 * 60 * 1000
const MAX_SPLIT_DEPTH = 6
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

async function writeWatermark(date, meta = {}) {
  try {
    await mkdir(CRAWL_CACHE_DIR, { recursive: true })
    await writeFile(
      WATERMARK_FILE,
      JSON.stringify({ lastModEndDate: date.toISOString(), updatedAt: new Date().toISOString(), ...meta }),
    )
  } catch {
    /* watermark is best effort */
  }
}

/* -------------------------------------------------------------------------- */
/* Pagination planning (pure, unit-testable)                                  */
/* -------------------------------------------------------------------------- */

/** Number of 2000-CVE pages needed for `totalResults`. */
export function computePageCount(totalResults, resultsPerPage = RESULTS_PER_PAGE) {
  const total = Math.max(0, Number(totalResults) || 0)
  const perPage = Math.max(1, Number(resultsPerPage) || RESULTS_PER_PAGE)
  return Math.ceil(total / perPage)
}

/** Split a time interval in half; returns null when it cannot be split. */
export function splitInterval(startMs, endMs) {
  const start = Number(startMs)
  const end = Number(endMs)
  if (!Number.isFinite(start) || !Number.isFinite(end) || end - start < 2 * 60 * 1000) return null
  const mid = start + Math.floor((end - start) / 2)
  if (mid <= start || mid >= end) return null
  return { left: { startMs: start, endMs: mid }, right: { startMs: mid, endMs: end } }
}

/**
 * Build the interval plan for a window given how many CVEs it contains.
 *
 * - a leaf interval has at most `maxPages` pages, so pagination always finishes,
 * - oversized intervals are split recursively (bounded by `maxDepth`),
 * - a leaf that still exceeds the budget at max depth is reported as
 *   `complete: false` and the caller refuses to advance the watermark past it.
 *
 * @returns {{kind:'leaf', startMs:number, endMs:number, totalResults:number, pages:number, pagesFetched:number, complete:boolean}
 *          | {kind:'split', startMs:number, endMs:number, totalResults:number, children:Array}}
 */
export function planInterval({
  startMs,
  endMs,
  totalResults,
  resultsPerPage = RESULTS_PER_PAGE,
  maxPages = DEFAULT_MAX_PAGES_PER_INTERVAL,
  depth = 0,
  maxDepth = MAX_SPLIT_DEPTH,
}) {
  const pages = computePageCount(totalResults, resultsPerPage)
  if (pages <= maxPages || depth >= maxDepth) {
    return {
      kind: 'leaf',
      startMs,
      endMs,
      totalResults,
      pages,
      pagesFetched: Math.min(pages, maxPages),
      complete: pages <= maxPages,
    }
  }
  const halves = splitInterval(startMs, endMs)
  if (!halves) {
    return {
      kind: 'leaf',
      startMs,
      endMs,
      totalResults,
      pages,
      pagesFetched: maxPages,
      complete: false,
    }
  }
  // We cannot know how the CVE count splits between the two halves; plan each
  // half conservatively by rerunning the planner when it is probed.
  return {
    kind: 'split',
    startMs,
    endMs,
    totalResults,
    children: [
      planInterval({
        startMs: halves.left.startMs,
        endMs: halves.left.endMs,
        totalResults: Math.ceil(totalResults / 2),
        resultsPerPage,
        maxPages,
        depth: depth + 1,
        maxDepth,
      }),
      planInterval({
        startMs: halves.right.startMs,
        endMs: halves.right.endMs,
        totalResults: Math.ceil(totalResults / 2),
        resultsPerPage,
        maxPages,
        depth: depth + 1,
        maxDepth,
      }),
    ],
  }
}

/** Flatten a plan into its leaf intervals. */
export function planLeaves(plan, leaves = []) {
  if (!plan) return leaves
  if (plan.kind === 'leaf') {
    leaves.push(plan)
  } else {
    for (const child of plan.children) planLeaves(child, leaves)
  }
  return leaves
}

/* -------------------------------------------------------------------------- */
/* NVD conversion                                                             */
/* -------------------------------------------------------------------------- */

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

/* -------------------------------------------------------------------------- */
/* Crawl                                                                      */
/* -------------------------------------------------------------------------- */

/**
 * Async generator of NVD enrichment records.
 * @param {object} ctx crawl context
 */
export async function* crawl(ctx) {
  const log = ctx.log ?? childLogger('nvd')
  const apiKey = ctx.options?.nvdApiKey || process.env.NVD_API_KEY || ''
  const hasKey = Boolean(apiKey)
  configureHost('services.nvd.nist.gov', { maxConcurrent: 1, minIntervalMs: hasKey ? 650 : 6100 })

  const windowDays = Math.min(
    Math.max(Number(ctx.options?.nvdWindowDays ?? DEFAULT_WINDOW_DAYS) || DEFAULT_WINDOW_DAYS, 1),
    MAX_WINDOW_DAYS,
  )
  const maxPagesPerInterval = Math.max(
    1,
    Number(ctx.options?.nvdMaxPages ?? DEFAULT_MAX_PAGES_PER_INTERVAL) || DEFAULT_MAX_PAGES_PER_INTERVAL,
  )
  const timeBudgetMs = Math.max(
    30_000,
    Number(ctx.options?.nvdTimeBudgetMs ?? DEFAULT_TIME_BUDGET_MS) || DEFAULT_TIME_BUDGET_MS,
  )
  const now = new Date()
  const endMs = now.getTime()
  const watermark = ctx.options?.nvdFull ? null : await readWatermark()
  let startMs = watermark && watermark.getTime() < endMs ? watermark.getTime() : endMs - windowDays * DAY_MS
  const minStartMs = endMs - MAX_WINDOW_DAYS * DAY_MS
  if (startMs < minStartMs) startMs = minStartMs
  const deadline = Date.now() + timeBudgetMs

  log.info('nvd.start', {
    windowDays,
    start: new Date(startMs).toISOString(),
    end: now.toISOString(),
    maxPagesPerInterval,
    timeBudgetMs,
    apiKey: hasKey ? 'configured' : 'absent',
  })

  let emitted = 0
  let requests = 0
  let pagesFetched = 0
  let intervalsProcessed = 0
  let lastCompleteBoundary = null
  let totalResultsSeen = 0
  let stoppedEarly = null

  const requestPage = async (startDate, endDate, startIndex, resultsPerPage) => {
    if (Date.now() > deadline) {
      stoppedEarly = 'time-budget'
      return null
    }
    const params = new URLSearchParams({
      lastModStartDate: toNvdDate(startDate),
      lastModEndDate: toNvdDate(endDate),
      resultsPerPage: String(resultsPerPage),
      startIndex: String(startIndex),
    })
    requests += 1
    try {
      const response = await fetchJson(`${API_BASE}?${params.toString()}`, {
        label: `nvd:${startDate.toISOString().slice(0, 10)}:${startIndex}`,
        timeoutMs: 180_000,
        retries: 3,
        cacheMaxAgeMs: ctx.cacheMaxAgeMs,
        headers: hasKey ? { apiKey } : {},
        signal: ctx.signal,
      })
      if (!response || !Array.isArray(response.vulnerabilities)) return null
      return response
    } catch (error) {
      log.warn('nvd.page_failed', { startIndex, error: String(error) })
      return null
    }
  }

  /**
   * Process one interval. Returns true when every CVE in it was consumed.
   * Emits records as a generator so the caller can abort via ctx.maxRecords.
   */
  async function* processInterval(startDate, endDate, depth) {
    if (ctx.maxRecords && ctx.emitted >= ctx.maxRecords) {
      stoppedEarly = stoppedEarly ?? 'max-records'
      return false
    }
    // Probe the interval size with a single-result request (cheap compared to
    // silently truncating a 16k-CVE window at 6k).
    const probe = await requestPage(startDate, endDate, 0, 1)
    if (!probe) return false
    const totalResults = Number(probe.totalResults ?? 0) || 0
    totalResultsSeen += totalResults
    const plan = planInterval({
      startMs: startDate.getTime(),
      endMs: endDate.getTime(),
      totalResults,
      resultsPerPage: RESULTS_PER_PAGE,
      maxPages: maxPagesPerInterval,
      depth: 0,
      maxDepth: MAX_SPLIT_DEPTH,
    })
    if (plan.kind === 'split') {
      log.info('nvd.interval_split', {
        start: startDate.toISOString(),
        end: endDate.toISOString(),
        totalResults,
        pages: computePageCount(totalResults),
        depth,
      })
      const leftComplete = yield* processInterval(new Date(plan.children[0].startMs), new Date(plan.children[0].endMs), depth + 1)
      if (!leftComplete) return false
      const rightComplete = yield* processInterval(new Date(plan.children[1].startMs), new Date(plan.children[1].endMs), depth + 1)
      return rightComplete
    }
    if (!plan.complete) {
      // Even at maximum split depth this interval exceeds the page budget.
      log.warn('nvd.interval_over_budget', {
        start: startDate.toISOString(),
        end: endDate.toISOString(),
        totalResults,
        pages: plan.pages,
        maxPages: maxPagesPerInterval,
      })
    }
    const pagesToFetch = plan.pagesFetched
    for (let page = 0; page < pagesToFetch; page += 1) {
      if (ctx.maxRecords && ctx.emitted >= ctx.maxRecords) {
        stoppedEarly = stoppedEarly ?? 'max-records'
        return false
      }
      const response = await requestPage(startDate, endDate, page * RESULTS_PER_PAGE, RESULTS_PER_PAGE)
      if (!response) return false
      pagesFetched += 1
      const items = response.vulnerabilities
      for (const item of items) {
        if (ctx.maxRecords && ctx.emitted >= ctx.maxRecords) {
          stoppedEarly = stoppedEarly ?? 'max-records'
          return false
        }
        const enrichment = convertNvdCve(item?.cve)
        if (!enrichment) continue
        emitted += 1
        ctx.emitted += 1
        yield enrichment
      }
      log.info('nvd.page_done', {
        page,
        intervalStart: startDate.toISOString().slice(0, 10),
        pageSize: items.length,
        totalResults,
        records: emitted,
      })
    }
    if (!plan.complete) return false
    intervalsProcessed += 1
    lastCompleteBoundary = endDate
    log.info('nvd.interval_done', {
      start: startDate.toISOString(),
      end: endDate.toISOString(),
      totalResults,
      pages: pagesFetched,
    })
    return true
  }

  try {
    yield* processInterval(new Date(startMs), new Date(endMs), 0)
  } finally {
    const completed = lastCompleteBoundary !== null && lastCompleteBoundary.getTime() >= endMs
    if (lastCompleteBoundary && (!watermark || lastCompleteBoundary > watermark)) {
      await writeWatermark(lastCompleteBoundary, {
        records: emitted,
        requests,
        pagesFetched,
        completed,
        startedFrom: new Date(startMs).toISOString(),
      })
    }
    log.info('nvd.done', {
      records: emitted,
      requests,
      pagesFetched,
      intervalsProcessed,
      totalResultsSeen,
      completed,
      stoppedEarly,
      watermark: lastCompleteBoundary ? lastCompleteBoundary.toISOString() : null,
    })
  }
}
