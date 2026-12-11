/**
 * HTTP client used by all crawler sources.
 *
 * Features:
 *  - `fetch` with the crawler User-Agent, per-attempt timeout and retries with
 *    exponential backoff (honours `Retry-After`),
 *  - per-host rate limiting / concurrency limits,
 *  - a raw-response disk cache under `.crawl-cache/` with conditional GETs
 *    (`If-None-Match` / `If-Modified-Since`) and an age-based fallback so daily
 *    CI runs can reuse the GitHub Actions cache while still picking up fresh
 *    data,
 *  - structured logging of every download.
 */

import { createHash } from 'node:crypto'
import { mkdir, readFile, rename, stat, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { CRAWL_CACHE_DIR, USER_AGENT } from './env.mjs'
import { log } from './log.mjs'

export const HTTP_CACHE_DIR = path.join(CRAWL_CACHE_DIR, 'http')

/* -------------------------------------------------------------------------- */
/* Rate limiting                                                              */
/* -------------------------------------------------------------------------- */

/** Per-host concurrency + minimum interval between request starts. */
export class HostLimiter {
  constructor({ minIntervalMs = 0, maxConcurrent = 1 } = {}) {
    this.minIntervalMs = Math.max(0, minIntervalMs)
    this.maxConcurrent = Math.max(1, maxConcurrent)
    this.active = 0
    this.lastStart = 0
    this.queue = []
  }

  async _acquire() {
    if (this.queue.length > 0 || this.active >= this.maxConcurrent) {
      await new Promise((resolve) => this.queue.push(resolve))
    }
    this.active += 1
    const wait = Math.max(0, this.lastStart + this.minIntervalMs - Date.now())
    if (wait > 0) await new Promise((resolve) => setTimeout(resolve, wait))
    this.lastStart = Date.now()
  }

  _release() {
    this.active = Math.max(0, this.active - 1)
    const next = this.queue.shift()
    if (next) next()
  }

  async run(fn) {
    await this._acquire()
    try {
      return await fn()
    } finally {
      this._release()
    }
  }
}

const hostLimiters = new Map()

/** Configure the limiter for a host (called by sources at startup). */
export function configureHost(host, options) {
  hostLimiters.set(host, new HostLimiter(options))
}

function limiterFor(url) {
  let host = 'default'
  try {
    host = new URL(url).host
  } catch {
    /* relative URL: use the default limiter */
  }
  let limiter = hostLimiters.get(host)
  if (!limiter) {
    limiter = new HostLimiter({ maxConcurrent: 4, minIntervalMs: 0 })
    hostLimiters.set(host, limiter)
  }
  return limiter
}

/** Run `fn` under the rate limit of the URL's host. */
export async function withHostLimit(url, fn) {
  return limiterFor(url).run(fn)
}

/* -------------------------------------------------------------------------- */
/* Disk cache                                                                 */
/* -------------------------------------------------------------------------- */

function cacheKey(url) {
  return createHash('sha256').update(url).digest('hex')
}

function cachePaths(url) {
  const key = cacheKey(url)
  return {
    body: path.join(HTTP_CACHE_DIR, `${key}.bin`),
    meta: path.join(HTTP_CACHE_DIR, `${key}.json`),
  }
}

async function readCacheEntry(url) {
  const paths = cachePaths(url)
  try {
    const meta = JSON.parse(await readFile(paths.meta, 'utf8'))
    const body = await readFile(paths.body)
    return { meta, body, paths }
  } catch {
    return null
  }
}

async function writeCacheEntry(url, { status, headers, body }) {
  const paths = cachePaths(url)
  try {
    await mkdir(HTTP_CACHE_DIR, { recursive: true })
    const meta = {
      url,
      fetchedAt: new Date().toISOString(),
      status,
      etag: headers.get('etag') ?? null,
      lastModified: headers.get('last-modified') ?? null,
      contentType: headers.get('content-type') ?? null,
      bytes: body.length,
    }
    const tmpBody = `${paths.body}.tmp`
    const tmpMeta = `${paths.meta}.tmp`
    await writeFile(tmpBody, body)
    await writeFile(tmpMeta, JSON.stringify(meta))
    await rename(tmpBody, paths.body)
    await rename(tmpMeta, paths.meta)
  } catch (error) {
    log.warn('http.cache_write_failed', { url, error: String(error) })
  }
}

/* -------------------------------------------------------------------------- */
/* Download                                                                   */
/* -------------------------------------------------------------------------- */

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

function parseRetryAfter(value) {
  if (!value) return undefined
  const seconds = Number(value)
  if (Number.isFinite(seconds)) return seconds * 1000
  const date = Date.parse(value)
  if (Number.isFinite(date)) return Math.max(0, date - Date.now())
  return undefined
}

/**
 * Perform one HTTP GET with a timeout.
 * @returns {{status:number, headers:Headers, body:Buffer}}
 */
async function fetchOnce(url, { headers = {}, timeoutMs = 60_000, signal, method = 'GET', body } = {}) {
  const controller = new AbortController()
  let timedOut = false
  const timer = setTimeout(() => {
    timedOut = true
    controller.abort()
  }, timeoutMs)
  const onAbort = () => controller.abort()
  if (signal) {
    if (signal.aborted) controller.abort()
    else signal.addEventListener('abort', onAbort, { once: true })
  }
  try {
    const response = await fetch(url, {
      method,
      body,
      headers: {
        'user-agent': USER_AGENT,
        accept: '*/*',
        ...headers,
      },
      redirect: 'follow',
      signal: controller.signal,
    })
    const responseBody = response.status === 304 ? Buffer.alloc(0) : Buffer.from(await response.arrayBuffer())
    return { status: response.status, headers: response.headers, body: responseBody }
  } catch (error) {
    if (timedOut) throw new Error(`timeout after ${timeoutMs}ms fetching ${url}`)
    throw error
  } finally {
    clearTimeout(timer)
    if (signal) signal.removeEventListener('abort', onAbort)
  }
}

/**
 * Download a URL as a Buffer, using the disk cache.
 *
 * @param {string} url
 * @param {object} [options]
 * @param {string} [options.label]   log label
 * @param {number} [options.timeoutMs]
 * @param {number} [options.retries] additional attempts after the first
 * @param {number} [options.cacheMaxAgeMs] reuse cached body without revalidation
 * @param {boolean} [options.useCache] set false to bypass the disk cache
 * @param {boolean} [options.allowNotFound] return null on 404 instead of throwing
 * @param {Record<string,string>} [options.headers]
 * @param {AbortSignal} [options.signal]
 * @returns {Promise<Buffer|null>}
 */
export async function fetchBuffer(url, options = {}) {
  const {
    label = url,
    timeoutMs = 120_000,
    retries = 4,
    cacheMaxAgeMs = 0,
    useCache = true,
    allowNotFound = false,
    headers = {},
    signal,
  } = options

  const cached = useCache ? await readCacheEntry(url) : null
  if (cached && cacheMaxAgeMs > 0) {
    const age = Date.now() - Date.parse(cached.meta.fetchedAt)
    if (Number.isFinite(age) && age >= 0 && age < cacheMaxAgeMs) {
      log.info('http.cache_hit', { url: label, bytes: cached.body.length, ageMs: Math.round(age) })
      return cached.body
    }
  }

  const conditionalHeaders = { ...headers }
  if (cached?.meta?.etag) conditionalHeaders['if-none-match'] = cached.meta.etag
  if (cached?.meta?.lastModified) conditionalHeaders['if-modified-since'] = cached.meta.lastModified

  let lastError
  const started = Date.now()
  for (let attempt = 0; attempt <= retries; attempt += 1) {
    try {
      const response = await withHostLimit(url, () =>
        fetchOnce(url, { headers: conditionalHeaders, timeoutMs, signal }),
      )
      if (response.status === 304 && cached) {
        log.info('http.not_modified', { url: label, bytes: cached.body.length })
        cached.meta.fetchedAt = new Date().toISOString()
        // Refresh fetch time without rewriting the body.
        writeCacheEntry(url, {
          status: 200,
          headers: new Headers({
            etag: cached.meta.etag ?? '',
            'last-modified': cached.meta.lastModified ?? '',
            'content-type': cached.meta.contentType ?? '',
          }),
          body: cached.body,
        }).catch(() => {})
        return cached.body
      }
      if (response.status === 404 && allowNotFound) return null
      if (response.status >= 200 && response.status < 300) {
        if (useCache) await writeCacheEntry(url, response)
        log.info('http.download', {
          url: label,
          bytes: response.body.length,
          durationMs: Date.now() - started,
          cached: false,
        })
        return response.body
      }
      if (response.status === 404) throw new Error(`HTTP 404 fetching ${url}`)
      const retryable = response.status === 429 || response.status >= 500
      const error = new Error(`HTTP ${response.status} fetching ${url}`)
      if (!retryable || attempt >= retries) throw error
      const retryAfter = parseRetryAfter(response.headers.get('retry-after'))
      const delay = retryAfter ?? Math.min(30_000, 1000 * 2 ** attempt)
      log.warn('http.retry', { url: label, status: response.status, attempt: attempt + 1, delayMs: delay })
      await sleep(delay)
    } catch (error) {
      lastError = error
      if (signal?.aborted) throw error
      if (attempt >= retries) break
      const delay = Math.min(30_000, 750 * 2 ** attempt)
      log.warn('http.retry', { url: label, error: String(error), attempt: attempt + 1, delayMs: delay })
      await sleep(delay)
    }
  }
  throw lastError ?? new Error(`failed to fetch ${url}`)
}

/**
 * Download and parse JSON with the same retry/caching behaviour as
 * {@link fetchBuffer}.
 */
export async function fetchJson(url, options = {}) {
  const buffer = await fetchBuffer(url, options)
  if (!buffer) return null
  try {
    return JSON.parse(buffer.toString('utf8'))
  } catch (error) {
    throw new Error(`invalid JSON from ${url}: ${String(error)}`)
  }
}

/** Read a local cache file's size (debug helper). */
export async function cacheFileSize(filePath) {
  try {
    return (await stat(filePath)).size
  } catch {
    return 0
  }
}

/**
 * POST a JSON body and return the parsed JSON response (same retry/cache rules
 * as {@link fetchJson}).
 */
export async function postJson(url, body, options = {}) {
  const {
    label = url,
    timeoutMs = 120_000,
    retries = 3,
    headers = {},
    signal,
  } = options
  let lastError
  for (let attempt = 0; attempt <= retries; attempt += 1) {
    try {
      const response = await withHostLimit(url, () =>
        fetchOnce(url, {
          headers: { ...headers, 'content-type': 'application/json' },
          timeoutMs,
          signal,
          method: 'POST',
          body: JSON.stringify(body),
        }),
      )
      if (response.status >= 200 && response.status < 300) {
        return JSON.parse(response.body.toString('utf8'))
      }
      if (response.status !== 429 && response.status < 500) {
        throw new Error(`HTTP ${response.status} posting to ${url}`)
      }
      throw new Error(`HTTP ${response.status} posting to ${url}`)
    } catch (error) {
      lastError = error
      if (signal?.aborted) throw error
      if (attempt >= retries) break
      const delay = Math.min(30_000, 750 * 2 ** attempt)
      log.warn('http.retry', { url: label, error: String(error), attempt: attempt + 1, delayMs: delay })
      await sleep(delay)
    }
  }
  throw lastError ?? new Error(`failed to post ${url}`)
}
