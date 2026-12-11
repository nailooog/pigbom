/**
 * Low-level JSON request helper with per-request timeout and bounded retries.
 *
 * Only the vulnerability database (`meta.json` and shard files) is ever fetched
 * with this helper: the engine never uploads or transmits BOM contents.
 */

/** Default per-request timeout used for database downloads. */
export const DEFAULT_REQUEST_TIMEOUT_MS = 15_000

/** Default number of *additional* attempts after the first failure. */
export const DEFAULT_RETRIES = 2

export interface JsonFetchResult {
  ok: boolean
  status: number
  data?: unknown
  /** Definitive 404: retrying will not help. */
  notFound?: boolean
  error?: Error
}

export interface JsonFetchOptions {
  signal?: AbortSignal
  timeoutMs?: number
  retries?: number
}

function abortError(): Error {
  if (typeof DOMException === 'function') {
    return new DOMException('The operation was aborted.', 'AbortError')
  }
  const error = new Error('The operation was aborted.')
  error.name = 'AbortError'
  return error
}

/** Throw a DOMException-compatible AbortError when the signal is aborted. */
export function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) throw abortError()
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

function isAbortError(error: unknown): boolean {
  return !!error && typeof error === 'object' && (error as { name?: string }).name === 'AbortError'
}

/**
 * Fetch a JSON document with `cache: 'no-cache'` (always revalidate), a
 * per-attempt timeout, and up to `retries` retries with linear backoff.
 *
 * Aborting through the external `signal` rejects with an `AbortError`.
 * Network/HTTP/parse failures resolve with `{ ok: false }` instead of
 * throwing so the caller can degrade gracefully.
 */
export async function fetchJson(url: string, options: JsonFetchOptions = {}): Promise<JsonFetchResult> {
  const timeoutMs = Math.max(1, options.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS)
  const retries = Math.max(0, options.retries ?? DEFAULT_RETRIES)
  const signal = options.signal

  for (let attempt = 0; attempt <= retries; attempt += 1) {
    throwIfAborted(signal)
    const controller = new AbortController()
    let timedOut = false
    const timer = setTimeout(() => {
      timedOut = true
      controller.abort()
    }, timeoutMs)
    const onAbort = (): void => controller.abort()
    signal?.addEventListener('abort', onAbort, { once: true })

    try {
      const response = await fetch(url, {
        cache: 'no-cache',
        signal: controller.signal,
        headers: { accept: 'application/json' },
      })
      if (response.status === 404) {
        return { ok: false, status: 404, notFound: true }
      }
      if (!response.ok) {
        throw new Error(`HTTP ${response.status} while fetching ${url}`)
      }
      const text = await response.text()
      const data: unknown = JSON.parse(text)
      return { ok: true, status: response.status, data }
    } catch (error) {
      if (signal?.aborted) throw abortError()
      if (isAbortError(error) && !timedOut) throw abortError()
      const failure = error instanceof Error ? error : new Error(String(error))
      if (attempt >= retries) return { ok: false, status: 0, error: failure }
      // Linear backoff with a little jitter to avoid thundering herds.
      const delay = 250 * (attempt + 1) + Math.floor(Math.random() * 100)
      await sleep(delay)
    } finally {
      clearTimeout(timer)
      signal?.removeEventListener('abort', onAbort)
    }
  }
  return { ok: false, status: 0, error: new Error('Unreachable') }
}
