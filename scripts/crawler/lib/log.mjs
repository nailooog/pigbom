/**
 * Structured JSON-lines logger for the crawler.
 *
 * Every line printed to stdout is a complete JSON object so GitHub Actions and
 * local tooling can parse progress deterministically.  Secrets are never
 * logged; callers must not pass API keys as fields.
 */

const LEVELS = { debug: 10, info: 20, warn: 30, error: 40, silent: 100 }

let threshold = LEVELS.info

export function setLogLevel(level) {
  const normalized = String(level || 'info').toLowerCase()
  threshold = LEVELS[normalized] ?? LEVELS.info
}

function write(level, event, fields) {
  if ((LEVELS[level] ?? LEVELS.info) < threshold) return
  const entry = { ts: new Date().toISOString(), level, event }
  if (fields && typeof fields === 'object') {
    for (const [key, value] of Object.entries(fields)) {
      // Never leak credentials even if a caller passes them by mistake.
      if (/key|token|secret|password|authorization/i.test(key)) continue
      entry[key] = value
    }
  }
  const line = JSON.stringify(entry)
  if (level === 'error') process.stderr.write(`${line}\n`)
  else process.stdout.write(`${line}\n`)
}

export const log = {
  debug: (event, fields) => write('debug', event, fields),
  info: (event, fields) => write('info', event, fields),
  warn: (event, fields) => write('warn', event, fields),
  error: (event, fields) => write('error', event, fields),
}

export function childLogger(scope) {
  return {
    debug: (event, fields) => log.debug(`${scope}.${event}`, fields),
    info: (event, fields) => log.info(`${scope}.${event}`, fields),
    warn: (event, fields) => log.warn(`${scope}.${event}`, fields),
    error: (event, fields) => log.error(`${scope}.${event}`, fields),
  }
}

/** Format a duration in ms for human-readable stat lines. */
export function formatDuration(ms) {
  if (ms < 1000) return `${Math.round(ms)}ms`
  if (ms < 60_000) return `${(ms / 1000).toFixed(2)}s`
  return `${(ms / 60_000).toFixed(2)}m`
}

/** Format a byte count. */
export function formatBytes(bytes) {
  const value = Number(bytes) || 0
  if (value < 1024) return `${value}B`
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)}KiB`
  if (value < 1024 * 1024 * 1024) return `${(value / 1024 / 1024).toFixed(1)}MiB`
  return `${(value / 1024 / 1024 / 1024).toFixed(2)}GiB`
}
