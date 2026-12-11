/** Small, locale-agnostic formatting helpers shared by the UI. */

export interface DurationParts {
  value: number
  unit: 'milliseconds' | 'seconds' | 'minutes'
}

/** Split a duration into a rounded value and a unit key (`units.*`). */
export function durationParts(ms: number): DurationParts {
  if (!Number.isFinite(ms) || ms <= 0) return { value: 0, unit: 'milliseconds' }
  if (ms < 1000) return { value: Math.round(ms), unit: 'milliseconds' }
  if (ms < 60_000) return { value: Math.round((ms / 1000) * 10) / 10, unit: 'seconds' }
  return { value: Math.round((ms / 60_000) * 10) / 10, unit: 'minutes' }
}

/** Turn an arbitrary project name into a safe, readable download filename stem. */
export function slugifyFilename(name: string): string {
  const slug = name
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^[-._]+|[-._]+$/g, '')
    .replace(/-{2,}/g, '-')
  return slug.length > 0 ? slug : 'pigbom'
}

/** Normalize a string for case-insensitive search comparisons. */
export function normalizeSearch(value: string): string {
  return value.trim().toLowerCase()
}

export function includesNormalized(haystack: string, normalizedNeedle: string): boolean {
  return normalizedNeedle.length === 0 || haystack.toLowerCase().includes(normalizedNeedle)
}

/** Last path segment of a POSIX-style archive path. */
export function basename(path: string): string {
  const trimmed = path.replace(/\/+$/, '')
  const index = trimmed.lastIndexOf('/')
  return index >= 0 ? trimmed.slice(index + 1) : trimmed
}

/** Directory part of a POSIX-style archive path, without a trailing slash. */
export function dirname(path: string): string {
  const trimmed = path.replace(/\/+$/, '')
  const index = trimmed.lastIndexOf('/')
  return index > 0 ? trimmed.slice(0, index) : ''
}

/** Truncate a string in the middle so version strings and hashes stay readable. */
export function truncateMiddle(value: string, maxLength: number): string {
  if (value.length <= maxLength || maxLength < 8) return value
  const head = Math.ceil((maxLength - 1) / 2)
  const tail = Math.floor((maxLength - 1) / 2)
  return `${value.slice(0, head)}…${value.slice(value.length - tail)}`
}

/** Byte size for display next to scan metadata. */
export function formatBytes(bytes: number, locale: string): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let value = bytes
  let unitIndex = 0
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024
    unitIndex += 1
  }
  const formatter = new Intl.NumberFormat(locale, {
    maximumFractionDigits: unitIndex === 0 ? 0 : 1,
  })
  const unit = units[unitIndex] ?? 'B'
  return `${formatter.format(value)} ${unit}`
}

/** Convert an ISO timestamp into the `datetime` attribute for <time>. */
export function isoDateTime(value: string | undefined): string | undefined {
  if (!value) return undefined
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString()
}

/** Locale-aware list joining ("npm, PyPI and Go"). */
export function formatList(values: readonly string[], locale: string, type: 'conjunction' | 'disjunction' = 'conjunction'): string {
  if (values.length === 0) return ''
  if (values.length === 1) return values[0] ?? ''
  try {
    return new Intl.ListFormat(locale, { style: 'long', type }).format(values)
  } catch {
    return values.join(', ')
  }
}

/* -------------------------------------------------------------------------- */
/* Export filenames (mirrors the exporter convention for an exact preview)     */
/* -------------------------------------------------------------------------- */

export type ExportFilenameFormat = 'cyclonedx-json' | 'spdx-json' | 'csv' | 'json'

const EXPORT_SUFFIX: Record<ExportFilenameFormat, string> = {
  'cyclonedx-json': 'cdx.json',
  'spdx-json': 'spdx.json',
  csv: 'csv',
  json: 'json',
}

function pad2(value: number): string {
  return String(value).padStart(2, '0')
}

/** Project slug matching the exporter, truncated to 60 characters. */
export function exportProjectSlug(name: string): string {
  const slug = name
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60)
    .replace(/-+$/g, '')
  return slug || 'project'
}

/** `pigbom-<slug>-<YYYYMMDD-HHmmss>.<suffix>` — matches the exporter output. */
export function exportFilenamePreview(name: string, format: ExportFilenameFormat, date: Date): string {
  const timestamp =
    `${date.getFullYear()}${pad2(date.getMonth() + 1)}${pad2(date.getDate())}` +
    `-${pad2(date.getHours())}${pad2(date.getMinutes())}${pad2(date.getSeconds())}`
  return `pigbom-${exportProjectSlug(name)}-${timestamp}.${EXPORT_SUFFIX[format]}`
}
