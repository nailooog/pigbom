/**
 * Export filename generation: `pigbom-<slug-project>-<YYYYMMDD-HHmmss>.<ext>`.
 */

import type { ExportFormat } from '@/types/api'

const FORMAT_SUFFIX: Record<ExportFormat, string> = {
  'cyclonedx-json': 'cdx.json',
  'spdx-json': 'spdx.json',
  csv: 'csv',
  json: 'json',
}

const FORMAT_MIME: Record<ExportFormat, string> = {
  'cyclonedx-json': 'application/json',
  'spdx-json': 'application/json',
  csv: 'text/csv;charset=utf-8',
  json: 'application/json',
}

function pad(value: number, length = 2): string {
  return String(value).padStart(length, '0')
}

/** Convert a project name into a URL/filename-safe slug. */
export function slugifyProjectName(name: string): string {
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

/** Local timestamp component: `YYYYMMDD-HHmmss`. */
export function timestampFor(date: Date): string {
  return (
    `${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}` +
    `-${pad(date.getHours())}${pad(date.getMinutes())}${pad(date.getSeconds())}`
  )
}

export function exportFilename(projectName: string, format: ExportFormat, date = new Date()): string {
  return `pigbom-${slugifyProjectName(projectName)}-${timestampFor(date)}.${FORMAT_SUFFIX[format]}`
}

export function exportMime(format: ExportFormat): string {
  return FORMAT_MIME[format]
}
