/**
 * RFC 4180 CSV exporter.
 *
 * Columns: name,version,ecosystem,namespace,scope,direct,dev,licenses,purl,manifest,source_file
 */

import type { BomComponent, BomDocument } from '@/types'
import type { ExportOptions } from '@/types/api'
import { createExportView } from './filter'

export const CSV_COLUMNS = [
  'name',
  'version',
  'ecosystem',
  'namespace',
  'scope',
  'direct',
  'dev',
  'licenses',
  'purl',
  'manifest',
  'source_file',
] as const

/**
 * Neutralise spreadsheet formula injection (CSV injection).
 *
 * Cells beginning with `=`, `+`, `-`, tab or carriage return are interpreted as
 * formulas by spreadsheet applications, so they are prefixed with a single
 * quote. A leading `@` is neutralised too, except for npm-scope-like values
 * (`@scope/package`) where it is plain data and prefixing would corrupt the
 * package name.
 */
export function defensiveCsvCell(value: string): string {
  if (!value) return value
  const first = value.charCodeAt(0)
  const dangerous = first === 0x3d || first === 0x2b || first === 0x2d || first === 0x09 || first === 0x0d
  // A leading `@` is only dangerous when it can form an Excel implicit-intersection
  // formula (e.g. `@SUM(...)`). npm scopes (`@scope`, `@scope/pkg`) are plain data.
  const atRisk = first === 0x40 && !/^@[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)?$/.test(value)
  return dangerous || atRisk ? `'${value}` : value
}

/** Escape one RFC 4180 field. */
export function escapeCsvField(value: string): string {
  const safe = defensiveCsvCell(value)
  if (!/[",\r\n]/.test(safe)) return safe
  return `"${safe.replace(/"/g, '""')}"`
}

function licenseText(component: BomComponent): string {
  return component.licenses
    .map((license) => license.id ?? license.name ?? license.url ?? '')
    .filter(Boolean)
    .join('; ')
}

function rowFor(component: BomComponent): string[] {
  return [
    component.name,
    component.version,
    component.type,
    component.namespace ?? '',
    component.scope,
    component.direct ? 'true' : 'false',
    component.dev ? 'true' : 'false',
    licenseText(component),
    component.purl,
    component.source.manifest,
    component.source.path ?? '',
  ]
}

export interface CsvOutput {
  content: string
  componentCount: number
}

/** Render RFC 4180 CSV applying the exporter options. */
export function toCsv(document: BomDocument, options: ExportOptions = {}): CsvOutput {
  const view = createExportView(document, options)
  const lines = [CSV_COLUMNS.join(',')]
  for (const component of view.components) {
    lines.push(rowFor(component).map(escapeCsvField).join(','))
  }
  return {
    content: `${lines.join('\r\n')}\r\n`,
    componentCount: view.components.length,
  }
}
