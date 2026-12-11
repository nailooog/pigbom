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

/** Escape one RFC 4180 field. */
export function escapeCsvField(value: string): string {
  if (!/[",\r\n]/.test(value)) return value
  return `"${value.replace(/"/g, '""')}"`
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
