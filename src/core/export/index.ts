/**
 * Public exporter: `exportBom(doc, format, options)`.
 *
 * Pure functions only — no DOM, no I/O — so exporters run in tests, workers and
 * the UI alike. Filtering (dev components, project-name override) happens once
 * inside each format implementation through `createExportView`.
 */

import type { BomDocument } from '@/types'
import type { ExportBom, ExportFormat } from '@/types/api'
import { createExportView } from './filter'
import { exportFilename, exportMime } from './filename'
import { toCycloneDx } from './cyclonedx'
import { toCsv } from './csv'
import { toNativeJson } from './json'
import { toSpdxJson } from './spdx'

export { CSV_COLUMNS, escapeCsvField } from './csv'
export { createExportView, type ExportView } from './filter'
export { exportFilename, exportMime, slugifyProjectName, timestampFor } from './filename'
export { buildCycloneDx } from './cyclonedx'
export { buildSpdx } from './spdx'
export { toCycloneDx, type CycloneDxOutput } from './cyclonedx'
export { toSpdxJson, type SpdxOutput } from './spdx'
export { toCsv, type CsvOutput } from './csv'
export { toNativeJson, type NativeJsonOutput } from './json'

const SUPPORTED_FORMATS: ReadonlySet<ExportFormat> = new Set([
  'cyclonedx-json',
  'spdx-json',
  'csv',
  'json',
])

/** Implementation of the frozen `ExportBom` contract. */
export const exportBom: ExportBom = (doc: BomDocument, format, options = {}) => {
  if (!SUPPORTED_FORMATS.has(format)) {
    throw new Error(`unsupported export format "${String(format)}"`)
  }
  const projectName = options.projectName?.trim() || createExportView(doc, options).document.project.name
  const output =
    format === 'cyclonedx-json'
      ? toCycloneDx(doc, options)
      : format === 'spdx-json'
        ? toSpdxJson(doc, options)
        : format === 'csv'
          ? toCsv(doc, options)
          : toNativeJson(doc, options)
  return {
    format,
    filename: exportFilename(projectName, format),
    mime: exportMime(format),
    content: output.content,
    componentCount: output.componentCount,
  }
}
