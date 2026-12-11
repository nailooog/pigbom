/**
 * Native Pig BOM JSON exporter (`BomDocument` round-trips through this format).
 */

import type { BomDocument } from '@/types'
import type { ExportOptions } from '@/types/api'
import { createExportView } from './filter'

export interface NativeJsonOutput {
  content: string
  componentCount: number
}

/** Serialize the native `BomDocument` applying the exporter options. */
export function toNativeJson(document: BomDocument, options: ExportOptions = {}): NativeJsonOutput {
  const view = createExportView(document, options)
  const pretty = options.pretty !== false
  return {
    content: pretty ? JSON.stringify(view.document, null, 2) : JSON.stringify(view.document),
    componentCount: view.components.length,
  }
}
