// Placeholder contract implementation — replaced by the core engine owner.
import type { BomDocument } from '@/types'
import type { ExportBom, ExportOptions, ExportResult } from '@/types/api'

export const exportBom: ExportBom = (_doc: BomDocument, _format, _options?: ExportOptions): ExportResult => {
  throw new Error('Export engine is not ready yet')
}
