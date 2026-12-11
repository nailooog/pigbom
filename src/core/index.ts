/**
 * Pig BOM core engine — public API.
 *
 * The UI only needs three things from this module:
 *  - `CORE_VERSION` for provenance/footer information
 *  - `scanFiles(files, options)` -> `BomDocument`
 *  - `exportBom(doc, format, options)` -> `ExportResult`
 *
 * `ScanError` is re-exported so the UI can switch on `error.code` for
 * actionable upload errors (encrypted archive, corrupt zip, cancelled, ...).
 */

import type { ScanFiles } from '@/types'
import { CORE_VERSION } from './constants'
import { scanFiles as scanFilesImpl } from './scan'

export { CORE_VERSION }
export { exportBom } from './export'
export { ScanError, isScanError, toScanError, type ScanErrorCode } from './errors'
export { ecosystemLabel, ECOSYSTEM_INFO, REGISTRY_BASE_URLS } from './ecosystems'
export type {
  ExportBom,
  ExportFormat,
  ExportOptions,
  ExportResult,
  ScanFiles,
  ScanOptions,
  ScanPhase,
  ScanProgress,
} from '@/types'

/** Scan an upload into a `BomDocument`. Never blocks the UI thread on parsing. */
export const scanFiles: ScanFiles = scanFilesImpl
