/**
 * Function contracts for the two heavy engines. The types in this file are
 * frozen; implementations are provided by `src/core` (scanning / export) and
 * `src/vuln` (security matching).
 */

import type { BomDocument } from './bom'
import type { BomComponent } from './bom'
import type { VulnQueryOptions, VulnQueryResult } from './vuln'

/* -------------------------------------------------------------------------- */
/* Scanning                                                                    */
/* -------------------------------------------------------------------------- */

export type ScanPhase = 'reading' | 'extracting' | 'parsing' | 'resolving' | 'building' | 'done'

export interface ScanProgress {
  phase: ScanPhase
  /** Archive-relative path of the file currently being processed. */
  file?: string
  filesRead: number
  bytesRead: number
  /** Manifests recognized so far. */
  manifests: number
  /** Components discovered so far (may still grow). */
  components: number
  /** 0..1 when a deterministic total is available. */
  pct?: number
}

export interface ScanOptions {
  /** Hard cap on files extracted from archives. Defaults to 120_000. */
  maxFiles?: number
  /** Hard cap on uncompressed bytes. Defaults to 1.5 GiB. */
  maxBytes?: number
  /** Include dev dependencies in the generated document. Defaults to true. */
  includeDev?: boolean
  /** Also scan installed package trees (node_modules, site-packages, vendor). Defaults to true. */
  scanInstalledTrees?: boolean
  /** Maximum number of components; scanning stops gracefully when exceeded. Defaults to 50_000. */
  maxComponents?: number
  /** Called frequently. Must stay cheap. */
  onProgress?: (progress: ScanProgress) => void
  signal?: AbortSignal
}

/**
 * Scan the user-provided files.
 *
 * Each `File` may be an archive (`.zip`, `.tar`, `.tar.gz`/`.tgz`, `.tar.bz2`)
 * or a plain manifest/source file. Directory uploads supply `webkitRelativePath`
 * and are scanned in place. Parsing runs off the main thread in Web Workers.
 */
export type ScanFiles = (files: File[], options?: ScanOptions) => Promise<BomDocument>

/* -------------------------------------------------------------------------- */
/* Vulnerability lookup                                                        */
/* -------------------------------------------------------------------------- */

/**
 * Match BOM components against the offline vulnerability database.
 *
 * Implemented in `src/vuln/index.ts`. Network access is limited to shard
 * downloads from the configured `dataUrl`; matching itself is local.
 */
export type QueryVulnerabilities = (
  components: BomComponent[],
  options?: VulnQueryOptions,
) => Promise<VulnQueryResult>

export type LoadVulnMeta = (dataUrl?: string, signal?: AbortSignal) => Promise<import('./vuln').VulnDbMeta | null>

/* -------------------------------------------------------------------------- */
/* Export                                                                      */
/* -------------------------------------------------------------------------- */

export type ExportFormat = 'cyclonedx-json' | 'spdx-json' | 'csv' | 'json'

export interface ExportOptions {
  /** Include components with dev scope. Defaults to true. */
  includeDev?: boolean
  /** Pretty-print JSON output. Defaults to true. */
  pretty?: boolean
  /** Project name override for the exported document. */
  projectName?: string
}

export interface ExportResult {
  format: ExportFormat
  filename: string
  mime: string
  content: string
  /** Number of components written. */
  componentCount: number
}

/**
 * Serialize a BOM to CycloneDX 1.5 JSON, SPDX 2.3 JSON, CSV or the native
 * Pig BOM JSON format. Implemented in `src/core/export`.
 */
export type ExportBom = (doc: BomDocument, format: ExportFormat, options?: ExportOptions) => ExportResult
