/**
 * `scanFiles` — the public scan pipeline.
 *
 * Stages (mirrored by `ScanPhase`):
 *  1. reading     — enumerate uploads (zip central directory / file paths)
 *  2. extracting  — materialize only manifest candidates (main thread streaming)
 *  3. parsing     — decode + parse manifests on the parser worker pool
 *  4. resolving   — cross-manifest dedupe, version reconciliation, graph rebuild
 *  5. building    — final document assembly
 *  6. done
 *
 * Cancellation (`options.signal`) is checked between async steps and aborts
 * worker tasks; progress callbacks are throttled to >= 50 ms.
 */

import type { BomDocument, ScanFiles, ScanOptions } from '@/types'
import { assembleDocument } from './assemble'
import { MAX_CANDIDATE_TOTAL_BYTES } from './constants'
import { cancellationError, ScanError, throwIfAborted, toScanError } from './errors'
import { readUpload } from './intake'
import type { ParseTaskPayload, ParseTaskResult, ParsedManifest } from './internal-types'
import { resolveLimits } from './limits'
import { createParserPool } from './workers/parser-pool'
import { ProgressReporter } from './progress'

/** Max files per worker message (keeps structured-clone batches small). */
const PARSE_BATCH_FILES = 32
/** Max bytes per worker message; larger manifests get their own batch. */
const PARSE_BATCH_BYTES = 64 * 1024 * 1024

interface ParseBatch {
  payloads: ParseTaskPayload[]
  size: number
}

function buildParseBatches(candidates: ReadonlyArray<{ path: string; bytes: Uint8Array }>): ParseBatch[] {
  const batches: ParseBatch[] = []
  let current: ParseTaskPayload[] = []
  let currentBytes = 0
  for (const candidate of candidates) {
    const payload: ParseTaskPayload = {
      path: candidate.path,
      buffer: candidate.bytes.buffer as ArrayBuffer,
      byteOffset: candidate.bytes.byteOffset,
      byteLength: candidate.bytes.byteLength,
    }
    const size = candidate.bytes.byteLength
    if (
      current.length > 0 &&
      (current.length >= PARSE_BATCH_FILES || currentBytes + size > PARSE_BATCH_BYTES)
    ) {
      batches.push({ payloads: current, size: currentBytes })
      current = []
      currentBytes = 0
    }
    current.push(payload)
    currentBytes += size
  }
  if (current.length > 0) batches.push({ payloads: current, size: currentBytes })
  return batches
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

/** Implementation of the frozen `ScanFiles` contract. */
export const scanFiles: ScanFiles = async (
  files: File[],
  options?: ScanOptions,
): Promise<BomDocument> => {
  const startedAt = Date.now()
  const signal = options?.signal
  const reporter = new ProgressReporter({ onProgress: options?.onProgress })

  try {
    throwIfAborted(signal)
    if (!Array.isArray(files) || files.length === 0) {
      throw new ScanError('no-input', 'No files were provided for scanning')
    }
    let limits
    try {
      limits = resolveLimits(options)
    } catch (error) {
      throw new ScanError('internal', `invalid scan options: ${errorMessage(error)}`, { cause: error })
    }

    // Phase: reading / extracting (intake drives both).
    reporter.setPhase('reading')
    reporter.update({ filesRead: 0, bytesRead: 0 })
    const intake = await readUpload(files, {
      limits,
      signal,
      onProgress: (progress) => {
        reporter.setPhase(progress.phase)
        reporter.update({
          file: progress.file,
          filesRead: progress.filesRead,
          bytesRead: progress.bytesRead,
        })
      },
    })
    throwIfAborted(signal)

    // Phase: parsing (worker pool).
    const warnings = [...intake.warnings]
    reporter.setPhase('parsing')
    reporter.update({
      filesRead: intake.filesScanned,
      bytesRead: intake.bytesRead,
      manifests: 0,
      components: 0,
      pct: 0,
    })
    const manifests: ParsedManifest[] = []
    let parsedComponents = 0
    const batches = buildParseBatches(intake.candidates)
    const pool = createParserPool()
    let parsedFiles = 0
    try {
      for (const batch of batches) {
        throwIfAborted(signal)
        let results: ParseTaskResult[]
        try {
          results = await pool.parse(batch.payloads, signal)
        } catch (error) {
          if (signal?.aborted) throw cancellationError()
          warnings.push(
            `could not parse ${batch.payloads.length} manifest(s): ${errorMessage(error)}`,
          )
          parsedFiles += batch.payloads.length
          continue
        }
        for (const result of results) {
          parsedFiles += 1
          if (result.manifest) {
            manifests.push(result.manifest)
            parsedComponents += result.manifest.components.length
          } else if (result.error) {
            warnings.push(`${result.path}: ${result.error}`)
          }
        }
        reporter.update({
          manifests: manifests.length,
          components: parsedComponents,
          pct: intake.candidates.length === 0 ? 0.5 : Math.min(0.5, (0.1 + 0.4 * (parsedFiles / intake.candidates.length))),
        })
      }
    } finally {
      pool.dispose()
    }
    throwIfAborted(signal)
    if (parsedFiles < intake.candidates.length) {
      const missing = intake.candidates.length - parsedFiles
      if (missing > 0) warnings.push(`${missing} manifest(s) could not be parsed`)
    }

    // Phase: resolving (dedupe + graph) and building (document assembly).
    reporter.setPhase('resolving')
    reporter.update({ manifests: manifests.length, components: parsedComponents })
    throwIfAborted(signal)
    reporter.setPhase('building')
    const document = assembleDocument({
      manifests,
      source: {
        kind: intake.kind,
        name: intake.name,
        fileCount: intake.filesScanned,
        totalSize: intake.totalSize,
      },
      markers: intake.markers,
      filesScanned: intake.filesScanned,
      bytesRead: intake.bytesRead,
      limits,
      warnings,
      startedAt,
    })
    reporter.update({
      manifests: document.stats.manifests,
      components: document.stats.components,
      filesRead: document.stats.filesScanned,
      bytesRead: document.stats.bytesRead,
    })
    reporter.finish()
    return document
  } catch (error) {
    throw toScanError(error)
  }
}

/** Exposed for diagnostics/tests: the hard cap on total candidate bytes. */
export const MAX_SCAN_CANDIDATE_BYTES = MAX_CANDIDATE_TOTAL_BYTES
