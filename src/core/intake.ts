/**
 * Upload intake: turns `File[]` into candidate manifest payloads.
 *
 * Two intake strategies are used depending on the container:
 *
 * - **zip / plain files / folder uploads**: the complete path list is available
 *   up front (zip central directory, `webkitRelativePath`, input names). We
 *   classify every path first, then materialize only candidate entries with
 *   random-access reads. Peak memory is a function of the manifest set.
 *
 * - **tar / tar.gz**: the container can only be walked sequentially, so a
 *   streaming tar parser drives extraction: only capture-selected entries are
 *   buffered, everything else is skipped by advancing offsets inside the
 *   decompression stream. Peak memory is O(chunk + captured manifest).
 *
 * Raw bytes are produced here; parsing happens on the worker pool in
 * `src/core/scan.ts`. Installed-tree candidates (node_modules/package.json,
 * site-packages METADATA, ...) are collected only as a fallback for ecosystems
 * without an authoritative lockfile.
 */

import type { BomSourceInfo } from '@/types'
import { ScanError } from './errors'
import type { CandidateCategory, CandidateFile } from './internal-types'
import { MAX_CANDIDATE_BYTES, MAX_CANDIDATE_TOTAL_BYTES, MAX_INSTALLED_BYTES, MAX_INSTALLED_FILES, MAX_SUPPORT_FILE_BYTES } from './constants'
import type { ResolvedLimits } from './limits'
import { detectCandidatePath, extensionSuggestsArchive, lockfileKindFor, monorepoMarkerFor } from './manifest-detection'
import { isJunkPath, normalizeArchivePath, stripPrefix, WrapperDirectory } from './path'
import { gunzipChunks } from './archive/gzip'
import type { ContainerKind } from './archive/detect'
import { detectContainer, type DetectedContainer, unsupportedContainerMessage } from './archive/detect'
import { TarFormatError, TarParser, looksLikeTarHeader, type TarSink } from './archive/tar'
import {
  extractZipEntry,
  readZipDirectory,
  ZipEntryTooLargeError,
  ZipFormatError,
  ZipUnsupportedEntryError,
  type ZipEntryMeta,
} from './archive/zip'

export interface IntakeProgress {
  phase: 'reading' | 'extracting'
  filesRead: number
  bytesRead: number
  file?: string
}

export interface UploadIntake {
  candidates: CandidateFile[]
  /** Monorepo marker indicators discovered from file names. */
  markers: string[]
  /** Files/entries inspected (including skipped ones). */
  filesScanned: number
  /** Bytes materialized for parsing. */
  bytesRead: number
  warnings: string[]
  kind: BomSourceInfo['kind']
  /** Display name for `BomSourceInfo.name`. */
  name: string
  totalSize: number
  containerKinds: ContainerKind[]
}

export interface IntakeOptions {
  limits: ResolvedLimits
  signal?: AbortSignal
  onProgress?: (progress: IntakeProgress) => void
}

const ZIP_READ_CONCURRENCY = 6
const PLAIN_READ_CONCURRENCY = 8

function installedEcosystem(format: string): string | null {
  switch (format) {
    case 'npm-installed':
      return 'npm'
    case 'pypi-dist-info':
      return 'pypi'
    case 'composer-installed':
      return 'composer'
    case 'go-vendor-modules':
      return 'go'
    default:
      return null
  }
}

/** Tracks all extraction budgets for one scan (shared across multiple inputs). */
class ExtractionBudget {
  filesRead = 0
  bytesRead = 0
  manifestBytes = 0
  installedCount = 0
  installedBytes = 0
  /** Lockfile kinds already materialized (used to skip installed-tree fallbacks early). */
  readonly knownLocks = new Set<string>()
  readonly warnings: string[] = []
  private stopped = false
  private warnedBytes = false
  private warnedFiles = false
  private warnedInstalled = false
  private warnedLimit = false

  constructor(
    private readonly limits: ResolvedLimits,
    private readonly installedEnabled: boolean,
  ) {}

  /** Count one inspected archive entry / uploaded file. */
  noteFile(): boolean {
    this.filesRead += 1
    if (this.filesRead > this.limits.maxFiles) {
      if (!this.warnedFiles) {
        this.warnedFiles = true
        this.warnings.push(
          `file limit reached (${this.limits.maxFiles}); the rest of the upload was skipped`,
        )
      }
      return false
    }
    if (this.stopped) return false
    return true
  }

  noteLockfile(path: string): void {
    const kind = lockfileKindFor(path)
    if (kind) this.knownLocks.add(kind)
  }

  /** Decide whether a path may be materialized. */
  admit(path: string, declaredSize: number, category: CandidateCategory, format: string): boolean {
    if (this.stopped) return false
    if (category === 'installed') {
      if (!this.installedEnabled) return false
      const ecosystem = installedEcosystem(format)
      if (ecosystem && this.knownLocks.has(ecosystem)) return false
      if (this.installedCount >= MAX_INSTALLED_FILES) {
        if (!this.warnedInstalled) {
          this.warnedInstalled = true
          this.warnings.push(
            `installed-tree file limit reached (${MAX_INSTALLED_FILES}); remaining installed packages were skipped`,
          )
        }
        return false
      }
      if (this.installedBytes + declaredSize > MAX_INSTALLED_BYTES) {
        if (!this.warnedInstalled) {
          this.warnedInstalled = true
          this.warnings.push('installed-tree byte limit reached; remaining installed packages were skipped')
        }
        return false
      }
    }
    const perFileCap = category === 'support' ? MAX_SUPPORT_FILE_BYTES : MAX_CANDIDATE_BYTES
    if (declaredSize > perFileCap) {
      if (!this.warnedBytes) {
        this.warnedBytes = true
        this.warnings.push(
          `skipped "${path}": file is larger than the ${perFileCap} byte per-manifest limit`,
        )
      }
      return false
    }
    if (this.bytesRead + declaredSize > this.limits.maxBytes) {
      this.stop('byte limit')
      return false
    }
    if (category !== 'installed' && this.manifestBytes + declaredSize > MAX_CANDIDATE_TOTAL_BYTES) {
      this.stop('manifest byte limit')
      return false
    }
    return true
  }

  /** Maximum bytes the next extraction may produce. */
  get remainingBytes(): number {
    const byUser = this.limits.maxBytes - this.bytesRead
    const byManifest = MAX_CANDIDATE_TOTAL_BYTES - this.manifestBytes
    return Math.max(0, Math.min(byUser, byManifest))
  }

  commit(size: number, category: CandidateCategory): void {
    this.bytesRead += size
    if (category === 'installed') {
      this.installedCount += 1
      this.installedBytes += size
    } else {
      this.manifestBytes += size
    }
  }

  private stop(reason: string): void {
    if (this.stopped) return
    this.stopped = true
    if (!this.warnedLimit) {
      this.warnedLimit = true
      this.warnings.push(`scan stopped early because the ${reason} was reached; results are partial`)
    }
  }
}

interface PathRecord {
  path: string
  category: CandidateCategory
  format: string
}

interface CollectedInput {
  candidates: CandidateFile[]
  markers: string[]
  wrapperPrefix: string | null
  container: ContainerKind
}

/** Strip wrapper prefixes and drop junk from a candidate list. */
function finalizeCandidates(
  rawCandidates: Array<{ path: string; bytes: Uint8Array; size: number; category: CandidateCategory }>,
  wrapperPrefix: string | null,
): CandidateFile[] {
  const seen = new Set<string>()
  const output: CandidateFile[] = []
  for (const candidate of rawCandidates) {
    const path = stripPrefix(candidate.path, wrapperPrefix)
    if (!path) continue
    const dedupeKey = `${candidate.category}\u0000${path}`
    if (seen.has(dedupeKey)) continue
    seen.add(dedupeKey)
    output.push({ path, bytes: candidate.bytes, size: candidate.size, category: candidate.category })
  }
  return output
}

async function readZipIntake(
  file: Blob,
  budget: ExtractionBudget,
  options: IntakeOptions,
  emitProgress: (progress: IntakeProgress) => void,
): Promise<CollectedInput> {
  let directory
  try {
    directory = await readZipDirectory(file)
  } catch (error) {
    if (error instanceof ZipFormatError) {
      throw new ScanError('corrupt-archive', `not a readable zip archive: ${error.message}`, {
        cause: error,
      })
    }
    throw error
  }
  if (directory.truncated) {
    budget.warnings.push('zip central directory is truncated; some files may be missing')
  }

  const wrapper = new WrapperDirectory()
  const markers = new Set<string>()
  const records: Array<{ entry: ZipEntryMeta; record: PathRecord }> = []
  let fileEntries = 0
  let encryptedEntries = 0
  let unsafeEntries = 0
  let duplicateEntries = 0
  const seenPaths = new Set<string>()

  for (const entry of directory.entries) {
    if (entry.isDirectory) continue
    if (!budget.noteFile()) break
    fileEntries += 1
    if (entry.encrypted) encryptedEntries += 1
    const rawName = entry.rawName
    if (isJunkPath(rawName)) continue
    const normalized = normalizeArchivePath(rawName)
    if (!normalized) {
      unsafeEntries += 1
      continue
    }
    wrapper.record(normalized)
    if (seenPaths.has(normalized)) {
      duplicateEntries += 1
      continue
    }
    seenPaths.add(normalized)
    const marker = monorepoMarkerFor(normalized)
    if (marker) markers.add(marker)
    const detection = detectCandidatePath(normalized)
    if (!detection) continue
    budget.noteLockfile(normalized)
    records.push({ entry, record: { path: normalized, category: detection.category, format: detection.format } })
  }

  if (unsafeEntries > 0) {
    budget.warnings.push(
      `skipped ${unsafeEntries} unsafe zip entr${unsafeEntries === 1 ? 'y' : 'ies'} (path traversal)`,
    )
  }
  if (duplicateEntries > 0) {
    budget.warnings.push(
      `ignored ${duplicateEntries} duplicate zip entr${duplicateEntries === 1 ? 'y' : 'ies'} (first occurrence kept)`,
    )
  }
  if (fileEntries > 0 && encryptedEntries === fileEntries) {
    throw new ScanError('encrypted-archive', 'the zip archive is encrypted and cannot be read', {
      details: { fileEntries },
    })
  }

  // Installed-tree fallbacks are only useful without an authoritative lockfile.
  const selected = records.filter(({ entry, record }) =>
    budget.admit(record.path, entry.uncompressedSize, record.category, record.format),
  )
  const extracted: Array<{ path: string; bytes: Uint8Array; size: number; category: CandidateCategory }> = []
  let encryptedSkipped = 0
  let failedExtractions = 0

  for (let index = 0; index < selected.length; index += ZIP_READ_CONCURRENCY) {
    if (options.signal?.aborted) throw new ScanError('cancelled', 'Scan cancelled')
    const batch = selected.slice(index, index + ZIP_READ_CONCURRENCY)
    const results = await Promise.all(
      batch.map(async ({ entry, record }) => {
        const maxBytes = Math.min(
          record.category === 'support' ? MAX_SUPPORT_FILE_BYTES : MAX_CANDIDATE_BYTES,
          budget.remainingBytes,
        )
        try {
          const bytes = await extractZipEntry(file, entry, maxBytes)
          return { record, bytes }
        } catch (error) {
          return { record, error }
        }
      }),
    )
    for (const result of results) {
      if ('error' in result) {
        const error = result.error
        if (error instanceof ZipUnsupportedEntryError) {
          if (error.message.includes('encrypted')) encryptedSkipped += 1
          else budget.warnings.push(error.message)
        } else if (error instanceof ZipEntryTooLargeError) {
          budget.warnings.push(`skipped "${result.record.path}": ${error.message}`)
        } else if (error instanceof ZipFormatError) {
          budget.warnings.push(`could not extract "${result.record.path}": ${error.message}`)
        } else {
          failedExtractions += 1
        }
        continue
      }
      budget.commit(result.bytes.length, result.record.category)
      extracted.push({
        path: result.record.path,
        bytes: result.bytes,
        size: result.bytes.length,
        category: result.record.category,
      })
      emitProgress({
        phase: 'extracting',
        filesRead: budget.filesRead,
        bytesRead: budget.bytesRead,
        file: result.record.path,
      })
    }
  }
  if (encryptedSkipped > 0) {
    budget.warnings.push(
      `skipped ${encryptedSkipped} encrypted file${encryptedSkipped === 1 ? '' : 's'} in the archive`,
    )
  }
  if (failedExtractions > 0) {
    budget.warnings.push(`${failedExtractions} zip entries could not be extracted`)
  }

  return {
    candidates: finalizeCandidates(extracted, wrapper.prefix),
    markers: [...markers],
    wrapperPrefix: wrapper.prefix,
    container: 'zip',
  }
}

function tarSink(
  budget: ExtractionBudget,
  wrapper: WrapperDirectory,
  state: { extracted: Array<{ path: string; bytes: Uint8Array; size: number; category: CandidateCategory }>; markers: Set<string> },
  onProgress: (progress: IntakeProgress) => void,
): TarSink {
  let current: { record: PathRecord; chunks: Uint8Array[]; bytes: number } | null = null
  return {
    onEntry(rawPath: string, size: number): boolean {
      if (!budget.noteFile()) return false
      if (isJunkPath(rawPath)) return false
      const normalized = normalizeArchivePath(rawPath)
      if (!normalized) {
        budget.warnings.push(`skipped unsafe tar entry "${rawPath}" (path traversal)`)
        return false
      }
      wrapper.record(normalized)
      const marker = monorepoMarkerFor(normalized)
      if (marker) state.markers.add(marker)
      const detection = detectCandidatePath(normalized)
      if (!detection) return false
      budget.noteLockfile(normalized)
      if (!budget.admit(normalized, size, detection.category, detection.format)) return false
      current = { record: { path: normalized, category: detection.category, format: detection.format }, chunks: [], bytes: 0 }
      return true
    },
    onData(chunk: Uint8Array): void {
      if (!current) return
      current.chunks.push(chunk.slice())
      current.bytes += chunk.length
    },
    onEntryEnd(): void {
      if (!current) return
      const { record, chunks } = current
      const bytes = joinCapture(chunks)
      current = null
      budget.commit(bytes.length, record.category)
      state.extracted.push({ path: record.path, bytes, size: bytes.length, category: record.category })
      onProgress({
        phase: 'extracting',
        filesRead: budget.filesRead,
        bytesRead: budget.bytesRead,
        file: record.path,
      })
    },
    onWarning(message: string): void {
      budget.warnings.push(message)
    },
  }
}

function joinCapture(chunks: readonly Uint8Array[]): Uint8Array {
  let total = 0
  for (const chunk of chunks) total += chunk.length
  const out = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    out.set(chunk, offset)
    offset += chunk.length
  }
  return out
}

async function readTarIntake(
  chunks: AsyncGenerator<Uint8Array>,
  budget: ExtractionBudget,
  options: IntakeOptions,
  emitProgress: (progress: IntakeProgress) => void,
  expectTar: boolean,
): Promise<CollectedInput> {
  const wrapper = new WrapperDirectory()
  const state = {
    extracted: [] as Array<{ path: string; bytes: Uint8Array; size: number; category: CandidateCategory }>,
    markers: new Set<string>(),
  }
  const parser = new TarParser(tarSink(budget, wrapper, state, emitProgress), MAX_CANDIDATE_BYTES)
  let prefixBuffer: Uint8Array = new Uint8Array(0)
  let validated = false
  let streamBytes = 0
  // The tar stream is decompressed sequentially, so its total uncompressed size
  // must be bounded independently of the extracted-candidate budget; otherwise a
  // tiny .tar.gz can force decompression of an arbitrarily large stream.
  const maxStreamBytes = options.limits.maxBytes

  try {
    for await (const chunk of chunks) {
      if (options.signal?.aborted) throw new ScanError('cancelled', 'Scan cancelled')
      streamBytes += chunk.length
      if (streamBytes > maxStreamBytes) {
        throw new ScanError(
          'limits-exceeded',
          `archive expands beyond the ${Math.round(maxStreamBytes / (1024 * 1024))} MiB decompression budget`,
          { details: { streamBytes, maxStreamBytes } },
        )
      }
      if (!validated) {
        prefixBuffer = joinCapture([prefixBuffer, chunk])
        if (prefixBuffer.length < 512) continue
        if (!looksLikeTarHeader(prefixBuffer.subarray(0, 512))) {
          if (expectTar) {
            throw new ScanError('corrupt-archive', 'the archive does not contain a valid TAR stream', {
              details: { validated: false },
            })
          }
          throw new ScanError(
            'unsupported-format',
            'the gzip file does not contain a TAR archive; upload a .tar.gz or .tgz file',
          )
        }
        validated = true
        const first = prefixBuffer
        prefixBuffer = new Uint8Array(0)
        parser.push(first)
        continue
      }
      parser.push(chunk)
    }
    if (!validated && prefixBuffer.length > 0) {
      throw new ScanError('corrupt-archive', 'the archive is too small to contain a TAR stream')
    }
    parser.end()
  } catch (error) {
    if (error instanceof ScanError) throw error
    if (error instanceof TarFormatError) {
      budget.warnings.push(`tar stream is damaged: ${error.message}; partial results were kept`)
    } else {
      throw error
    }
  }
  const wrapperPrefix = wrapper.prefix
  return {
    candidates: finalizeCandidates(state.extracted, wrapperPrefix),
    markers: [...state.markers],
    wrapperPrefix,
    container: 'tar',
  }
}

/** Read a single archive container into candidates. */
async function readArchiveIntake(
  file: Blob,
  container: ContainerKind,
  expectedTarGzip: boolean,
  budget: ExtractionBudget,
  options: IntakeOptions,
  emitProgress: (progress: IntakeProgress) => void,
): Promise<CollectedInput> {
  switch (container) {
    case 'zip':
      return readZipIntake(file, budget, options, emitProgress)
    case 'tar':
      return readTarIntake(
        streamBlobGenerator(file, options.signal),
        budget,
        options,
        emitProgress,
        true,
      )
    case 'gzip':
      return readTarIntake(gunzipChunks(file, options.signal), budget, options, emitProgress, expectedTarGzip)
    default:
      throw new ScanError('unsupported-format', unsupportedContainerMessage(container), {
        details: { container },
      })
  }
}

async function* streamBlobGenerator(blob: Blob, signal: AbortSignal | undefined): AsyncGenerator<Uint8Array> {
  const reader = blob.stream().getReader()
  try {
    for (;;) {
      if (signal?.aborted) throw new ScanError('cancelled', 'Scan cancelled')
      const { done, value } = await reader.read()
      if (done) return
      if (value && value.length > 0) yield value
    }
  } finally {
    try {
      reader.releaseLock()
    } catch {
      // Release may race cancellation; ignore.
    }
  }
}

/** Read plain files and folder uploads (paths are known up front). */
async function readFilesIntake(
  files: File[],
  budget: ExtractionBudget,
  options: IntakeOptions,
  emitProgress: (progress: IntakeProgress) => void,
  wrapperPrefix: string | null,
): Promise<CollectedInput> {
  interface ReadRecord {
    path: string
    file: File
    category: CandidateCategory
  }
  const wrapper = new WrapperDirectory()
  const markers = new Set<string>()
  const records: ReadRecord[] = []
  const seenPaths = new Set<string>()

  for (const file of files) {
    const originalPath = pathOfUploadedFile(file)
    if (!originalPath) continue
    if (isJunkPath(originalPath)) continue
    const normalized = normalizeArchivePath(originalPath)
    if (!normalized) {
      budget.warnings.push(`skipped unsafe file path "${originalPath}"`)
      continue
    }
    wrapper.record(normalized)
    budget.noteFile()
    const marker = monorepoMarkerFor(normalized)
    if (marker) markers.add(marker)
    const detection = detectCandidatePath(normalized)
    if (!detection) continue
    if (seenPaths.has(normalized)) {
      budget.warnings.push(`duplicate file path "${normalized}" was ignored`)
      continue
    }
    seenPaths.add(normalized)
    budget.noteLockfile(normalized)
    records.push({ path: normalized, file, category: detection.category })
  }

  const selected = records.filter((record) =>
    budget.admit(record.path, record.file.size, record.category, detectCandidatePath(record.path)?.format ?? ''),
  )
  const extracted: Array<{ path: string; bytes: Uint8Array; size: number; category: CandidateCategory }> = []
  let readFailures = 0

  for (let index = 0; index < selected.length; index += PLAIN_READ_CONCURRENCY) {
    if (options.signal?.aborted) throw new ScanError('cancelled', 'Scan cancelled')
    const batch = selected.slice(index, index + PLAIN_READ_CONCURRENCY)
    const results = await Promise.all(
      batch.map(async (record) => {
        const cap = record.category === 'support' ? MAX_SUPPORT_FILE_BYTES : MAX_CANDIDATE_BYTES
        if (record.file.size > cap) return { record, error: new Error(`file is larger than ${cap} bytes`) }
        try {
          const bytes = new Uint8Array(await record.file.arrayBuffer())
          return { record, bytes }
        } catch (error) {
          return { record, error }
        }
      }),
    )
    for (const result of results) {
      if ('error' in result) {
        readFailures += 1
        budget.warnings.push(
          `could not read "${result.record.path}": ${
            result.error instanceof Error ? result.error.message : String(result.error)
          }`,
        )
        continue
      }
      budget.commit(result.bytes.length, result.record.category)
      extracted.push({
        path: result.record.path,
        bytes: result.bytes,
        size: result.bytes.length,
        category: result.record.category,
      })
      emitProgress({
        phase: 'extracting',
        filesRead: budget.filesRead,
        bytesRead: budget.bytesRead,
        file: result.record.path,
      })
    }
  }
  if (readFailures > 0) budget.warnings.push(`${readFailures} uploaded files could not be read`)

  return {
    candidates: finalizeCandidates(extracted, wrapperPrefix ?? wrapper.prefix),
    markers: [...markers],
    wrapperPrefix: wrapperPrefix ?? wrapper.prefix,
    container: 'plain',
  }
}

/** Archive-relative path of an uploaded file (folder uploads keep their tree). */
export function pathOfUploadedFile(file: File): string {
  const relative = (file as File & { webkitRelativePath?: string }).webkitRelativePath
  return (relative && relative.length > 0 ? relative : file.name).replace(/\\/g, '/')
}

function topLevelDirectory(files: File[]): string | null {
  const segments = new Set<string>()
  for (const file of files) {
    const path = pathOfUploadedFile(file)
    const slash = path.indexOf('/')
    if (slash === -1) return null
    segments.add(path.slice(0, slash))
    if (segments.size > 1) return null
  }
  return segments.size === 1 ? [...segments][0] ?? null : null
}

function archiveNameFor(files: File[], kind: BomSourceInfo['kind']): string {
  if (kind === 'archive') return files[0]?.name ?? 'archive'
  if (kind === 'folder') {
    const folder = topLevelDirectory(files)
    return folder ? `${folder}/` : `${files[0]?.name ?? 'upload'}`
  }
  if (files.length === 1) return files[0]?.name ?? 'upload'
  const folders = new Set<string>()
  for (const file of files) {
    const path = pathOfUploadedFile(file)
    const slash = path.indexOf('/')
    if (slash === -1) {
      folders.clear()
      break
    }
    folders.add(path.slice(0, slash))
  }
  if (folders.size === 1) return `${[...folders][0] ?? 'upload'}/`
  return `upload (${files.length} files)`
}

/**
 * Read the complete upload. Never throws for partially readable archives when
 * at least one usable container was found; fatal errors are re-thrown by
 * `scanFiles` when no candidates remain.
 */
export async function readUpload(files: File[], options: IntakeOptions): Promise<UploadIntake> {
  const budget = new ExtractionBudget(options.limits, options.limits.scanInstalledTrees)
  const emitProgress = (progress: IntakeProgress): void => options.onProgress?.(progress)
  const containers: ContainerKind[] = []
  const inputs: Array<{ kind: 'archive'; file: File; container: ContainerKind; expectedTarGzip: boolean } | { kind: 'files'; files: File[] }> = []
  const inputErrors: ScanError[] = []
  let totalSize = 0
  let folderUpload = false

  // Decide which inputs are archives. Only top-level uploads are classified;
  // archives nested inside folder uploads are treated as regular files.
  for (const file of files) {
    totalSize += file.size
    const relative = (file as File & { webkitRelativePath?: string }).webkitRelativePath
    if (relative && relative.length > 0) folderUpload = true
  }
  const plainFiles: File[] = []
  for (const file of files) {
    const name = file.name
    const relative = (file as File & { webkitRelativePath?: string }).webkitRelativePath
    if (relative && relative.length > 0) {
      plainFiles.push(file)
      continue
    }
    let detected: DetectedContainer
    try {
      detected = await detectContainer(file, name)
    } catch (error) {
      throw new ScanError('read-failed', `could not read "${name}"`, { cause: error })
    }
    containers.push(detected.kind)
    const isArchive = detected.kind !== 'plain'
    if (isArchive) {
      inputs.push({ kind: 'archive', file, container: detected.kind, expectedTarGzip: detected.expectedTarGzip })
    } else if (detected.declaredArchive || extensionSuggestsArchive(name)) {
      const error = new ScanError('corrupt-archive', `"${name}" does not look like a valid archive`, {
        details: { name },
      })
      inputErrors.push(error)
      budget.warnings.push(`skipped "${name}": ${error.message}`)
    } else {
      plainFiles.push(file)
    }
  }
  if (plainFiles.length > 0) inputs.push({ kind: 'files', files: plainFiles })

  const collected: CollectedInput[] = []
  const wrappers: string[] = []
  for (const input of inputs) {
    if (options.signal?.aborted) throw new ScanError('cancelled', 'Scan cancelled')
    if (input.kind === 'files') {
      const result = await readFilesIntake(input.files, budget, options, emitProgress, null)
      collected.push(result)
      continue
    }
    try {
      const result = await readArchiveIntake(
        input.file,
        input.container,
        input.expectedTarGzip,
        budget,
        options,
        emitProgress,
      )
      collected.push(result)
      if (result.wrapperPrefix) wrappers.push(result.wrapperPrefix)
    } catch (error) {
      const scanError =
        error instanceof ScanError
          ? error
          : new ScanError('corrupt-archive', `could not read "${input.file.name}"`, { cause: error })
      inputErrors.push(scanError)
      budget.warnings.push(`skipped "${input.file.name}": ${scanError.message}`)
    }
  }

  const candidates: CandidateFile[] = []
  const markers = new Set<string>()
  for (const input of collected) {
    for (const marker of input.markers) markers.add(marker)
    for (const candidate of input.candidates) candidates.push(candidate)
  }

  // Drop installed-tree fallbacks when an authoritative lockfile exists anywhere
  // in the upload, or when installed-tree scanning was disabled.
  const formats = new Set(candidates.filter((candidate) => candidate.category === 'manifest').map((candidate) => detectCandidatePath(candidate.path)?.format))
  const hasNpmLock = formats.has('npm-lock') || formats.has('yarn-lock') || formats.has('pnpm-lock')
  const hasPypiLock = formats.has('poetry-lock') || formats.has('pipfile-lock') || formats.has('uv-lock')
  const hasComposerLock = formats.has('composer-lock')
  const hasGoManifest = formats.has('go-mod') || formats.has('go-sum')
  const filtered = candidates.filter((candidate) => {
    if (candidate.category !== 'installed') return true
    const format = detectCandidatePath(candidate.path)?.format
    switch (format) {
      case 'npm-installed':
        return !hasNpmLock
      case 'pypi-dist-info':
        return !hasPypiLock
      case 'composer-installed':
        return !hasComposerLock
      case 'go-vendor-modules':
        return !hasGoManifest
      default:
        return true
    }
  })

  if (collected.length === 0 && inputErrors.length > 0) {
    throw inputErrors[0] ?? new ScanError('corrupt-archive', 'no readable input files')
  }
  if (filtered.length === 0) {
    budget.warnings.push('no supported manifests or lockfiles were found in the upload')
  }

  const kind: BomSourceInfo['kind'] =
    collected.length === 1 && inputs.length === 1 && inputs[0]?.kind === 'archive'
      ? 'archive'
      : folderUpload
        ? 'folder'
        : 'files'

  emitProgress({ phase: 'extracting', filesRead: budget.filesRead, bytesRead: budget.bytesRead })
  return {
    candidates: filtered,
    markers: [...markers],
    filesScanned: budget.filesRead,
    bytesRead: budget.bytesRead,
    warnings: budget.warnings,
    kind,
    name: archiveNameFor(files, kind),
    totalSize,
    containerKinds: containers,
  }
}
