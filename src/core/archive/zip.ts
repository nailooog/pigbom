/**
 * Zip intake.
 *
 * Design note: the archive is NEVER loaded into memory as a whole. We read and
 * parse the end-of-central-directory record plus the central directory (which
 * is small even for 100k entries), then fetch each candidate entry's local
 * header and compressed payload with random-access `Blob.slice()` reads.
 * Memory therefore scales with the manifest set, not with the archive size.
 *
 * Integrity / safety rules:
 *  - path traversal names are sanitized by the intake layer (zip-slip guard)
 *  - encrypted entries and unsupported compression methods are skipped with a
 *    warning; decompression is capped while inflating so a malicious zip cannot
 *    allocate unbounded memory even when its declared size lies
 */

import { Inflate } from 'fflate'
import { decodeUtf8, readBlobRange } from './read'

const EOCD_SIGNATURE = 0x06054b50
const ZIP64_EOCD_SIGNATURE = 0x06064b50
const ZIP64_LOCATOR_SIGNATURE = 0x07064b50
const CENTRAL_SIGNATURE = 0x02014b50

const MAX_CENTRAL_DIRECTORY_BYTES = 256 * 1024 * 1024

export class ZipFormatError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'ZipFormatError'
  }
}

export interface ZipEntryMeta {
  /** UTF-8 decoded, un-normalized name from the central directory. */
  rawName: string
  method: number
  flags: number
  encrypted: boolean
  compressedSize: number
  uncompressedSize: number
  localHeaderOffset: number
  crc32: number
  isDirectory: boolean
}

export interface ZipDirectory {
  entries: ZipEntryMeta[]
  usesZip64: boolean
  /** True when fewer entries were readable than the end record claims. */
  truncated: boolean
}

function readU64(view: DataView, offset: number): number {
  const value = view.getBigUint64(offset, true)
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new ZipFormatError('zip64 sizes exceed the supported address space')
  }
  return Number(value)
}

interface EndRecord {
  entries: number
  centralSize: number
  centralOffset: number
  recordOffset: number
  needsZip64: boolean
}

/** Locate the EOCD record within the tail buffer. */
function findEndOfCentralDirectory(tail: Uint8Array, tailStart: number): EndRecord | null {
  const view = new DataView(tail.buffer, tail.byteOffset, tail.byteLength)
  for (let index = tail.length - 22; index >= 0; index -= 1) {
    if (view.getUint32(index, true) !== EOCD_SIGNATURE) continue
    const commentLength = view.getUint16(index + 20, true)
    if (index + 22 + commentLength > tail.length) continue
    const entries = view.getUint16(index + 10, true)
    const centralSize = view.getUint32(index + 12, true)
    const centralOffset = view.getUint32(index + 16, true)
    const needsZip64 =
      entries === 0xffff || centralSize === 0xffffffff || centralOffset === 0xffffffff
    return {
      entries,
      centralSize,
      centralOffset,
      recordOffset: tailStart + index,
      needsZip64,
    }
  }
  return null
}

async function readEndRecord(blob: Blob, tail: Uint8Array, tailStart: number): Promise<{
  entries: number
  centralSize: number
  centralOffset: number
  usesZip64: boolean
}> {
  const eocd = findEndOfCentralDirectory(tail, tailStart)
  if (!eocd) throw new ZipFormatError('end of central directory record not found')
  if (!eocd.needsZip64) {
    return {
      entries: eocd.entries,
      centralSize: eocd.centralSize,
      centralOffset: eocd.centralOffset,
      usesZip64: false,
    }
  }
  const view = new DataView(tail.buffer, tail.byteOffset, tail.byteLength)
  const localIndex = eocd.recordOffset - tailStart
  if (localIndex < 20 || view.getUint32(localIndex - 20, true) !== ZIP64_LOCATOR_SIGNATURE) {
    throw new ZipFormatError('zip64 locator signature missing')
  }
  const zip64Offset = readU64(view, localIndex - 20 + 8)
  const record = await readBlobRange(blob, zip64Offset, zip64Offset + 56)
  if (record.length < 56) throw new ZipFormatError('zip64 end of central directory is truncated')
  const recordView = new DataView(record.buffer, record.byteOffset, record.byteLength)
  if (recordView.getUint32(0, true) !== ZIP64_EOCD_SIGNATURE) {
    throw new ZipFormatError('zip64 end of central directory signature missing')
  }
  return {
    entries: readU64(recordView, 32),
    centralSize: readU64(recordView, 40),
    centralOffset: readU64(recordView, 48),
    usesZip64: true,
  }
}

interface MutableEntry {
  uncompressedSize: number
  compressedSize: number
  localHeaderOffset: number
}

/** Apply a zip64 extended-information extra field (id 0x0001). */
function applyZip64Extra(extra: Uint8Array, entry: MutableEntry): void {
  let offset = 0
  while (offset + 4 <= extra.length) {
    const view = new DataView(extra.buffer, extra.byteOffset + offset, extra.byteLength - offset)
    const headerId = view.getUint16(0, true)
    const dataSize = view.getUint16(2, true)
    const dataEnd = offset + 4 + dataSize
    if (dataEnd > extra.length) return
    if (headerId === 0x0001) {
      let cursor = offset + 4
      const readNext = (): number => {
        if (cursor + 8 > dataEnd) throw new ZipFormatError('zip64 extra field truncated')
        const value = readU64(new DataView(extra.buffer, extra.byteOffset + cursor, extra.byteLength - cursor), 0)
        cursor += 8
        return value
      }
      if (entry.uncompressedSize === 0xffffffff) entry.uncompressedSize = readNext()
      if (entry.compressedSize === 0xffffffff) entry.compressedSize = readNext()
      if (entry.localHeaderOffset === 0xffffffff) entry.localHeaderOffset = readNext()
      return
    }
    offset = dataEnd
  }
}

function parseCentralDirectory(bytes: Uint8Array): ZipEntryMeta[] {
  const entries: ZipEntryMeta[] = []
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  let offset = 0
  while (offset + 46 <= bytes.length) {
    if (view.getUint32(offset, true) !== CENTRAL_SIGNATURE) break
    const flags = view.getUint16(offset + 8, true)
    const method = view.getUint16(offset + 10, true)
    const crc32 = view.getUint32(offset + 16, true)
    const nameLength = view.getUint16(offset + 28, true)
    const extraLength = view.getUint16(offset + 30, true)
    const commentLength = view.getUint16(offset + 32, true)
    const nameEnd = offset + 46 + nameLength
    if (nameEnd > bytes.length) throw new ZipFormatError('central directory entry name is truncated')
    const extraEnd = nameEnd + extraLength
    if (extraEnd + commentLength > bytes.length) {
      throw new ZipFormatError('central directory entry extra field is truncated')
    }
    const rawName = decodeUtf8(bytes.subarray(offset + 46, nameEnd))
    const mutable: MutableEntry = {
      uncompressedSize: view.getUint32(offset + 24, true),
      compressedSize: view.getUint32(offset + 20, true),
      localHeaderOffset: view.getUint32(offset + 42, true),
    }
    if (
      mutable.uncompressedSize === 0xffffffff ||
      mutable.compressedSize === 0xffffffff ||
      mutable.localHeaderOffset === 0xffffffff
    ) {
      applyZip64Extra(bytes.subarray(nameEnd, extraEnd), mutable)
    }
    entries.push({
      rawName,
      method,
      flags,
      encrypted: (flags & 0x0001) !== 0,
      compressedSize: mutable.compressedSize,
      uncompressedSize: mutable.uncompressedSize,
      localHeaderOffset: mutable.localHeaderOffset,
      crc32,
      isDirectory: rawName.endsWith('/'),
    })
    offset = extraEnd + commentLength
  }
  return entries
}

const EOCD_TAIL_BYTES = 65_535 + 22 + 64

/** Read and parse the zip central directory. */
export async function readZipDirectory(blob: Blob): Promise<ZipDirectory> {
  if (blob.size < 22) throw new ZipFormatError('file is too small to be a zip archive')
  const tailLength = Math.min(blob.size, EOCD_TAIL_BYTES)
  const tailStart = blob.size - tailLength
  const tail = await readBlobRange(blob, tailStart, blob.size)
  const end = await readEndRecord(blob, tail, tailStart)
  if (end.centralSize > MAX_CENTRAL_DIRECTORY_BYTES) {
    throw new ZipFormatError('zip central directory is too large to index')
  }
  if (end.centralOffset + end.centralSize > blob.size) {
    throw new ZipFormatError('zip central directory points outside the file')
  }
  const centralBytes = await readBlobRange(blob, end.centralOffset, end.centralOffset + end.centralSize)
  const entries = parseCentralDirectory(centralBytes)
  return {
    entries,
    usesZip64: end.usesZip64,
    truncated: entries.length < end.entries,
  }
}

export class ZipEntryTooLargeError extends Error {
  constructor(size: number, limit: number) {
    super(`zip entry expands to more than ${limit} bytes (at least ${size} read)`)
    this.name = 'ZipEntryTooLargeError'
  }
}

export class ZipUnsupportedEntryError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'ZipUnsupportedEntryError'
  }
}

function inflateCapped(compressed: Uint8Array, maxBytes: number): Uint8Array {
  const chunks: Uint8Array[] = []
  let total = 0
  const inflate = new Inflate((chunk) => {
    total += chunk.length
    if (total > maxBytes) throw new ZipEntryTooLargeError(total, maxBytes)
    chunks.push(chunk.slice())
  })
  inflate.push(compressed, true)
  const out = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    out.set(chunk, offset)
    offset += chunk.length
  }
  return out
}

/**
 * Extract one entry, enforcing a hard uncompressed byte cap.
 * Throws `ZipEntryTooLargeError` / `ZipUnsupportedEntryError` for entries that
 * cannot be read safely; the caller downgrades those to warnings.
 */
export async function extractZipEntry(
  blob: Blob,
  entry: ZipEntryMeta,
  maxBytes: number,
): Promise<Uint8Array> {
  if (entry.encrypted) throw new ZipUnsupportedEntryError(`entry "${entry.rawName}" is encrypted`)
  if (entry.method !== 0 && entry.method !== 8) {
    throw new ZipUnsupportedEntryError(
      `entry "${entry.rawName}" uses unsupported compression method ${entry.method}`,
    )
  }
  const localHeader = await readBlobRange(blob, entry.localHeaderOffset, entry.localHeaderOffset + 30)
  if (localHeader.length < 30) throw new ZipFormatError(`local header for "${entry.rawName}" is truncated`)
  const headerView = new DataView(localHeader.buffer, localHeader.byteOffset, localHeader.byteLength)
  if (headerView.getUint32(0, true) !== 0x04034b50) {
    throw new ZipFormatError(`local header for "${entry.rawName}" is missing or corrupt`)
  }
  const nameLength = headerView.getUint16(26, true)
  const extraLength = headerView.getUint16(28, true)
  const dataStart = entry.localHeaderOffset + 30 + nameLength + extraLength
  if (dataStart + entry.compressedSize > blob.size) {
    throw new ZipFormatError(`compressed data for "${entry.rawName}" points outside the file`)
  }
  const compressed = await readBlobRange(blob, dataStart, dataStart + entry.compressedSize)
  if (entry.method === 0) {
    if (compressed.length > maxBytes) throw new ZipEntryTooLargeError(compressed.length, maxBytes)
    return compressed
  }
  return inflateCapped(compressed, maxBytes)
}

/** Quick magic-byte probe; does not read the central directory. */
export function hasZipMagic(head: Uint8Array): boolean {
  if (head.length < 4) return false
  return (
    head[0] === 0x50 &&
    head[1] === 0x4b &&
    ((head[2] === 0x03 && head[3] === 0x04) ||
      (head[2] === 0x05 && head[3] === 0x06) ||
      (head[2] === 0x07 && head[3] === 0x08))
  )
}
