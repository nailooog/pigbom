/**
 * Minimal, memory-conscious ZIP reader for OSV ecosystem archives.
 *
 * The OSV bulk archives are large (npm's `all.zip` is ~220 MiB compressed and
 * inflates to well over a gigabyte), so `fflate.unzipSync` would be wasteful:
 * this module parses the central directory once and exposes entries lazily,
 * inflating and discarding them one at a time.  Only the compressed archive
 * buffer itself has to stay resident.
 *
 * Supports store/deflate entries and the ZIP64 extensions (needed when an
 * archive has more than 65535 entries or a central directory beyond 4 GiB).
 */

import zlib from 'node:zlib'

const EOCD_SIGNATURE = 0x06054b50
const ZIP64_EOCD_SIGNATURE = 0x06064b50
const ZIP64_LOCATOR_SIGNATURE = 0x07064b50
const CENTRAL_SIGNATURE = 0x02014b50
const LOCAL_SIGNATURE = 0x04034b50

function findEndOfCentralDirectory(buffer) {
  const maxComment = 0xffff
  const start = Math.max(0, buffer.length - maxComment - 22)
  for (let offset = buffer.length - 22; offset >= start; offset -= 1) {
    if (buffer.readUInt32LE(offset) === EOCD_SIGNATURE) return offset
  }
  throw new Error('zip: end of central directory record not found')
}

/**
 * Parse the ZIP central directory.
 * @returns {{entries: Array<{name:string, compressedSize:number, uncompressedSize:number, method:number, localOffset:number}>, zip64:boolean}}
 */
export function parseZipDirectory(buffer) {
  const eocdOffset = findEndOfCentralDirectory(buffer)
  let totalEntries = buffer.readUInt16LE(eocdOffset + 10)
  let centralOffset = buffer.readUInt32LE(eocdOffset + 16)
  let zip64 = false

  if (totalEntries === 0xffff || centralOffset === 0xffffffff) {
    // Look for the ZIP64 end-of-central-directory locator right before the EOCD.
    const locatorOffset = eocdOffset - 20
    if (locatorOffset >= 0 && buffer.readUInt32LE(locatorOffset) === ZIP64_LOCATOR_SIGNATURE) {
      const zip64EocdOffset = Number(buffer.readBigUInt64LE(locatorOffset + 8))
      if (buffer.readUInt32LE(zip64EocdOffset) === ZIP64_EOCD_SIGNATURE) {
        const record = buffer.readBigUInt64LE(zip64EocdOffset + 32) // total entries
        totalEntries = Number(record)
        centralOffset = Number(buffer.readBigUInt64LE(zip64EocdOffset + 48))
        zip64 = true
      }
    }
  }

  const entries = []
  let cursor = centralOffset
  for (let index = 0; index < totalEntries; index += 1) {
    if (cursor + 46 > buffer.length) throw new Error('zip: truncated central directory')
    if (buffer.readUInt32LE(cursor) !== CENTRAL_SIGNATURE) throw new Error('zip: bad central directory entry')
    const method = buffer.readUInt16LE(cursor + 10)
    const compressedSize = buffer.readUInt32LE(cursor + 20)
    const uncompressedSize = buffer.readUInt32LE(cursor + 24)
    const nameLength = buffer.readUInt16LE(cursor + 28)
    const extraLength = buffer.readUInt16LE(cursor + 30)
    const commentLength = buffer.readUInt16LE(cursor + 32)
    const localOffset = buffer.readUInt32LE(cursor + 42)
    const name = buffer.toString('utf8', cursor + 46, cursor + 46 + nameLength)
    entries.push({ name, method, compressedSize, uncompressedSize, localOffset })
    cursor += 46 + nameLength + extraLength + commentLength
  }
  return { entries, zip64 }
}

/** Extract a single entry into a Buffer. */
export function readZipEntry(buffer, entry) {
  const offset = entry.localOffset
  if (offset + 30 > buffer.length) throw new Error(`zip: bad local header for ${entry.name}`)
  if (buffer.readUInt32LE(offset) !== LOCAL_SIGNATURE) throw new Error(`zip: bad local signature for ${entry.name}`)
  const nameLength = buffer.readUInt16LE(offset + 26)
  const extraLength = buffer.readUInt16LE(offset + 28)
  const dataStart = offset + 30 + nameLength + extraLength
  const dataEnd = dataStart + entry.compressedSize
  if (dataEnd > buffer.length) throw new Error(`zip: truncated entry ${entry.name}`)
  const raw = buffer.subarray(dataStart, dataEnd)
  if (entry.method === 0) return Buffer.from(raw)
  if (entry.method === 8) return zlib.inflateRawSync(raw)
  throw new Error(`zip: unsupported compression method ${entry.method} for ${entry.name}`)
}

/**
 * Iterate every entry of a ZIP buffer, calling `visitor(entry, data)`.
 * Stops early when the visitor returns `false`.
 */
export function forEachZipEntry(buffer, visitor, options = {}) {
  const { filter } = options
  const { entries } = parseZipDirectory(buffer)
  let visited = 0
  for (const entry of entries) {
    if (entry.name.endsWith('/')) continue
    if (filter && !filter(entry.name)) continue
    const data = readZipEntry(buffer, entry)
    visited += 1
    const result = visitor(entry, data)
    if (result === false) break
  }
  return visited
}

/** Extract all entries whose names satisfy `filter` into a Map. */
export function extractZipEntries(buffer, filter) {
  const result = new Map()
  forEachZipEntry(
    buffer,
    (entry, data) => {
      result.set(entry.name, data)
    },
    { filter },
  )
  return result
}

/**
 * Generator form of {@link forEachZipEntry}: yields `{entry, data}` one entry
 * at a time so callers can `await`/`yield` between entries.
 */
export function* zipEntries(buffer, options = {}) {
  const { filter } = options
  const { entries } = parseZipDirectory(buffer)
  for (const entry of entries) {
    if (entry.name.endsWith('/')) continue
    if (filter && !filter(entry.name)) continue
    yield { entry, data: readZipEntry(buffer, entry) }
  }
}
