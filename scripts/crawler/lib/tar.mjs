/**
 * Minimal tar.gz reader for the GitHub codeload archives used by the
 * ecosystem advisory databases (RustSec, PyPA, RubySec, FriendsOfPHP,
 * Go vulndb).
 *
 * Only ustar/GNU tar archives are needed; PAX extended headers (`x`/`g`) and
 * GNU long-name headers (`L`) are handled so that long repository paths work.
 * Entries are yielded as buffers, which is acceptable for these sources
 * (largest archive is the ~20 MiB Go vulndb tarball).
 */

import zlib from 'node:zlib'

function readString(buffer, offset, length) {
  const slice = buffer.subarray(offset, offset + length)
  const end = slice.indexOf(0)
  return (end === -1 ? slice : slice.subarray(0, end)).toString('utf8')
}

function parseOctal(buffer, offset, length) {
  const slice = buffer.subarray(offset, offset + length)
  if (slice.length === 0) return 0
  // GNU base-256 encoding for large values.
  if ((slice[0] & 0x80) !== 0) {
    let value = 0
    for (let i = 0; i < slice.length; i += 1) {
      const byte = i === 0 ? slice[i] & 0x7f : slice[i]
      value = value * 256 + byte
    }
    return value
  }
  const text = slice.toString('ascii').replace(/\0.*$/, '').trim()
  if (!text) return 0
  const value = Number.parseInt(text, 8)
  return Number.isFinite(value) ? value : 0
}

function parsePaxRecords(buffer) {
  const records = {}
  let offset = 0
  while (offset < buffer.length) {
    const space = buffer.indexOf(0x20, offset)
    if (space === -1) break
    const length = Number.parseInt(buffer.toString('ascii', offset, space), 10)
    if (!Number.isFinite(length) || length <= 0) break
    const record = buffer.toString('utf8', offset, offset + length - 1)
    const equals = record.indexOf('=')
    if (equals !== -1) {
      const key = record.slice(space - offset + 1, equals)
      records[key] = record.slice(equals + 1)
    }
    offset += length
  }
  return records
}

/**
 * Iterate files of a tar.gz buffer.
 * @param {Buffer} gzipped
 * @param {(name: string, data: Buffer) => (boolean|void)} visitor return false to stop
 * @param {{filter?: (name:string)=>boolean}} [options]
 */
export function forEachTarGzEntry(gzipped, visitor, options = {}) {
  const buffer = zlib.gunzipSync(gzipped)
  const { filter } = options
  let offset = 0
  let longName = null
  let paxPath = null
  let visited = 0
  while (offset + 512 <= buffer.length) {
    const header = buffer.subarray(offset, offset + 512)
    const empty = header.every((byte) => byte === 0)
    if (empty) break
    const name = readString(header, 0, 100)
    const prefix = readString(header, 345, 155)
    const size = parseOctal(header, 124, 12)
    const type = String.fromCharCode(header[156] || 0x30)
    const dataStart = offset + 512
    const dataEnd = Math.min(dataStart + size, buffer.length)
    const data = buffer.subarray(dataStart, dataEnd)
    offset = dataStart + Math.ceil(size / 512) * 512

    if (type === 'x') {
      const records = parsePaxRecords(data)
      paxPath = records.path ?? null
      continue
    }
    if (type === 'g') continue
    if (type === 'L') {
      longName = data.toString('utf8').replace(/\0+$/, '')
      continue
    }
    if (type !== '0' && type !== '\0' && type !== '7' && type !== '1' && type !== '2') {
      // Directories ('5'), links, device nodes, etc.
      if (type === '5') longName = null
      paxPath = null
      continue
    }
    if (type === '1' || type === '2') {
      longName = null
      paxPath = null
      continue
    }
    let entryName = name
    if (paxPath) entryName = paxPath
    else if (longName) entryName = longName
    else if (prefix) entryName = `${prefix}/${name}`
    longName = null
    paxPath = null
    if (!entryName) continue
    if (filter && !filter(entryName)) continue
    visited += 1
    const result = visitor(entryName, Buffer.from(data))
    if (result === false) break
  }
  return visited
}
