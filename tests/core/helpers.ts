/**
 * Shared fixture builders for core tests.
 *
 * Archives are produced in-memory (fflate zip / hand-written tar) so tests do
 * not depend on binary fixtures or external tools.
 */

import { gzipSync, zipSync } from 'fflate'

export interface ByteMap {
  [path: string]: string | Uint8Array
}

function toBytes(value: string | Uint8Array): Uint8Array {
  return typeof value === 'string' ? new TextEncoder().encode(value) : value
}

/** Copy bytes into a fresh ArrayBuffer so they satisfy `BlobPart`. */
function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.length)
  copy.set(bytes)
  return copy.buffer
}

/** Create a `File` from a byte map rendered as a zip archive. */
export function createZipFile(entries: ByteMap, name = 'project.zip'): File {
  const zippable: Record<string, Uint8Array> = {}
  for (const [path, value] of Object.entries(entries)) zippable[path] = toBytes(value)
  const bytes = zipSync(zippable)
  return new File([toArrayBuffer(bytes)], name, { type: 'application/zip' })
}

/** Create a `File` from a byte map rendered as an uncompressed tar archive. */
export function createTarFile(entries: ByteMap, name = 'project.tar'): File {
  const bytes = buildTar(entries)
  return new File([toArrayBuffer(bytes)], name, { type: 'application/x-tar' })
}

/** Create a `File` from a byte map rendered as a gzip-compressed tar archive. */
export function createTarGzFile(entries: ByteMap, name = 'project.tar.gz'): File {
  const bytes = gzipSync(buildTar(entries))
  return new File([toArrayBuffer(bytes)], name, { type: 'application/gzip' })
}

/** Create a plain (non-archive) `File`. */
export function createPlainFile(path: string, content: string, relativePath?: string): File {
  const file = new File([new TextEncoder().encode(content)], path.split('/').pop() ?? path, {
    type: 'text/plain',
  })
  if (relativePath !== undefined) {
    Object.defineProperty(file, 'webkitRelativePath', { value: relativePath, configurable: true })
  }
  return file
}

function writeOctal(target: Uint8Array, offset: number, length: number, value: number): void {
  const text = value.toString(8).padStart(length - 1, '0')
  for (let index = 0; index < text.length; index += 1) {
    target[offset + index] = text.charCodeAt(index)
  }
  target[offset + text.length] = 0
}

function header(path: string, size: number, type = '0'): Uint8Array {
  const block = new Uint8Array(512)
  const name = new TextEncoder().encode(path)
  block.set(name.subarray(0, 100), 0)
  writeOctal(block, 100, 8, 0o644)
  writeOctal(block, 108, 8, 0)
  writeOctal(block, 116, 8, 0)
  writeOctal(block, 124, 12, size)
  writeOctal(block, 136, 12, 0)
  block[156] = type.charCodeAt(0)
  const magic = new TextEncoder().encode('ustar\u000000')
  block.set(magic.subarray(0, 8), 257)
  // Compute the checksum with the checksum field treated as spaces.
  for (let index = 148; index < 156; index += 1) block[index] = 0x20
  let checksum = 0
  for (const byte of block) checksum += byte
  writeOctal(block, 148, 8, checksum)
  return block
}

/** Build a ustar archive from a byte map. */
export function buildTar(entries: ByteMap): Uint8Array {
  const chunks: Uint8Array[] = []
  for (const [path, value] of Object.entries(entries)) {
    const bytes = toBytes(value)
    chunks.push(header(path, bytes.length))
    chunks.push(bytes)
    const padding = (512 - (bytes.length % 512)) % 512
    if (padding > 0) chunks.push(new Uint8Array(padding))
  }
  chunks.push(new Uint8Array(1024))
  let total = 0
  for (const chunk of chunks) total += chunk.length
  const output = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    output.set(chunk, offset)
    offset += chunk.length
  }
  return output
}

/** Replace bytes at a position inside a tar archive (for corruption tests). */
export function corruptTarByte(bytes: Uint8Array, index: number, value = 0xff): Uint8Array {
  const copy = new Uint8Array(bytes)
  copy[index] = value
  return copy
}

/** Flip the "encrypted" flag on every zip central-directory entry (for tests). */
export function markZipEntriesEncrypted(bytes: Uint8Array): Uint8Array {
  const copy = new Uint8Array(bytes)
  const view = new DataView(copy.buffer)
  for (let offset = 0; offset + 46 <= copy.length; offset += 1) {
    if (view.getUint32(offset, true) !== 0x02014b50) continue
    const flags = view.getUint16(offset + 8, true)
    view.setUint16(offset + 8, flags | 0x0001, true)
  }
  return copy
}

/** Build a tar entry using a GNU long-name ('L') header, without changing the archive size. */
export function buildTarWithLongName(longPath: string, content: string): Uint8Array {
  const shortName = longPath.split('/').pop() ?? 'file'
  const body = new TextEncoder().encode(content)
  const nameBytes = new TextEncoder().encode(longPath)
  const build = (path: string, size: number, type: string): Uint8Array => {
    const block = new Uint8Array(512)
    block.set(new TextEncoder().encode(path).subarray(0, 100), 0)
    writeOctal(block, 100, 8, 0o644)
    writeOctal(block, 108, 8, 0)
    writeOctal(block, 116, 8, 0)
    writeOctal(block, 124, 12, size)
    writeOctal(block, 136, 12, 0)
    block[156] = type.charCodeAt(0)
    block.set(new TextEncoder().encode('ustar\u000000').subarray(0, 8), 257)
    for (let index = 148; index < 156; index += 1) block[index] = 0x20
    let checksum = 0
    for (const byte of block) checksum += byte
    writeOctal(block, 148, 8, checksum)
    return block
  }
  const chunks: Uint8Array[] = []
  chunks.push(build('././@LongLink', nameBytes.length + 1, 'L'))
  const nameChunk = new Uint8Array(512)
  nameChunk.set(nameBytes, 0)
  nameChunk[nameBytes.length] = 0
  chunks.push(nameChunk)
  chunks.push(build(shortName, body.length, '0'))
  chunks.push(body)
  const padding = (512 - (body.length % 512)) % 512
  if (padding > 0) chunks.push(new Uint8Array(padding))
  chunks.push(new Uint8Array(1024))
  let total = 0
  for (const chunk of chunks) total += chunk.length
  const output = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    output.set(chunk, offset)
    offset += chunk.length
  }
  return output
}

/** Wrap raw bytes into a File. */
export function createFileFromBytes(bytes: Uint8Array, name: string, type = 'application/octet-stream'): File {
  return new File([toArrayBuffer(bytes)], name, { type })
}
