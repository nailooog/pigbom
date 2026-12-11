/**
 * Streaming POSIX/GNU tar parser.
 *
 * The parser is fed arbitrary-sized chunks and never buffers a whole file:
 * headers are parsed in 512-byte blocks and bodies are streamed to a consumer.
 * Only capture-selected entries (manifests) are materialized, everything else
 * is skipped by advancing offsets, so a multi-gigabyte tarball costs O(chunk)
 * memory.
 *
 * Supported: ustar prefix, GNU long names (typeflag 'L'), PAX extended headers
 * ('x'/'g'), GNU base-256 sizes, hard links as entries. Symlinks are ignored on
 * purpose (following them inside an untrusted archive is a security risk).
 */

import { concatBytes, decodeCString, decodeUtf8 } from './read'

const BLOCK = 512
const MAX_EXTENDED_HEADER_BYTES = 4 * 1024 * 1024

export class TarFormatError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'TarFormatError'
  }
}

export interface TarSink {
  /** Called for each regular file entry; return true to capture its body. */
  onEntry(path: string, size: number): boolean
  /** Called with body chunks while capturing. */
  onData(chunk: Uint8Array): void
  /** Called when a captured entry is complete. */
  onEntryEnd(): void
  /** Non-fatal parser problems (bad header, oversized header, ...). */
  onWarning(message: string): void
}

type ParserState = 'header' | 'body' | 'skip' | 'extended' | 'done'

function parseOctalField(bytes: Uint8Array): number {
  let text = ''
  for (const byte of bytes) {
    if (byte === 0) break
    if (byte === 0x20 && text.length === 0) continue
    text += String.fromCharCode(byte)
  }
  text = text.trim()
  if (text === '') return 0
  const value = Number.parseInt(text, 8)
  return Number.isFinite(value) ? value : 0
}

function parseSizeField(bytes: Uint8Array): number {
  if (bytes.length > 0 && ((bytes[0] ?? 0) & 0x80) !== 0) {
    // GNU base-256 encoding.
    if (((bytes[0] ?? 0) & 0x40) !== 0) return Number.NaN
    let value = 0
    for (let index = 1; index < bytes.length; index += 1) {
      value = value * 256 + (bytes[index] ?? 0)
    }
    return value
  }
  return parseOctalField(bytes)
}

function isZeroBlock(block: Uint8Array): boolean {
  for (const byte of block) {
    if (byte !== 0) return false
  }
  return true
}

function checksumIsValid(block: Uint8Array): boolean {
  const expected = parseOctalField(block.subarray(148, 156))
  if (expected === 0) return false
  let unsigned = 0
  let signed = 0
  for (let index = 0; index < BLOCK; index += 1) {
    const byte = block[index] ?? 0
    if (index >= 148 && index < 156) {
      unsigned += 0x20
      signed += 0x20
    } else {
      unsigned += byte
      signed += byte < 128 ? byte : byte - 256
    }
  }
  return expected === unsigned || expected === signed
}

export interface TarHeader {
  name: string
  size: number
  type: string
}

function parseHeader(block: Uint8Array): TarHeader {
  if (!checksumIsValid(block)) throw new TarFormatError('tar header checksum mismatch')
  let name = decodeCString(block.subarray(0, 100))
  const prefix = decodeCString(block.subarray(345, 500))
  const magic = decodeUtf8(block.subarray(257, 263))
  if (prefix && magic.startsWith('ustar')) name = `${prefix}/${name}`
  const size = parseSizeField(block.subarray(124, 136))
  if (!Number.isFinite(size) || size < 0) throw new TarFormatError('tar header has an invalid size')
  const typeByte = block[156] ?? 0
  const type = typeByte === 0 ? '0' : String.fromCharCode(typeByte)
  return { name, size, type }
}

function parsePaxRecords(bytes: Uint8Array): Record<string, string> {
  const records: Record<string, string> = {}
  const text = decodeUtf8(bytes)
  let cursor = 0
  while (cursor < text.length) {
    const space = text.indexOf(' ', cursor)
    if (space === -1) break
    const length = Number.parseInt(text.slice(cursor, space), 10)
    if (!Number.isFinite(length) || length <= 0 || cursor + length > text.length) break
    const record = text.slice(space + 1, cursor + length - 1)
    const equals = record.indexOf('=')
    if (equals > 0) records[record.slice(0, equals)] = record.slice(equals + 1)
    cursor += length
  }
  return records
}

function joinChunks(chunks: readonly Uint8Array[]): Uint8Array {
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

export class TarParser {
  private buffer: Uint8Array = new Uint8Array(0)
  private position = 0
  private state: ParserState = 'header'
  private bodyRemaining = 0
  private paddingRemaining = 0
  private pendingPath: string | null = null
  private pendingSize: number | null = null
  private extendedKind: 'L' | 'x' | 'g' = 'x'
  private extendedPadded = 0
  private extendedChunks: Uint8Array[] = []
  private entryCount = 0

  constructor(
    private readonly sink: TarSink,
    private readonly maxCaptureBytes: number,
  ) {}

  get entries(): number {
    return this.entryCount
  }

  /** Feed one decompressed chunk. Throws `TarFormatError` on unrecoverable input. */
  push(chunk: Uint8Array): void {
    if (chunk.length === 0) return
    this.append(chunk)
    for (;;) {
      const state: ParserState = this.state
      if (state === 'done') return
      if (state === 'header') {
        if (this.available() < BLOCK) return
        this.consumeHeader(this.take(BLOCK))
        continue
      }
      if (state === 'extended') {
        if (this.available() < this.extendedPadded) return
        this.finishExtended(this.take(this.extendedPadded))
        continue
      }
      if (state === 'skip') {
        const skip = Math.min(this.paddingRemaining, this.available())
        this.position += skip
        this.paddingRemaining -= skip
        if (this.paddingRemaining > 0) return
        this.state = 'header'
        continue
      }
      // Body state: stream the payload, then skip block padding.
      if (this.bodyRemaining > 0) {
        const take = Math.min(this.bodyRemaining, this.available())
        if (take > 0) {
          const data = this.take(take)
          this.bodyRemaining -= take
          this.sink.onData(data)
        }
        if (this.bodyRemaining > 0) return
        continue
      }
      const padding = Math.min(this.paddingRemaining, this.available())
      this.position += padding
      this.paddingRemaining -= padding
      if (this.paddingRemaining > 0) return
      this.sink.onEntryEnd()
      this.state = 'header'
    }
  }

  /** Signal end of stream. Returns false when the archive ended mid-entry. */
  end(): boolean {
    if (this.state === 'header' || this.state === 'done') return true
    this.sink.onWarning('archive ended in the middle of a tar entry')
    return false
  }

  private available(): number {
    return this.buffer.length - this.position
  }

  private take(length: number): Uint8Array {
    const view = this.buffer.subarray(this.position, this.position + length)
    this.position += length
    return view
  }

  private append(chunk: Uint8Array): void {
    this.buffer = concatBytes(this.buffer.subarray(this.position), chunk)
    this.position = 0
  }

  private consumeHeader(block: Uint8Array): void {
    if (isZeroBlock(block)) {
      this.state = 'done'
      return
    }
    const header = parseHeader(block)
    const padded = Math.ceil(header.size / BLOCK) * BLOCK
    this.entryCount += 1
    if (header.type === '5') {
      // Directory entry: no body.
      return
    }
    if (header.type === 'L') {
      if (header.size > MAX_EXTENDED_HEADER_BYTES) throw new TarFormatError('GNU long name is too large')
      this.startExtended('L', padded)
      return
    }
    if (header.type === 'x' || header.type === 'g') {
      if (header.size > MAX_EXTENDED_HEADER_BYTES) throw new TarFormatError('PAX header is too large')
      this.startExtended(header.type, padded)
      return
    }
    if (header.type === '1') {
      // Hard link: no body, target is not materialized.
      return
    }
    if (header.type === '2' || header.type === '3' || header.type === '4' || header.type === '6') {
      // Symlinks / devices / FIFOs: never materialized.
      this.state = 'skip'
      this.paddingRemaining = padded
      return
    }
    if (header.type !== '0' && header.type !== '7') {
      // Unknown type: treat as a regular file body to stay block-aligned.
    }
    const path = this.pendingPath ?? header.name
    const size = this.pendingSize ?? header.size
    this.pendingPath = null
    this.pendingSize = null
    this.paddingRemaining = padded
    this.bodyRemaining = size
    this.state = 'skip'
    if (size > this.maxCaptureBytes) {
      this.sink.onWarning(`entry "${path}" is too large to inspect (${size} bytes)`)
      return
    }
    if (this.sink.onEntry(path, size)) {
      this.state = 'body'
      // The body is consumed through `bodyRemaining`; only the block padding is
      // skipped through `paddingRemaining` afterwards.
      this.paddingRemaining = padded - size
    }
  }

  private startExtended(kind: 'L' | 'x' | 'g', padded: number): void {
    this.state = 'extended'
    this.extendedKind = kind
    this.extendedPadded = padded
    this.extendedChunks = []
  }

  private finishExtended(body: Uint8Array): void {
    const base = joinChunks(this.extendedChunks)
    const combined = body.length > 0 ? concatBytes(base, body) : base
    this.extendedChunks = []
    if (this.extendedKind === 'L') {
      this.pendingPath = decodeCString(combined.subarray(0, Math.min(combined.length, 100 * 1024))).replace(
        /\0+$/,
        '',
      )
    } else if (this.extendedKind === 'x') {
      const records = parsePaxRecords(combined)
      if (records.path) this.pendingPath = records.path
      if (records.size) {
        const size = Number.parseInt(records.size, 10)
        if (Number.isFinite(size) && size >= 0) this.pendingSize = size
      }
    }
    this.state = 'header'
  }
}

/** Quick probe for a POSIX/GNU tar header (checksum-validated). */
export function looksLikeTarHeader(block: Uint8Array): boolean {
  if (block.length < BLOCK) return false
  try {
    return checksumIsValid(block)
  } catch {
    return false
  }
}
