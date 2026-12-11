/**
 * Low-level random-access reads over a `Blob`/`File`.
 *
 * Archives are never fully buffered: the intake layer reads only central
 * directories, headers and the small subset of candidate file bodies it needs.
 */

import { throwIfAborted } from '../errors'

/** Read `[start, end)` from a blob as bytes. */
export async function readBlobRange(blob: Blob, start: number, end: number): Promise<Uint8Array> {
  const safeStart = Math.max(0, Math.min(start, blob.size))
  const safeEnd = Math.max(safeStart, Math.min(end, blob.size))
  const slice = blob.slice(safeStart, safeEnd)
  return new Uint8Array(await slice.arrayBuffer())
}

/** Read the whole blob, failing fast when it exceeds `maxBytes`. */
export async function readWholeBlob(blob: Blob, maxBytes: number, label: string): Promise<Uint8Array> {
  if (blob.size > maxBytes) {
    throw new Error(`${label} is ${blob.size} bytes, above the ${maxBytes} byte budget`)
  }
  return new Uint8Array(await blob.arrayBuffer())
}

/** Iterate a blob as stream chunks, honoring a cancellation signal. */
export async function* streamBlob(
  blob: Blob,
  signal: AbortSignal | undefined,
): AsyncGenerator<Uint8Array> {
  const reader = blob.stream().getReader()
  try {
    for (;;) {
      throwIfAborted(signal)
      const { done, value } = await reader.read()
      if (done) return
      if (value && value.length > 0) yield value
    }
  } finally {
    try {
      reader.releaseLock()
    } catch {
      // Reader may already be released/errored; nothing to do.
    }
  }
}

/** Concatenate byte arrays. */
export function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.length === 0) return b
  if (b.length === 0) return a
  const out = new Uint8Array(a.length + b.length)
  out.set(a, 0)
  out.set(b, a.length)
  return out
}

const utf8 = new TextDecoder('utf-8', { fatal: false })

/** Decode UTF-8 with replacement characters (archives are untrusted). */
export function decodeUtf8(bytes: Uint8Array): string {
  return utf8.decode(bytes)
}

/** Decode a NUL-terminated byte string. */
export function decodeCString(bytes: Uint8Array): string {
  const zero = bytes.indexOf(0)
  return decodeUtf8(zero === -1 ? bytes : bytes.subarray(0, zero))
}
