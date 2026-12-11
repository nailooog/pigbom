/**
 * Gzip decompression as an async chunk stream.
 *
 * Uses the platform `DecompressionStream('gzip')` when available (all modern
 * browsers + Node 18+) so `.tar.gz` archives stream with bounded memory. On
 * ancient runtimes we fall back to `fflate.gunzipSync` over a size-capped
 * buffer.
 */

import { gunzipSync } from 'fflate'
import { throwIfAborted } from '../errors'
import { readWholeBlob } from './read'

const FALLBACK_MAX_COMPRESSED_BYTES = 1024 * 1024 * 1024

export function supportsDecompressionStream(): boolean {
  return typeof DecompressionStream !== 'undefined'
}

/** Yield decompressed gzip chunks from a blob, honoring cancellation. */
export async function* gunzipChunks(
  blob: Blob,
  signal: AbortSignal | undefined,
): AsyncGenerator<Uint8Array> {
  if (supportsDecompressionStream()) {
    const decompressed = blob.stream().pipeThrough(new DecompressionStream('gzip'))
    const reader = decompressed.getReader()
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
        // Already released by cancellation; ignore.
      }
    }
  }
  throwIfAborted(signal)
  const compressed = await readWholeBlob(blob, FALLBACK_MAX_COMPRESSED_BYTES, 'gzip input')
  let plain: Uint8Array
  try {
    plain = gunzipSync(compressed)
  } catch (error) {
    throw new Error(`gzip decompression failed: ${error instanceof Error ? error.message : String(error)}`)
  }
  if (plain.length > 0) yield plain
}

/** True when the byte stream begins with the gzip magic number. */
export function hasGzipMagic(head: Uint8Array): boolean {
  return head.length >= 2 && head[0] === 0x1f && head[1] === 0x8b
}
