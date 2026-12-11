/**
 * Container detection for uploaded files: extension hint + magic bytes.
 */

import { hasGzipMagic } from './gzip'
import { looksLikeTarHeader } from './tar'
import { hasZipMagic } from './zip'

export type ContainerKind =
  | 'zip'
  | 'tar'
  | 'gzip'
  | 'bzip2'
  | 'xz'
  | 'zstd'
  | '7z'
  | 'rar'
  | 'plain'

export interface DetectedContainer {
  kind: ContainerKind
  /** The file name claims to be an archive (used to reject corrupt archives). */
  declaredArchive: boolean
  /** `.tar.gz`/`.tgz` — gzip payload is expected to be a tar stream. */
  expectedTarGzip: boolean
}

/** Read up to 512 bytes for sniffing. */
async function readHead(blob: Blob): Promise<Uint8Array> {
  const slice = blob.slice(0, Math.min(blob.size, 512))
  return new Uint8Array(await slice.arrayBuffer())
}

function startsWith(head: Uint8Array, bytes: readonly number[]): boolean {
  if (head.length < bytes.length) return false
  return bytes.every((byte, index) => head[index] === byte)
}

function extensionInfo(name: string): { declaredArchive: boolean; expectedTarGzip: boolean } {
  const lower = name.toLowerCase()
  const expectedTarGzip = lower.endsWith('.tar.gz') || lower.endsWith('.tgz') || lower.endsWith('.gz')
  const declaredArchive =
    expectedTarGzip ||
    lower.endsWith('.zip') ||
    lower.endsWith('.tar') ||
    lower.endsWith('.tar.bz2') ||
    lower.endsWith('.tbz') ||
    lower.endsWith('.tbz2') ||
    lower.endsWith('.tar.xz') ||
    lower.endsWith('.txz') ||
    lower.endsWith('.bz2') ||
    lower.endsWith('.xz') ||
    lower.endsWith('.zst') ||
    lower.endsWith('.7z') ||
    lower.endsWith('.rar')
  return { declaredArchive, expectedTarGzip }
}

/** Sniff the container kind of an uploaded file. */
export async function detectContainer(file: Blob, name: string): Promise<DetectedContainer> {
  const head = await readHead(file)
  const extension = extensionInfo(name)
  const base = { declaredArchive: extension.declaredArchive, expectedTarGzip: extension.expectedTarGzip }

  if (hasZipMagic(head)) return { kind: 'zip', ...base }
  if (hasGzipMagic(head)) return { kind: 'gzip', ...base }
  if (startsWith(head, [0x42, 0x5a, 0x68])) return { kind: 'bzip2', ...base }
  if (startsWith(head, [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])) return { kind: 'xz', ...base }
  if (startsWith(head, [0x28, 0xb5, 0x2f, 0xfd])) return { kind: 'zstd', ...base }
  if (startsWith(head, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return { kind: '7z', ...base }
  if (startsWith(head, [0x52, 0x61, 0x72, 0x21])) return { kind: 'rar', ...base }
  if (looksLikeTarHeader(head)) return { kind: 'tar', ...base }
  return { kind: 'plain', ...base }
}

/** Human message for unsupported archive containers. */
export function unsupportedContainerMessage(kind: ContainerKind): string {
  switch (kind) {
    case 'bzip2':
      return 'bzip2 archives are not supported; please upload a .zip, .tar or .tar.gz file'
    case 'xz':
      return 'xz archives are not supported; please upload a .zip, .tar or .tar.gz file'
    case 'zstd':
      return 'zstd archives are not supported; please upload a .zip, .tar or .tar.gz file'
    case '7z':
      return '7z archives are not supported; please extract and upload a .zip or .tar.gz file'
    case 'rar':
      return 'rar archives are not supported; please extract and upload a .zip or .tar.gz file'
    default:
      return 'unsupported archive format'
  }
}
