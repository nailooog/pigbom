/**
 * Shared export helpers: hashes, SPDX ids and license expressions.
 */

import type { BomHash, BomLicense } from '@/types'

const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'

/** Decode standard base64 to bytes without relying on DOM/Node globals. */
export function base64ToBytes(value: string): Uint8Array | null {
  const normalized = value.replace(/=+$/, '').replace(/\s+/g, '')
  if (normalized.length === 0 || !/^[A-Za-z0-9+/]+$/.test(normalized)) {
    if (normalized === '') return new Uint8Array(0)
    return null
  }
  const outputLength = Math.floor((normalized.length * 3) / 4)
  const bytes = new Uint8Array(outputLength)
  let buffer = 0
  let bits = 0
  let position = 0
  for (const char of normalized) {
    const index = BASE64_ALPHABET.indexOf(char)
    if (index === -1) return null
    buffer = (buffer << 6) | index
    bits += 6
    if (bits >= 8) {
      bits -= 8
      bytes[position] = (buffer >> bits) & 0xff
      position += 1
    }
  }
  return bytes.subarray(0, position)
}

/** Render bytes as lowercase hex (used for CycloneDX/SPDX hash values). */
export function bytesToHex(bytes: Uint8Array): string {
  let hex = ''
  for (const byte of bytes) hex += byte.toString(16).padStart(2, '0')
  return hex
}

/**
 * Normalize a BOM hash to a hex digest. Integrity strings carry base64 SRI
 * payloads; hex digests are kept as-is. Returns `null` for unusable values.
 */
export function hashToHex(hash: BomHash): string | null {
  const content = hash.content.trim()
  if (!content) return null
  if (/^[0-9a-f]+$/i.test(content)) {
    const length = content.length
    if (hash.alg === 'sha512' && length !== 128) return null
    if (hash.alg === 'sha256' && length !== 64) return null
    if (hash.alg === 'sha1' && length !== 40) return null
    if (hash.alg === 'md5' && length !== 32) return null
    return content.toLowerCase()
  }
  const bytes = base64ToBytes(content)
  if (!bytes || bytes.length === 0) return null
  const expected = { sha1: 20, sha256: 32, sha512: 64, md5: 16 }[hash.alg as 'sha1' | 'sha256' | 'sha512' | 'md5']
  if (expected !== undefined && bytes.length !== expected) return null
  return bytesToHex(bytes)
}

const CYCLONEDX_ALG: Record<BomHash['alg'], string | null> = {
  sha1: 'SHA-1',
  sha256: 'SHA-256',
  sha512: 'SHA-512',
  md5: 'MD5',
  unknown: null,
}

/** CycloneDX hash algorithm name, or null when it must be skipped. */
export function cyclonedxHashAlg(alg: BomHash['alg']): string | null {
  return CYCLONEDX_ALG[alg]
}

const SPDX_ALG: Record<BomHash['alg'], string | null> = {
  sha1: 'SHA1',
  sha256: 'SHA256',
  sha512: 'SHA512',
  md5: 'MD5',
  unknown: null,
}

/** SPDX checksum algorithm name, or null when it must be skipped. */
export function spdxChecksumAlg(alg: BomHash['alg']): string | null {
  return SPDX_ALG[alg]
}

/** Build an SPDX license expression from BOM licenses (or NOASSERTION). */
export function spdxLicenseExpression(licenses: readonly BomLicense[]): string {
  const parts: string[] = []
  for (const license of licenses) {
    const value = license.id ?? license.name
    if (!value) continue
    const requiresParens = /\s(AND|OR|WITH)\s/.test(value) || value.includes('(')
    parts.push(requiresParens ? `(${value})` : value)
  }
  if (parts.length === 0) return 'NOASSERTION'
  return parts.join(' AND ')
}

const SPDX_ID_UNSAFE = /[^A-Za-z0-9.-]+/g

/** Stable, SPDX-2.3-valid element id derived from a component ref. */
export function spdxIdFor(ref: string, used: Set<string>): string {
  let base = ref.replace(/^urn:pigbom:/, '').replace(/^pkg:/, '')
  base = base.replace(SPDX_ID_UNSAFE, '-').replace(/^-+|-+$/g, '')
  if (base.length === 0) base = 'component'
  if (/^[^A-Za-z0-9]/.test(base)) base = `pkg-${base}`
  let candidate = `SPDXRef-Package-${base}`.slice(0, 180)
  let suffix = 2
  while (used.has(candidate)) {
    candidate = `SPDXRef-Package-${base.slice(0, 170)}-${suffix}`
    suffix += 1
  }
  used.add(candidate)
  return candidate
}

/** UUID v4 string, using the platform RNG when available. */
export function uuidV4(): string {
  const cryptoApi = globalThis.crypto as { randomUUID?: () => string } | undefined
  if (cryptoApi && typeof cryptoApi.randomUUID === 'function') return cryptoApi.randomUUID()
  const bytes = new Uint8Array(16)
  const cryptoApi2 = globalThis.crypto as { getRandomValues?: (array: Uint8Array) => Uint8Array } | undefined
  if (cryptoApi2 && typeof cryptoApi2.getRandomValues === 'function') {
    cryptoApi2.getRandomValues(bytes)
  } else {
    for (let index = 0; index < bytes.length; index += 1) bytes[index] = Math.floor(Math.random() * 256)
  }
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80
  const hex = bytesToHex(bytes)
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`
}
