/**
 * RubyGems version ordering (`Gem::Version`), also used by CocoaPods
 * (which vendors RubyGems' version class).
 *
 * This mirrors the modern RubyGems algorithm:
 *   1. `-` is normalized to `.pre.`.
 *   2. `canonical_segments()` removes trailing `.`/`0` runs and, for
 *      prereleases, the zero run directly before the first letter
 *      (`1.0.0.pre` -> `1.pre`, `1.0.0` -> `1`).
 *   3. Segments are compared pairwise; alphabetic segments sort before numeric
 *      segments, which is what makes `1.0.0.pre < 1.0.0` and
 *      `1.0.0.rc1 < 1.0.0` work.
 *   4. When one segment list is a prefix of the other, remaining alphabetic
 *      segments make the version smaller and remaining non-zero numeric
 *      segments make it larger (trailing zero runs are insignificant).
 *
 * Unparseable input falls back to the generic comparator; this module never
 * throws.
 */

import { compareGenericVersions } from './generic'

type GemSegment = number | string

/** Tokenize a RubyGems version into numeric/string segments (raw segments). */
export function gemSegments(version: string): GemSegment[] {
  const text = String(version ?? '')
    .trim()
    .toLowerCase()
    .replace(/-/g, '.pre.')
  return partitionSegments(text)
}

function partitionSegments(text: string): GemSegment[] {
  const segments: GemSegment[] = []
  const regex = /[0-9]+|[a-z]+/g
  let match: RegExpExecArray | null
  while ((match = regex.exec(text)) !== null) {
    const token = match[0]
    if (/^\d/.test(token)) {
      const value = Number.parseInt(token, 10)
      segments.push(Number.isFinite(value) ? value : 0)
    } else {
      segments.push(token)
    }
  }
  return segments
}

/** True when the version contains letters (RubyGems `prerelease?`). */
export function isGemPrerelease(version: string): boolean {
  return /[a-z]/i.test(String(version ?? ''))
}

/**
 * RubyGems `canonical_segments`: the array used for equality and ordering.
 * Trailing zero runs and zero runs before the first prerelease letter are
 * removed.
 */
export function canonicalGemSegments(version: string): GemSegment[] {
  let canonical = String(version ?? '')
    .trim()
    .toLowerCase()
    .replace(/-/g, '.pre.')
  // Remove trailing `.`/`0` runs anchored on a letter or a dot.
  canonical = canonical.replace(/(?<=[a-z.])[.0]+$/i, '')
  // Remove the zero run before the first letter of a prerelease version.
  if (isGemPrerelease(canonical)) {
    canonical = canonical.replace(/(?<=\.|^)[.0]+(?=[a-z])/i, '')
  }
  return partitionSegments(canonical)
}

function isStringSegment(segment: GemSegment | undefined): segment is string {
  return typeof segment === 'string'
}

/**
 * Compare two canonical segment arrays following RubyGems' `<=>` end handling.
 */
function compareGemSegmentArrays(left: GemSegment[], right: GemSegment[]): number {
  const limit = Math.min(left.length, right.length)
  let i = 0
  while (i < limit) {
    const lhs = left[i] as GemSegment
    const rhs = right[i] as GemSegment
    i += 1
    if (lhs === rhs) continue
    if (isStringSegment(lhs) && typeof rhs === 'number') return -1
    if (typeof lhs === 'number' && isStringSegment(rhs)) return 1
    return (lhs as number | string) < (rhs as number | string) ? -1 : 1
  }
  const leftRest = left[i]
  if (leftRest === undefined) {
    for (; i < right.length; i += 1) {
      const rhs = right[i] as GemSegment
      if (isStringSegment(rhs)) return 1
      if (rhs !== 0) return -1
    }
  } else {
    for (; i < left.length; i += 1) {
      const lhs = left[i] as GemSegment
      if (isStringSegment(lhs)) return -1
      if (lhs !== 0) return 1
    }
  }
  return 0
}

/** Compare two RubyGems/CocoaPods version strings (never throws). */
export function compareGemVersions(a: string, b: string): number {
  const leftRaw = String(a ?? '').trim()
  const rightRaw = String(b ?? '').trim()
  if (leftRaw === rightRaw) return 0
  try {
    const left = canonicalGemSegments(leftRaw)
    const right = canonicalGemSegments(rightRaw)
    if (left.length === 0 || right.length === 0) {
      if (left.length === 0 && right.length === 0) return 0
      return compareGenericVersions(leftRaw, rightRaw)
    }
    return compareGemSegmentArrays(left, right)
  } catch {
    return compareGenericVersions(leftRaw, rightRaw)
  }
}
