/**
 * Dotted numeric version ordering used by CRAN (R packages) and Hackage
 * (Haskell).  Both ecosystems publish versions that are simply numeric
 * components separated by dots; R additionally allows a single dash
 * (`1.2-3`, meaning `1.2.3`).
 *
 * Components are compared numerically and missing trailing components are
 * treated as zero (`1.2` == `1.2.0`).  Letter suffixes such as CRAN's
 * development versions (`1.2.3.9000`) and Hackage's `1.2.3.1` work; anything
 * with alphabetic text falls back to the generic comparator.
 */

import { compareGenericVersions } from './generic'

/** Tokenize a dotted numeric version; returns null when non-numeric text is found. */
export function parseDottedNumeric(version: string): number[] | null {
  const text = String(version ?? '')
    .trim()
    .replace(/^r[-_]?/i, '')
    .replace(/-/g, '.')
  if (!text) return null
  const parts = text.split('.')
  const result: number[] = []
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null
    const value = Number.parseInt(part, 10)
    result.push(Number.isFinite(value) ? value : 0)
  }
  return result
}

/** Compare two dotted numeric versions (padded with zeros); never throws. */
export function compareDottedNumericVersions(a: string, b: string): number {
  const left = parseDottedNumeric(a)
  const right = parseDottedNumeric(b)
  if (!left || !right) return compareGenericVersions(a, b)
  const limit = Math.max(left.length, right.length)
  for (let i = 0; i < limit; i += 1) {
    const l = left[i] ?? 0
    const r = right[i] ?? 0
    if (l !== r) return l < r ? -1 : 1
  }
  return 0
}
