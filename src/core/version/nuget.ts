/**
 * NuGet version ordering (`NuGet.Versioning.NuGetVersion`):
 *
 *   major.minor.patch[.revision][-prerelease][+metadata]
 *
 * Release components are compared numerically (missing parts are zero, up to
 * four components are allowed; a fifth component is treated leniently).
 * Prerelease labels are compared SemVer 2.0 style: dot separated identifiers,
 * numeric identifiers numerically, alphanumeric identifiers case-insensitively
 * lexicographically, numeric identifiers always lower than alphanumeric ones,
 * and any prerelease version lower than the plain release.  Build metadata is
 * ignored.
 *
 * Unparseable input falls back to the generic comparator; never throws.
 */

import { compareGenericVersions } from './generic'

export interface ParsedNuGet {
  release: number[]
  prerelease: string[]
  metadata: string[]
}

const NUGET_RE = /^[v=\s]*(\d+(?:\.\d+)*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\s*$/

/** Parse a NuGet version string. */
export function parseNuGet(version: string): ParsedNuGet | null {
  const raw = String(version ?? '').trim()
  if (!raw) return null
  const match = NUGET_RE.exec(raw)
  if (!match) return null
  const releaseParts = (match[1] as string).split('.')
  if (releaseParts.length > 4) return null
  const release = releaseParts.map((part) => {
    const value = Number.parseInt(part, 10)
    return Number.isFinite(value) ? value : 0
  })
  while (release.length < 4) release.push(0)
  const prerelease = match[2] ? match[2].toLowerCase().split('.') : []
  const metadata = match[3] ? match[3].toLowerCase().split('.') : []
  return { release, prerelease, metadata }
}

function compareRelease(a: number[], b: number[]): number {
  const limit = Math.max(a.length, b.length)
  for (let i = 0; i < limit; i += 1) {
    const left = a[i] ?? 0
    const right = b[i] ?? 0
    if (left !== right) return left < right ? -1 : 1
  }
  return 0
}

function comparePrerelease(a: string[], b: string[]): number {
  if (a.length === 0 && b.length === 0) return 0
  if (a.length === 0) return 1
  if (b.length === 0) return -1
  const limit = Math.min(a.length, b.length)
  for (let i = 0; i < limit; i += 1) {
    const left = a[i] as string
    const right = b[i] as string
    const leftNumeric = /^\d+$/.test(left)
    const rightNumeric = /^\d+$/.test(right)
    if (leftNumeric && rightNumeric) {
      const l = Number.parseInt(left, 10)
      const r = Number.parseInt(right, 10)
      if (l !== r) return l < r ? -1 : 1
      continue
    }
    if (leftNumeric) return -1
    if (rightNumeric) return 1
    if (left !== right) return left < right ? -1 : 1
  }
  if (a.length === b.length) return 0
  return a.length < b.length ? -1 : 1
}

/** Compare two parsed NuGet versions. */
export function compareParsedNuGet(a: ParsedNuGet, b: ParsedNuGet): number {
  const release = compareRelease(a.release, b.release)
  if (release !== 0) return release
  return comparePrerelease(a.prerelease, b.prerelease)
}

/** Compare two NuGet version strings (never throws). */
export function compareNuGetVersions(a: string, b: string): number {
  const left = parseNuGet(a)
  const right = parseNuGet(b)
  if (left && right) return compareParsedNuGet(left, right)
  return compareGenericVersions(a, b)
}
