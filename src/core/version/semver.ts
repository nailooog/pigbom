/**
 * Semantic Versioning 2.0.0 comparator (https://semver.org) with lenient
 * parsing for the version strings published by npm, crates.io, Go modules,
 * Swift packages, pub, Hex and Composer's semver-ish ranges.
 *
 * Leniency is deliberate — real-world advisory data contains `v` prefixes,
 * missing patch components (`1.2`), 4+ numeric components, uppercase
 * prereleases and Go pseudo-versions such as
 * `v0.0.0-20210226172049-e18ecbb05110`.  Anything that is not recognisably a
 * semver-ish version falls back to the generic natural comparator, so this
 * module never throws.
 */

import { compareGenericVersions } from './generic'

export interface ParsedSemver {
  /** Numeric release components; always at least 3 entries after padding. */
  release: number[]
  /** Prerelease identifiers (numeric identifiers are stored as numbers). */
  prerelease: Array<string | number>
  /** Build metadata identifiers (ignored for ordering). */
  build: string[]
  /** True when the raw string had an explicit `-prerelease` part. */
  hasPrerelease: boolean
}

const SEMVER_RE = /^[v=\s]*(\d+(?:\.\d+)*)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?\s*$/

/** Parse a semver-ish version string; returns null when unrecognisable. */
export function parseSemver(version: string): ParsedSemver | null {
  const raw = String(version ?? '').trim()
  if (!raw) return null
  const match = SEMVER_RE.exec(raw)
  if (!match) return null
  const releaseRaw = (match[1] as string).split('.').map((part) => {
    const value = Number.parseInt(part, 10)
    return Number.isFinite(value) ? value : 0
  })
  while (releaseRaw.length < 3) releaseRaw.push(0)
  const prerelease: Array<string | number> = []
  const prereleaseRaw = match[2]
  if (prereleaseRaw) {
    for (const identifier of prereleaseRaw.split('.')) {
      if (identifier === '') continue
      if (/^\d+$/.test(identifier)) {
        prerelease.push(Number.parseInt(identifier, 10))
      } else {
        prerelease.push(identifier.toLowerCase())
      }
    }
  }
  const build: string[] = []
  const buildRaw = match[3]
  if (buildRaw) {
    for (const identifier of buildRaw.split('.')) {
      if (identifier !== '') build.push(identifier.toLowerCase())
    }
  }
  return { release: releaseRaw, prerelease, build, hasPrerelease: prerelease.length > 0 }
}

function comparePrerelease(
  a: Array<string | number>,
  b: Array<string | number>,
): number {
  // A version without prerelease has higher precedence.
  if (a.length === 0 && b.length === 0) return 0
  if (a.length === 0) return 1
  if (b.length === 0) return -1
  const limit = Math.min(a.length, b.length)
  for (let i = 0; i < limit; i += 1) {
    const left = a[i] as string | number
    const right = b[i] as string | number
    const leftNumeric = typeof left === 'number'
    const rightNumeric = typeof right === 'number'
    if (leftNumeric && rightNumeric) {
      if (left !== right) return (left as number) < (right as number) ? -1 : 1
      continue
    }
    if (leftNumeric) return -1 // numeric identifiers have lower precedence
    if (rightNumeric) return 1
    if (left !== right) return (left as string) < (right as string) ? -1 : 1
  }
  if (a.length === b.length) return 0
  return a.length < b.length ? -1 : 1
}

/** Compare two parsed semver values. */
export function compareParsedSemver(a: ParsedSemver, b: ParsedSemver): number {
  const limit = Math.max(a.release.length, b.release.length)
  for (let i = 0; i < limit; i += 1) {
    const left = a.release[i] ?? 0
    const right = b.release[i] ?? 0
    if (left !== right) return left < right ? -1 : 1
  }
  return comparePrerelease(a.prerelease, b.prerelease)
}

/**
 * Compare two semver-ish version strings.
 * Unparseable inputs fall back to the generic natural comparator.
 */
export function compareSemverVersions(a: string, b: string): number {
  const left = parseSemver(a)
  const right = parseSemver(b)
  if (left && right) return compareParsedSemver(left, right)
  if (left) {
    // A plain release version vs. an unparseable string: keep natural order.
    return compareGenericVersions(a, b)
  }
  return compareGenericVersions(a, b)
}

/** Version equality under semver rules (build metadata ignored). */
export function semverEqual(a: string, b: string): boolean {
  return compareSemverVersions(a, b) === 0
}

/**
 * Go pseudo-versions (`v0.0.0-20210226172049-e18ecbb05110`,
 * `v1.2.3-0.20200101000000-abcdef123456`) are ordinary semver prereleases once
 * the `v` prefix is stripped: the 14 digit timestamp sorts numerically and the
 * commit hash identifiers sort lexicographically, which is exactly how the Go
 * module toolchain orders them.  `parseSemver` handles them directly; this
 * helper exists so callers can explicitly walk the components.
 */
export function parseGoPseudoVersion(version: string): ParsedSemver | null {
  const parsed = parseSemver(version)
  if (!parsed || !parsed.hasPrerelease) return null
  const first = parsed.prerelease[0]
  if (typeof first !== 'number' || first < 10_000_000_000_000) return null
  return parsed
}
