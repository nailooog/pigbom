/**
 * Per-ecosystem version comparator registry.
 *
 * The public entry point is {@link compareVersions}; it always returns
 * `-1 | 0 | 1` (negative / zero / positive) and never throws, falling back to
 * the generic natural comparator for unknown ecosystems and unparseable input.
 */

import type { Ecosystem } from '@/types/bom'
import { compareSemverVersions } from './semver'
import { comparePep440Versions } from './pep440'
import { compareMavenVersions } from './maven'
import { compareGemVersions } from './gem'
import { compareNuGetVersions } from './nuget'
import { compareComposerVersions } from './composer'
import { compareDottedNumericVersions } from './numeric'
import { compareConanVersions, compareLuarocksVersions, compareVcpkgVersions, compareCondaVersions, compareLooseVersions } from './loose'
import { compareGenericVersions } from './generic'

export type VersionComparator = (a: string, b: string) => number

/**
 * Dedicated comparator per ecosystem.  Ecosystems missing from this map (and
 * `other`) use the generic natural comparator.
 */
const COMPARATORS: Record<Ecosystem, VersionComparator> = {
  npm: compareSemverVersions,
  pypi: comparePep440Versions,
  golang: compareSemverVersions,
  cargo: compareSemverVersions,
  maven: compareMavenVersions,
  nuget: compareNuGetVersions,
  gem: compareGemVersions,
  composer: compareComposerVersions,
  cocoapods: compareGemVersions,
  swift: compareSemverVersions,
  pub: compareSemverVersions,
  hex: compareSemverVersions,
  conan: compareConanVersions,
  vcpkg: compareVcpkgVersions,
  luarocks: compareLuarocksVersions,
  cran: compareDottedNumericVersions,
  hackage: compareDottedNumericVersions,
  conda: compareCondaVersions,
  other: compareLooseVersions,
}

/** Get the comparator for an ecosystem (unknown ecosystems use the generic one). */
export function comparatorFor(ecosystem: Ecosystem | string | null | undefined): VersionComparator {
  if (typeof ecosystem === 'string') {
    const comparator = COMPARATORS[ecosystem as Ecosystem]
    if (comparator) return comparator
  }
  return compareGenericVersions
}

/**
 * Compare two versions of a given ecosystem.
 *
 * @returns a negative number when `a < b`, `0` when equal and a positive number
 *          when `a > b`.  Never throws.
 */
export function compareVersions(
  ecosystem: Ecosystem | string | null | undefined,
  a: string | null | undefined,
  b: string | null | undefined,
): number {
  const left = a === null || a === undefined ? '' : String(a)
  const right = b === null || b === undefined ? '' : String(b)
  if (left === right) return 0
  try {
    const result = comparatorFor(ecosystem)(left, right)
    if (!Number.isFinite(result)) return compareGenericVersions(left, right)
    return result < 0 ? -1 : result > 0 ? 1 : 0
  } catch {
    return compareGenericVersions(left, right)
  }
}

/** Equality under ecosystem version semantics. */
export function versionsEqual(
  ecosystem: Ecosystem | string | null | undefined,
  a: string | null | undefined,
  b: string | null | undefined,
): boolean {
  return compareVersions(ecosystem, a, b) === 0
}

/**
 * Comparator used to evaluate an OSV range:
 *
 * - `SEMVER` ranges always use semantic-version ordering (even for ecosystems
 *   whose native ordering differs, per the OSV schema).
 * - `ECOSYSTEM` ranges use the ecosystem's own ordering.
 * - `GIT` ranges are not matchable offline (callers must skip them).
 */
export function compareVersionsForRangeType(
  rangeType: string | undefined,
  ecosystem: Ecosystem | string | null | undefined,
  a: string,
  b: string,
): number {
  if (rangeType === 'SEMVER') return compareSemverVersions(a, b)
  return compareVersions(ecosystem, a, b)
}

/** Pick the smallest version from a list using ecosystem ordering. */
export function minVersion(
  ecosystem: Ecosystem | string | null | undefined,
  versions: Array<string | undefined | null>,
): string | undefined {
  let best: string | undefined
  for (const candidate of versions) {
    if (!candidate) continue
    const version = String(candidate)
    if (best === undefined || compareVersions(ecosystem, version, best) < 0) best = version
  }
  return best
}
