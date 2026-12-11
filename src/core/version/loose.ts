/**
 * Lenient comparators for ecosystems whose version schemes are not strict
 * enough to justify a dedicated parser: Conan, LuaRocks, vcpkg, conda and the
 * generic `other` fallback.
 *
 * - Conan versions are semver-ish (`1.2.3`, `2021.10.0`, `1.2.3-beta.1`), so
 *   the semver comparator is used first and the generic comparator as fallback.
 * - LuaRocks versions are `<upstream version>[-<rockspec revision>]`
 *   (`1.0-1`, `1.0-2`, `2.3.0-1`, `scm-1`).  The upstream part is compared
 *   first and the revision number second; a missing revision counts as 0.
 * - vcpkg versions are dates (`2024.01.01`) or commit-ish strings; dotted
 *   numeric ordering is used when possible and the generic comparator
 *   otherwise.
 * - conda versions are arbitrary but conventionally dotted numeric with
 *   optional letter/`post`/`dev` suffixes; the generic comparator handles them.
 *
 * None of these functions throw.
 */

import { compareGenericVersions, tokenizeGeneric } from './generic'
import { compareSemverVersions } from './semver'
import { compareDottedNumericVersions } from './numeric'

/** Conan version ordering (semver-ish, lenient). */
export function compareConanVersions(a: string, b: string): number {
  const semver = compareSemverVersions(a, b)
  // compareSemverVersions falls back to the generic comparator internally for
  // unparseable input, which is exactly the desired behaviour here.
  return semver
}

function splitLuarocksVersion(version: string): { upstream: string; revision: number | null } {
  const text = String(version ?? '').trim()
  const dash = text.lastIndexOf('-')
  if (dash <= 0) return { upstream: text, revision: null }
  const candidate = text.slice(dash + 1)
  if (/^\d+$/.test(candidate)) {
    return { upstream: text.slice(0, dash), revision: Number.parseInt(candidate, 10) }
  }
  return { upstream: text, revision: null }
}

/** LuaRocks version ordering: upstream version, then rockspec revision. */
export function compareLuarocksVersions(a: string, b: string): number {
  const left = splitLuarocksVersion(a)
  const right = splitLuarocksVersion(b)
  const upstream = compareGenericVersions(left.upstream, right.upstream)
  if (upstream !== 0) return upstream
  const leftRev = left.revision ?? 0
  const rightRev = right.revision ?? 0
  if (leftRev !== rightRev) return leftRev < rightRev ? -1 : 1
  return 0
}

/** vcpkg version ordering (dates, versions, or opaque commit strings). */
export function compareVcpkgVersions(a: string, b: string): number {
  const leftDotted = /^\d+(?:\.\d+)*$/.test(String(a ?? '').trim())
  const rightDotted = /^\d+(?:\.\d+)*$/.test(String(b ?? '').trim())
  if (leftDotted && rightDotted) return compareDottedNumericVersions(a, b)
  return compareGenericVersions(a, b)
}

/** conda version ordering. */
export function compareCondaVersions(a: string, b: string): number {
  return compareGenericVersions(a, b)
}

/** Generic fallback ordering for anything else. */
export function compareLooseVersions(a: string, b: string): number {
  return compareGenericVersions(a, b)
}

/** Expose the tokenizer for documentation/tests. */
export { tokenizeGeneric }
