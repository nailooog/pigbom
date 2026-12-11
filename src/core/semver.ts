/**
 * Minimal, dependency-free semver implementation.
 *
 * The scan engine only needs range resolution for npm/yarn/Cargo-style
 * version ranges, so this module implements the practical subset:
 *
 *  - versions: `1`, `1.2`, `1.2.3`, `v1.2.3`, `1.2.3-alpha.1+build`
 *  - ranges: `^1.2.3`, `~1.2.3`, `>=1.2.3`, `>`, `<`, `<=`, `=`, `1.2.x`,
 *    `1.2.*`, `*`, hyphen ranges (`1.2.3 - 2.0.0`) and `||` unions
 *
 * Prerelease gating follows the npm rule: a prerelease version only matches a
 * comparator set when one of its comparators mentions a prerelease for the
 * same `major.minor.patch` tuple.
 */

export interface SemVer {
  major: number
  minor: number
  patch: number
  prerelease: string[]
  build: string[]
  /** Original (trimmed) version string. */
  raw: string
}

const VERSION_RE =
  /^[=v\s]*(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$/

/** Parse a loose semver version. Returns `null` for non-semver strings. */
export function parseVersion(input: string): SemVer | null {
  const raw = input.trim()
  const match = VERSION_RE.exec(raw)
  if (!match) return null
  const major = Number.parseInt(match[1] ?? '0', 10)
  const minor = match[2] === undefined ? 0 : Number.parseInt(match[2], 10)
  const patch = match[3] === undefined ? 0 : Number.parseInt(match[3], 10)
  if (!Number.isFinite(major) || !Number.isFinite(minor) || !Number.isFinite(patch)) return null
  const prerelease = match[4] ? match[4].split('.').filter(Boolean) : []
  const build = match[5] ? match[5].split('.').filter(Boolean) : []
  return { major, minor, patch, prerelease, build, raw }
}

function comparePrerelease(a: string[], b: string[]): number {
  if (a.length === 0 && b.length === 0) return 0
  if (a.length === 0) return 1
  if (b.length === 0) return -1
  const length = Math.max(a.length, b.length)
  for (let index = 0; index < length; index += 1) {
    const left = a[index]
    const right = b[index]
    if (left === undefined) return -1
    if (right === undefined) return 1
    if (left === right) continue
    const leftNumeric = /^\d+$/.test(left)
    const rightNumeric = /^\d+$/.test(right)
    if (leftNumeric && rightNumeric) {
      const diff = Number.parseInt(left, 10) - Number.parseInt(right, 10)
      if (diff !== 0) return diff < 0 ? -1 : 1
      continue
    }
    if (leftNumeric) return -1
    if (rightNumeric) return 1
    return left < right ? -1 : 1
  }
  return 0
}

/** Semver precedence comparison; build metadata is ignored per spec. */
export function compareSemVer(a: SemVer, b: SemVer): number {
  const major = a.major - b.major
  if (major !== 0) return major < 0 ? -1 : 1
  const minor = a.minor - b.minor
  if (minor !== 0) return minor < 0 ? -1 : 1
  const patch = a.patch - b.patch
  if (patch !== 0) return patch < 0 ? -1 : 1
  return comparePrerelease(a.prerelease, b.prerelease)
}

/** Compare two version strings; `null` when either is not parseable. */
export function compareVersionStrings(a: string, b: string): number | null {
  const left = parseVersion(a)
  const right = parseVersion(b)
  if (!left || !right) return null
  return compareSemVer(left, right)
}

export function isPrerelease(version: SemVer): boolean {
  return version.prerelease.length > 0
}

/**
 * True when the string is a single concrete version (`1.2.3`, `=1.2.3`,
 * `v1.2.3`). Partial versions such as `1.2` are not exact.
 */
export function isExactVersion(input: string): boolean {
  const trimmed = input.trim().replace(/^[=v\s]+/, '')
  if (!/^\d+\.\d+\.\d+/.test(trimmed)) return false
  if (/[xX*]/.test(trimmed)) return false
  return parseVersion(trimmed) !== null
}

/** Remove the range operator from a simple exact version declaration. */
export function exactVersionOf(input: string): string | null {
  const trimmed = input.trim().replace(/^[=v\s]+/, '')
  if (!/^\d+\.\d+\.\d+/.test(trimmed)) return null
  const version = parseVersion(trimmed)
  if (!version) return null
  return version.raw.replace(/^[=v\s]+/, '')
}

export type ComparatorOp = '>' | '>=' | '<' | '<=' | '='

export interface Comparator {
  op: ComparatorOp
  version: SemVer
}

export interface ComparatorSet {
  comparators: Comparator[]
  /** True for ranges that match every released version (e.g. `*`). */
  any: boolean
}

export interface ParsedRange {
  /** OR of AND groups. Empty array means the range is invalid/unsupported. */
  sets: ComparatorSet[]
}

function makeVersion(major: number, minor: number, patch: number, prerelease: string[] = []): SemVer {
  return {
    major,
    minor,
    patch,
    prerelease,
    build: [],
    raw: `${major}.${minor}.${patch}${prerelease.length ? `-${prerelease.join('.')}` : ''}`,
  }
}

const ANY_SET: ComparatorSet = { comparators: [], any: true }

interface PartialVersion {
  major: number | null
  minor: number | null
  patch: number | null
  prerelease: string[]
}

function parsePartial(input: string): PartialVersion | null {
  const value = input.trim().replace(/^[=v\s]+/, '')
  if (value === '' || value === '*' || value === 'x' || value === 'X') {
    return { major: null, minor: null, patch: null, prerelease: [] }
  }
  const match = /^(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-([0-9A-Za-z.-]+))?/.exec(value)
  if (!match) return null
  const toNumber = (part: string | undefined): number | null => {
    if (part === undefined) return 0
    if (part === 'x' || part === 'X' || part === '*') return null
    const parsed = Number.parseInt(part, 10)
    return Number.isFinite(parsed) ? parsed : null
  }
  const major = toNumber(match[1])
  const minor = toNumber(match[2])
  const patch = toNumber(match[3])
  return {
    major,
    minor: major === null ? null : minor,
    patch: major === null || minor === null ? null : patch,
    prerelease: match[4] ? match[4].split('.').filter(Boolean) : [],
  }
}

function lowerBound(partial: PartialVersion): SemVer {
  return makeVersion(partial.major ?? 0, partial.minor ?? 0, partial.patch ?? 0, partial.prerelease)
}

function upperBoundExclusive(partial: PartialVersion): SemVer {
  // The first version above the wildcard range described by `partial`.
  if (partial.major === null) return makeVersion(Number.MAX_SAFE_INTEGER, 0, 0)
  if (partial.minor === null) return makeVersion(partial.major + 1, 0, 0)
  if (partial.patch === null) return makeVersion(partial.major, partial.minor + 1, 0)
  return makeVersion(partial.major, partial.minor, partial.patch + 1)
}

function caretBounds(partial: PartialVersion): { lower: SemVer; upper: SemVer } {
  const lower = lowerBound(partial)
  // A caret on `0.0.x`/`0.x` narrows to the first potentially-breaking digit.
  let upper: SemVer
  if (lower.major > 0 || partial.minor === null) {
    upper = makeVersion(lower.major + 1, 0, 0)
  } else if (lower.minor > 0 || partial.patch === null) {
    upper = makeVersion(0, lower.minor + 1, 0)
  } else {
    upper = makeVersion(0, 0, lower.patch + 1)
  }
  return { lower, upper }
}

function tildeBounds(partial: PartialVersion): { lower: SemVer; upper: SemVer } {
  const lower = lowerBound(partial)
  const upper =
    partial.major === null
      ? makeVersion(Number.MAX_SAFE_INTEGER, 0, 0)
      : partial.minor === null
        ? makeVersion(partial.major + 1, 0, 0)
        : makeVersion(partial.major, partial.minor + 1, 0)
  return { lower, upper }
}

const OPERATOR_RE = /^(>=|<=|>|<|=|\^|~|\^=|~>?)\s*(.*)$/

function parseComparatorToken(token: string): ComparatorSet | null {
  if (token === '' || token === '*' || token === 'x' || token === 'X') return ANY_SET
  const operatorMatch = OPERATOR_RE.exec(token)
  const operator = operatorMatch?.[1] ?? ''
  const rest = operatorMatch ? (operatorMatch[2] ?? '') : token
  const partial = parsePartial(rest)
  if (!partial) return null

  switch (operator) {
    case '': {
      if (partial.major === null) return ANY_SET
      if (partial.minor === null) return { any: false, comparators: [lowerComparator('>=', lowerBound(partial)), upperComparator('<', upperBoundExclusive(partial))] }
      if (partial.patch === null) return { any: false, comparators: [lowerComparator('>=', lowerBound(partial)), upperComparator('<', upperBoundExclusive(partial))] }
      return { any: false, comparators: [lowerComparator('=', lowerBound(partial))] }
    }
    case '=':
      if (partial.major === null) return ANY_SET
      if (partial.minor === null || partial.patch === null) {
        return { any: false, comparators: [lowerComparator('>=', lowerBound(partial)), upperComparator('<', upperBoundExclusive(partial))] }
      }
      return { any: false, comparators: [lowerComparator('=', lowerBound(partial))] }
    case '>':
      if (partial.major === null) return { any: false, comparators: [lowerComparator('>', makeVersion(-1, 0, 0))] }
      if (partial.minor === null || partial.patch === null) {
        return { any: false, comparators: [lowerComparator('>=', upperBoundExclusive(partial))] }
      }
      return { any: false, comparators: [lowerComparator('>', lowerBound(partial))] }
    case '>=':
      return { any: false, comparators: [lowerComparator('>=', lowerBound(partial))] }
    case '<':
      return { any: false, comparators: [lowerComparator('<', lowerBound(partial))] }
    case '<=':
      if (partial.major === null) return ANY_SET
      if (partial.minor === null || partial.patch === null) {
        return { any: false, comparators: [lowerComparator('<', upperBoundExclusive(partial))] }
      }
      return { any: false, comparators: [lowerComparator('<=', lowerBound(partial))] }
    case '^':
    case '^=': {
      const bounds = caretBounds(partial)
      return { any: false, comparators: [lowerComparator('>=', bounds.lower), upperComparator('<', bounds.upper)] }
    }
    case '~':
    case '~>': {
      const bounds = tildeBounds(partial)
      return { any: false, comparators: [lowerComparator('>=', bounds.lower), upperComparator('<', bounds.upper)] }
    }
    default:
      return null
  }
}

function lowerComparator(op: ComparatorOp, version: SemVer): Comparator {
  return { op, version }
}

function upperComparator(op: ComparatorOp, version: SemVer): Comparator {
  return { op, version }
}

function parseComparatorSet(input: string): ComparatorSet | null {
  const token = input.trim()
  if (token === '') return ANY_SET

  // Hyphen range: `1.2.3 - 2.3.4`
  const hyphen = /^(\S+)\s+-\s+(\S+)$/.exec(token)
  if (hyphen) {
    const from = parsePartial(hyphen[1] ?? '')
    const to = parsePartial(hyphen[2] ?? '')
    if (!from || !to) return null
    const comparators: Comparator[] = []
    if (from.major !== null) comparators.push(lowerComparator('>=', lowerBound(from)))
    if (to.major !== null) {
      const upper = to.minor === null || to.patch === null ? upperBoundExclusive(to) : makeVersion(to.major, to.minor, to.patch, to.prerelease)
      comparators.push(upperComparator(to.minor === null || to.patch === null ? '<' : '<=', upper))
    }
    return { any: comparators.length === 0, comparators }
  }

  const comparators: Comparator[] = []
  let any = false
  // `>= 1.2.3` (operator separated by a space) is normalized before splitting.
  const normalized = token.replace(/(>=|<=|>|<|=|\^|~)\s+/g, '$1')
  const parts = normalized.split(/\s+/).filter(Boolean)
  for (const part of parts) {
    const set = parseComparatorToken(part)
    if (!set) return null
    if (set.any) {
      any = true
      continue
    }
    comparators.push(...set.comparators)
  }
  if (comparators.length === 0) return ANY_SET
  return { any, comparators }
}

/** Parse an npm-style range. Returns `null` when the range is not understood. */
export function parseRange(range: string): ParsedRange | null {
  const trimmed = range.trim()
  if (trimmed === '') return { sets: [ANY_SET] }
  const sets: ComparatorSet[] = []
  for (const segment of trimmed.split('||')) {
    const parsed = parseComparatorSet(segment)
    if (!parsed) return null
    sets.push(parsed)
  }
  return sets.length > 0 ? { sets } : null
}

function satisfiesComparator(version: SemVer, comparator: Comparator): boolean {
  const diff = compareSemVer(version, comparator.version)
  switch (comparator.op) {
    case '=':
      return diff === 0
    case '>':
      return diff > 0
    case '>=':
      return diff >= 0
    case '<':
      return diff < 0
    case '<=':
      return diff <= 0
    default:
      return false
  }
}

function comparatorAllowsPrerelease(version: SemVer, comparator: Comparator): boolean {
  if (comparator.version.prerelease.length === 0) return false
  const target = comparator.version
  return (
    version.major === target.major && version.minor === target.minor && version.patch === target.patch
  )
}

function satisfiesSet(version: SemVer, set: ComparatorSet): boolean {
  if (set.any || set.comparators.length === 0) {
    return version.prerelease.length === 0
  }
  for (const comparator of set.comparators) {
    if (!satisfiesComparator(version, comparator)) return false
  }
  if (version.prerelease.length > 0) {
    return set.comparators.some((comparator) => comparatorAllowsPrerelease(version, comparator))
  }
  return true
}

/** Does `version` satisfy `range`? Returns false when either cannot be parsed. */
export function satisfies(version: string, range: string): boolean {
  const parsedVersion = parseVersion(version.trim().replace(/^[=v\s]+/, ''))
  if (!parsedVersion) return false
  const parsedRange = parseRange(range)
  if (!parsedRange) return false
  return parsedRange.sets.some((set) => satisfiesSet(parsedVersion, set))
}

/** Highest version (as a string) from `versions` that satisfies `range`. */
export function maxSatisfying(versions: readonly string[], range: string): string | undefined {
  let best: SemVer | undefined
  let bestRaw: string | undefined
  for (const raw of versions) {
    const version = parseVersion(raw)
    if (!version) continue
    if (!satisfies(raw, range)) continue
    if (!best || compareSemVer(version, best) > 0) {
      best = version
      bestRaw = raw
    }
  }
  return bestRaw
}

/**
 * Compare two loosely-typed versions with ecosystem tolerance: semver first,
 * then natural numeric-prefix comparison for ecosystem versions that are not
 * strict semver (e.g. Maven/Gem). Returns `null` when nothing can be compared.
 */
export function compareLooseVersions(a: string, b: string): number | null {
  const strict = compareVersionStrings(a, b)
  if (strict !== null) return strict
  const split = (value: string): (string | number)[] =>
    value
      .trim()
      .split(/[.+-]/)
      .map((part) => (/^\d+$/.test(part) ? Number.parseInt(part, 10) : part))
  const left = split(a)
  const right = split(b)
  const length = Math.max(left.length, right.length)
  for (let index = 0; index < length; index += 1) {
    const l = left[index]
    const r = right[index]
    if (l === undefined) return -1
    if (r === undefined) return 1
    if (typeof l === 'number' && typeof r === 'number') {
      if (l !== r) return l < r ? -1 : 1
    } else {
      const ls = String(l)
      const rs = String(r)
      if (ls !== rs) return ls < rs ? -1 : 1
    }
  }
  return 0
}
