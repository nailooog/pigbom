/**
 * PEP 440 version ordering (https://peps.python.org/pep-0440/) used for PyPI
 * packages.
 *
 * Supported syntax:
 *   [v]N!N(.N)*[{a|b|c|rc|alpha|beta|pre|preview}N][-N | {post|rev|r}N][.devN]
 *   [+local.version]
 *
 * Ordering follows `packaging.version.Version`:
 *   epoch, release (trailing zeros insignificant), pre-release
 *   (dev-only < a < b < rc < release), post (< release), dev (< without dev).
 * Local version labels are ignored for range matching (PEP 440 says local
 * versions compare after the public version but range specifiers ignore them).
 *
 * Unparseable strings fall back to the generic natural comparator; nothing here
 * throws.
 */

import { compareGenericVersions } from './generic'

export interface ParsedPep440 {
  epoch: number
  release: number[]
  /** null when the version has no pre-release segment. */
  pre: { label: 'a' | 'b' | 'rc'; num: number } | null
  /** null when the version has no post-release segment. */
  post: number | null
  /** null when the version has no dev segment. */
  dev: number | null
  local: string | null
}

const PEP440_RE =
  /^\s*v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d+)?)?(?:(?:-(\d+))|(?:[-_.]?(post|rev|r)[-_.]?(\d+)?))?(?:[-_.]?(dev)[-_.]?(\d+)?)?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?\s*$/i

const PRE_LABELS: Record<string, 'a' | 'b' | 'rc'> = {
  a: 'a',
  alpha: 'a',
  b: 'b',
  beta: 'b',
  c: 'rc',
  pre: 'rc',
  preview: 'rc',
  rc: 'rc',
}

/** Parse a PEP 440 version. Returns null when the string is not PEP 440. */
export function parsePep440(version: string): ParsedPep440 | null {
  const raw = String(version ?? '').trim()
  if (!raw) return null
  const match = PEP440_RE.exec(raw)
  if (!match) return null
  const epoch = match[1] !== undefined ? Number.parseInt(match[1], 10) : 0
  const release = (match[2] as string).split('.').map((part) => {
    const value = Number.parseInt(part, 10)
    return Number.isFinite(value) ? value : 0
  })
  // Trailing zeros are insignificant per PEP 440 ("1.0" == "1.0.0").
  while (release.length > 1 && release[release.length - 1] === 0) release.pop()

  let pre: ParsedPep440['pre'] = null
  const preLabelRaw = match[3]
  if (preLabelRaw) {
    const label = PRE_LABELS[preLabelRaw.toLowerCase()]
    if (label) {
      const num = match[4] !== undefined ? Number.parseInt(match[4], 10) : 0
      pre = { label, num: Number.isFinite(num) ? num : 0 }
    }
  }

  let post: number | null = null
  if (match[5] !== undefined) {
    post = Number.parseInt(match[5], 10)
  } else if (match[6] !== undefined) {
    post = match[7] !== undefined ? Number.parseInt(match[7], 10) : 0
  }
  if (post !== null && !Number.isFinite(post)) post = 0

  let dev: number | null = null
  if (match[8] !== undefined) {
    dev = match[9] !== undefined ? Number.parseInt(match[9], 10) : 0
    if (!Number.isFinite(dev)) dev = 0
  }

  const local = match[10] ? match[10].toLowerCase() : null

  return { epoch, release, pre, post, dev, local }
}

const PRE_RANK: Record<'a' | 'b' | 'rc', number> = { a: 0, b: 1, rc: 2 }

function compareRelease(a: number[], b: number[]): number {
  const limit = Math.max(a.length, b.length)
  for (let i = 0; i < limit; i += 1) {
    const left = a[i] ?? 0
    const right = b[i] ?? 0
    if (left !== right) return left < right ? -1 : 1
  }
  return 0
}

/**
 * Compare pre-release segments.
 *
 * A "dev release" with neither pre nor post segment (`1.0.dev0`) sorts before
 * every pre-release; a plain release sorts after every pre-release.
 */
function comparePre(a: ParsedPep440, b: ParsedPep440): number {
  const aDevOnly = a.pre === null && a.post === null && a.dev !== null
  const bDevOnly = b.pre === null && b.post === null && b.dev !== null
  if (aDevOnly || bDevOnly) {
    if (aDevOnly && bDevOnly) return 0
    return aDevOnly ? -1 : 1
  }
  if (a.pre === null || b.pre === null) {
    if (a.pre === null && b.pre === null) return 0
    return a.pre === null ? 1 : -1
  }
  const rankA = PRE_RANK[a.pre.label]
  const rankB = PRE_RANK[b.pre.label]
  if (rankA !== rankB) return rankA < rankB ? -1 : 1
  if (a.pre.num !== b.pre.num) return a.pre.num < b.pre.num ? -1 : 1
  return 0
}

function compareKey(a: ParsedPep440, b: ParsedPep440): number {
  if (a.epoch !== b.epoch) return a.epoch < b.epoch ? -1 : 1
  const release = compareRelease(a.release, b.release)
  if (release !== 0) return release
  const pre = comparePre(a, b)
  if (pre !== 0) return pre
  // Post releases sort after the corresponding plain release; `1.0.post0` > `1.0`.
  if (a.post !== b.post) {
    if (a.post === null) return -1
    if (b.post === null) return 1
    return a.post < b.post ? -1 : 1
  }
  // Dev releases sort before the corresponding public release.
  if (a.dev !== b.dev) {
    if (a.dev === null) return 1
    if (b.dev === null) return -1
    return a.dev < b.dev ? -1 : 1
  }
  return 0
}

/** Compare two PEP 440 version strings (never throws). */
export function comparePep440Versions(a: string, b: string): number {
  const left = parsePep440(a)
  const right = parsePep440(b)
  if (left && right) return compareKey(left, right)
  return compareGenericVersions(a, b)
}
