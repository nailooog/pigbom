/**
 * Best-effort "natural" version comparison used as the fallback for unknown
 * ecosystems and for malformed versions of known ecosystems.
 *
 * The comparator never throws and always returns a total ordering.  It splits
 * versions into runs of digits and runs of letters, compares numeric runs
 * numerically and letter runs with a case-insensitive lexicographic order, and
 * applies a few heuristics for prerelease suffixes:
 *
 *  - `1.0.0-rc1 < 1.0.0`      (a dangling alpha run is treated as prerelease)
 *  - `1.0.0 < 1.0.0.1`
 *  - `1.0.0` == `1.0.0.0`     (trailing numeric zeros are insignificant)
 *
 * This is intentionally approximate: feeds that publish ranges for ecosystems
 * with an established ordering (semver, PEP 440, Maven, RubyGems, NuGet) use
 * their dedicated comparator first, see `./index.ts`.
 */

interface Token {
  /** true for numeric runs. */
  numeric: boolean
  /** numeric value (numeric runs) or lowercased text (letter runs). */
  value: number | string
}

const TOKEN_RE = /(\d+)|([a-z]+)/gi

/** Tokenize a version string into numeric/letter runs (separators are ignored). */
export function tokenizeGeneric(version: string): Token[] {
  const tokens: Token[] = []
  const text = String(version ?? '').trim()
  if (!text) return tokens
  TOKEN_RE.lastIndex = 0
  let match: RegExpExecArray | null
  while ((match = TOKEN_RE.exec(text)) !== null) {
    const digits = match[1]
    if (digits !== undefined) {
      const value = Number.parseInt(digits, 10)
      tokens.push({ numeric: true, value: Number.isFinite(value) ? value : 0 })
    } else if (match[2] !== undefined) {
      tokens.push({ numeric: false, value: match[2].toLowerCase() })
    }
  }
  return tokens
}

function compareNumericToken(a: number, b: number): number {
  return a === b ? 0 : a < b ? -1 : 1
}

function compareTextToken(a: string, b: string): number {
  return a === b ? 0 : a < b ? -1 : 1
}

function isZero(token: Token | undefined): boolean {
  return token !== undefined && token.numeric && token.value === 0
}

/**
 * Compare two version strings with the generic natural ordering.
 * Returns a negative number when `a < b`, 0 when equal, positive when `a > b`.
 */
export function compareGenericVersions(a: string, b: string): number {
  const left = tokenizeGeneric(a)
  const right = tokenizeGeneric(b)
  const limit = Math.min(left.length, right.length)
  for (let i = 0; i < limit; i += 1) {
    const l = left[i] as Token
    const r = right[i] as Token
    if (l.numeric && r.numeric) {
      const result = compareNumericToken(l.value as number, r.value as number)
      if (result !== 0) return result
      continue
    }
    if (!l.numeric && !r.numeric) {
      const result = compareTextToken(l.value as string, r.value as string)
      if (result !== 0) return result
      continue
    }
    // Mixed numeric/letter: numbers sort after letters so that a literal
    // prerelease suffix ("1.0.0rc1") sorts before the plain release.
    return l.numeric ? 1 : -1
  }
  if (left.length === right.length) return 0

  // One token list is a prefix of the other.  A trailing numeric zero run is
  // insignificant ("1.0.0" == "1.0.0.0"); a trailing alpha run means the
  // shorter version is the release ("1.0.0-rc1" < "1.0.0").
  const longer = left.length > right.length ? left : right
  const sign = left.length > right.length ? 1 : -1
  for (let i = limit; i < longer.length; i += 1) {
    const token = longer[i] as Token
    if (isZero(token)) continue
    if (!token.numeric) return -sign
    return sign
  }
  return 0
}
