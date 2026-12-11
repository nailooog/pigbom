/**
 * Parsing of version *requirements* into OSV-style ranges.
 *
 * Ecosystem advisory databases (RustSec, RubySec, FriendsOfPHP) publish
 * declarations such as:
 *
 *   patched = [">= 0.2.23"]                    -> affected [0, 0.2.23)
 *   patched = [">= 1.0.0, < 1.5.0"]            -> affected [0, 1.0.0)
 *   versions = ["<1.5.7"]                      -> affected [0, 1.5.7)
 *   versions = [">=2.0,<2.0.5"]                -> affected [2.0, 2.0.5)
 *
 * This module turns those strings into `VulnRange` event lists.  Where the
 * original semantics cannot be represented exactly offline (e.g. a list of
 * *unaffected* versions inside an otherwise affected range) the approximation
 * is documented and errs on the side of including the advisory.
 */

/**
 * Best-effort version ordering for comparing constraint bounds
 * (numeric/alphabetic runs; trailing numeric zeros insignificant, alphabetic
 * suffixes count as prereleases).  This only needs to be good enough to pick
 * the strongest lower/upper bound from real ecosystem requirement strings.
 */
export function compareVersionLike(a, b) {
  const tokenize = (value) =>
    (String(value ?? '').match(/\d+|[a-zA-Z]+/g) ?? []).map((token) =>
      /^\d/.test(token) ? Number.parseInt(token, 10) : token.toLowerCase(),
    )
  const left = tokenize(a)
  const right = tokenize(b)
  const limit = Math.min(left.length, right.length)
  for (let i = 0; i < limit; i += 1) {
    const l = left[i]
    const r = right[i]
    if (typeof l === 'number' && typeof r === 'number') {
      if (l !== r) return l < r ? -1 : 1
      continue
    }
    if (typeof l === 'number' && typeof r === 'string') return 1
    if (typeof l === 'string' && typeof r === 'number') return -1
    if (l !== r) return l < r ? -1 : 1
  }
  if (left.length === right.length) return 0
  const longer = left.length > right.length ? left : right
  const sign = left.length > right.length ? 1 : -1
  for (let i = limit; i < longer.length; i += 1) {
    const token = longer[i]
    if (typeof token === 'number') {
      if (token !== 0) return sign
    } else {
      return -sign
    }
  }
  return 0
}

const COMPARATOR_RE = /^(>=|<=|==|!=|~>|~|\^|>|<|=)?\s*(.+?)\s*$/

/**
 * Parse one comparator such as `>= 1.2.3` into `{op, version}`.
 * Returns null for wildcards / branch names / unparseable input.
 */
export function parseComparator(text) {
  if (typeof text !== 'string') return null
  const match = COMPARATOR_RE.exec(text.trim())
  if (!match) return null
  const op = match[1] ?? '='
  let version = (match[2] ?? '').trim()
  if (!version) return null
  // Wildcards and branch aliases cannot be ordered.
  if (/\*|x(?:\b|$)/i.test(version) || /^dev-/i.test(version) || /^\d+\.\d+\.x$/i.test(version)) return null
  if (/[<>=~^]/.test(version)) return null
  // Strip cosmetic separators ("v1.2.3", "1.2.3.0").
  version = version.replace(/^v/i, '')
  if (!/\d/.test(version)) return null
  return { op, version }
}

/**
 * Split a requirement string into its comparators.
 * Supports comma and whitespace separated comparator lists.
 */
export function parseConstraint(requirement) {
  if (typeof requirement !== 'string') return null
  const text = requirement.trim()
  if (!text) return null
  let parts = text
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean)
  if (parts.length === 1 && /\s+(?=[<>=~^])/.test(parts[0])) {
    parts = parts[0].split(/\s+(?=[<>=~^])/).map((part) => part.trim())
  }
  const result = { lower: null, upper: null, tilde: null, exact: null, unsupported: false }
  const pushLower = (op, version) => {
    // Keep the strongest (highest) lower bound across the comparator list.
    // Composite requirements such as "~> 2.2.6, >= 2.2.6.3" must resolve to
    // 2.2.6.3, never to the weaker first bound.
    if (!result.lower || compareVersionLike(version, result.lower.version) > 0) {
      result.lower = { op, version }
    }
  }
  const pushUpper = (op, version) => {
    // Keep the strongest (lowest) upper bound.
    if (!result.upper || compareVersionLike(version, result.upper.version) < 0) {
      result.upper = { op, version }
    }
  }
  for (const part of parts) {
    const comparator = parseComparator(part)
    if (!comparator) {
      result.unsupported = true
      continue
    }
    const { op, version } = comparator
    if (op === '~>' || op === '~') {
      if (!result.tilde) result.tilde = version
      pushLower(op, version)
    } else if (op === '>=' || op === '^' || op === '>') {
      pushLower(op, version)
    } else if (op === '<' || op === '<=') {
      pushUpper(op, version)
    } else if (op === '=' || op === '==') {
      if (!result.exact) result.exact = version
    }
  }
  if (!result.lower && !result.upper && !result.exact) return null
  return result
}

/**
 * Convert a list of *patched* requirements (RustSec `versions.patched`,
 * RubySec `patched_versions`) into affected OSV ranges.
 *
 * Each patched requirement describes versions that contain the fix, so the
 * affected range is everything before the lowest patched version.  A
 * requirement with an explicit upper bound (`>= 1.0.0, < 1.5.0`) still starts
 * at 0 because versions before the patched series are affected.
 */
export function rangesFromPatchedRequirements(requirements, rangeType = 'SEMVER') {
  const ranges = []
  const seen = new Set()
  for (const requirement of requirements ?? []) {
    const constraint = parseConstraint(String(requirement))
    if (!constraint) continue
    let fixed
    let lastAffected
    let branchStart
    if (constraint.lower) {
      if (constraint.lower.op === '>') {
        // "> 1.2.3" means 1.2.3 itself is not patched -> affected up to it.
        lastAffected = constraint.lower.version
      } else {
        fixed = constraint.lower.version
      }
      // "~> 2.2.6, >= 2.2.6.3" pins the fix to the 2.2.6 release branch:
      // versions outside that branch are covered by their own patched entry.
      if (
        constraint.tilde &&
        fixed &&
        constraint.tilde !== fixed &&
        fixed.startsWith(`${constraint.tilde}.`)
      ) {
        branchStart = constraint.tilde
      }
    } else if (constraint.exact) {
      // Only the exact version is patched; approximate affected as < exact.
      fixed = constraint.exact
    }
    if (!fixed && !lastAffected) continue
    const events = [{ introduced: branchStart ?? '0' }]
    if (fixed) events.push({ fixed })
    else events.push({ last_affected: lastAffected })
    const range = { type: rangeType, events }
    const serialized = JSON.stringify(range)
    if (seen.has(serialized)) continue
    seen.add(serialized)
    ranges.push(range)
  }
  return ranges
}

/**
 * Convert *affected* constraints (FriendsOfPHP `branches.*.versions`,
 * RubySec-style direct constraints) into affected OSV ranges.
 */
export function rangesFromAffectedConstraints(constraints, rangeType = 'ECOSYSTEM') {
  const ranges = []
  const seen = new Set()
  for (const constraintText of constraints ?? []) {
    const constraint = parseConstraint(String(constraintText))
    if (!constraint) continue
    const events = []
    if (constraint.lower && constraint.lower.op !== '>') {
      events.push({ introduced: constraint.lower.version })
    } else if (constraint.lower && constraint.lower.op === '>') {
      // "> 1.0" is approximated as ">= 1.0" (boundary inclusive).
      events.push({ introduced: constraint.lower.version })
    } else {
      events.push({ introduced: '0' })
    }
    if (constraint.upper) {
      if (constraint.upper.op === '<=') events.push({ last_affected: constraint.upper.version })
      else events.push({ fixed: constraint.upper.version })
    } else if (constraint.exact) {
      if (events.length === 0) events.push({ introduced: constraint.exact })
      events.push({ last_affected: constraint.exact })
    }
    const range = { type: rangeType, events }
    const serialized = JSON.stringify(range)
    if (seen.has(serialized)) continue
    seen.add(serialized)
    ranges.push(range)
  }
  return ranges
}
