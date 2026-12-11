/**
 * Composer (Packagist / PHP) version ordering, a lenient re-implementation of
 * `Composer\Semver`'s version normalization and comparison.
 *
 * Composer calls versions like `1.0.0.0`, `1.0.0-RC1`, `1.0.0-beta2`,
 * `1.0.0-p1` / `1.0.0-pl1` valid and orders stability suffixes as
 * `dev < alpha < beta < RC < stable < patch`.  A missing stability suffix is
 * "stable".  Numeric parts are padded to four components, so `1.0` == `1.0.0`.
 *
 * Unparseable input (e.g. `dev-master` branch aliases, hashes) falls back to a
 * best-effort ordering: `dev-*` strings sort before every numeric version.
 */

import { compareGenericVersions } from './generic'

interface ParsedComposer {
  release: number[]
  /** Stability rank: 0 dev, 1 alpha, 2 beta, 3 rc, 4 stable, 5 patch. */
  stability: number
  stabilityNum: number
  branch?: string
}

const COMPOSER_RE = /^v?(\d+(?:\.\d+){0,3})(?:[-_.]?(dev|alpha|a|beta|b|rc|cr|stable|patch|pl|p)[-_.]?(\d+)?)?$/i

const STABILITY: Record<string, number> = {
  dev: 0,
  alpha: 1,
  a: 1,
  beta: 2,
  b: 2,
  rc: 3,
  cr: 3,
  stable: 4,
  patch: 5,
  pl: 5,
  p: 5,
}

/** Parse a Composer version. */
export function parseComposer(version: string): ParsedComposer | null {
  const raw = String(version ?? '').trim()
  if (!raw) return null
  if (/^dev-/i.test(raw) || raw.includes('/')) {
    return { release: [], stability: -1, stabilityNum: 0, branch: raw.toLowerCase() }
  }
  const match = COMPOSER_RE.exec(raw)
  if (!match) return null
  const release = (match[1] as string).split('.').map((part) => {
    const value = Number.parseInt(part, 10)
    return Number.isFinite(value) ? value : 0
  })
  while (release.length < 4) release.push(0)
  const suffix = match[2] ? match[2].toLowerCase() : 'stable'
  const stability = STABILITY[suffix] ?? 4
  const stabilityNum = match[3] !== undefined ? Number.parseInt(match[3], 10) : 0
  return { release, stability, stabilityNum: Number.isFinite(stabilityNum) ? stabilityNum : 0 }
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

/** Compare two Composer version strings (never throws). */
export function compareComposerVersions(a: string, b: string): number {
  const left = parseComposer(a)
  const right = parseComposer(b)
  if (!left || !right) return compareGenericVersions(a, b)
  if (left.branch || right.branch) {
    if (left.branch && right.branch) {
      if (left.release.length === 0 && right.release.length === 0) {
        return left.branch === right.branch ? 0 : left.branch < right.branch ? -1 : 1
      }
      return left.release.length === 0 ? -1 : 1
    }
    return left.branch ? -1 : 1
  }
  const release = compareRelease(left.release, right.release)
  if (release !== 0) return release
  if (left.stability !== right.stability) return left.stability < right.stability ? -1 : 1
  if (left.stabilityNum !== right.stabilityNum) return left.stabilityNum < right.stabilityNum ? -1 : 1
  return 0
}
