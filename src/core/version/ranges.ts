/**
 * OSV range evaluation (https://ossf.github.io/osv-schema/#affectedranges-field).
 *
 * An OSV range is an ordered list of events:
 *
 *   [introduced 1.0.0, fixed 1.2.0, introduced 2.0.0, last_affected 2.1.0]
 *
 * - `introduced` is inclusive (`0` means "from the beginning of time"),
 * - `fixed` is exclusive and doubles as the suggested remediation version,
 * - `last_affected` is inclusive (used when no fixed release exists),
 * - `limit` is exclusive for GIT ranges.
 *
 * `GIT` ranges reference commits and cannot be evaluated offline: they are
 * skipped (the record may still be matched through other ranges or through the
 * explicit `versions` list).
 *
 * All functions are total: malformed events are ignored, comparisons never
 * throw, and empty versions are reported as "not matched".
 */

import type { Ecosystem } from '@/types/bom'
import type { VulnAffected, VulnRange, VulnRangeEvent } from '@/types/vuln'
import { compareVersions, compareVersionsForRangeType, minVersion, versionsEqual } from './compare'

export interface VersionAffectedResult {
  affected: boolean
  /** First fixed version within the matched range, when the range provides one. */
  fixedVersion?: string
  /** Machine-readable reason when `affected` is false (mostly for tests/logs). */
  reason?: 'empty-version' | 'git-range' | 'no-range-data' | 'not-in-range'
}

/**
 * `introduced` values that mean "from the beginning of time".  OSV uses `0`,
 * while RustSec/Go conversions sometimes use the zero pseudo-version `0.0.0-0`
 * (optionally with additional `.0` prerelease components).
 */
function isStartMarker(value: string | undefined): boolean {
  if (value === undefined) return true
  const text = value.trim()
  return text === '' || text === '0' || text === '0.0.0' || /^0\.0\.0-0(?:\.0)*$/.test(text)
}

function isValidRange(range: unknown): range is VulnRange {
  if (!range || typeof range !== 'object') return false
  const candidate = range as VulnRange
  return Array.isArray(candidate.events) && (candidate.type === 'SEMVER' || candidate.type === 'ECOSYSTEM' || candidate.type === 'GIT')
}

/**
 * Evaluate a single OSV range against a concrete version.
 *
 * `ecosystem` is the Pig BOM ecosystem of the component; `SEMVER` ranges use
 * semantic versioning while `ECOSYSTEM` ranges use the ecosystem comparator.
 */
export function versionInRange(
  ecosystem: Ecosystem | string | null | undefined,
  version: string | null | undefined,
  range: VulnRange | null | undefined,
): VersionAffectedResult {
  const candidate = version === null || version === undefined ? '' : String(version).trim()
  if (!candidate) return { affected: false, reason: 'empty-version' }
  if (!isValidRange(range)) return { affected: false, reason: 'no-range-data' }
  if (range.type === 'GIT') return { affected: false, reason: 'git-range' }

  const compare = (a: string, b: string): number =>
    compareVersionsForRangeType(range.type, ecosystem, a, b)

  let inside = false
  let matched = false
  const fixes: string[] = []

  for (const rawEvent of range.events) {
    const event = rawEvent as VulnRangeEvent | null
    if (!event || typeof event !== 'object') continue
    if (event.introduced !== undefined) {
      const introduced = event.introduced
      const fromStart = typeof introduced === 'string' ? isStartMarker(introduced) : introduced === undefined
      inside = fromStart || compare(candidate, String(introduced ?? '')) >= 0
    } else if (event.fixed !== undefined) {
      const fixed = String(event.fixed)
      if (inside) {
        if (compare(candidate, fixed) < 0) {
          // Version is inside this range and the next fix is the remediation.
          matched = true
          fixes.push(fixed)
        } else {
          // Version is at/after the fix for this range: it ends here.
          inside = false
        }
      }
    } else if (event.last_affected !== undefined) {
      const lastAffected = String(event.last_affected)
      if (inside) {
        if (compare(candidate, lastAffected) <= 0) {
          matched = true
        } else {
          inside = false
        }
      }
    } else if (event.limit !== undefined) {
      const limit = String(event.limit)
      if (inside && compare(candidate, limit) >= 0) inside = false
    }
  }
  // A trailing `introduced` event opens an unbounded affected range.
  if (inside) matched = true

  if (!matched) return { affected: false, reason: 'not-in-range' }
  const fixedVersion = minVersion(ecosystem, fixes)
  return fixedVersion ? { affected: true, fixedVersion } : { affected: true }
}

/**
 * Evaluate one `affected[]` entry (ranges + optional explicit `versions` list)
 * against a concrete version.
 */
export function versionInAffected(
  ecosystem: Ecosystem | string | null | undefined,
  version: string | null | undefined,
  affected: VulnAffected | null | undefined,
): VersionAffectedResult {
  const candidate = version === null || version === undefined ? '' : String(version).trim()
  if (!candidate) return { affected: false, reason: 'empty-version' }
  if (!affected || typeof affected !== 'object') return { affected: false, reason: 'no-range-data' }

  let affectedFlag = false
  const fixes: string[] = []

  const ranges = Array.isArray(affected.ranges) ? affected.ranges : []
  for (const range of ranges) {
    const result = versionInRange(ecosystem, candidate, range)
    if (result.affected) {
      affectedFlag = true
      if (result.fixedVersion) fixes.push(result.fixedVersion)
    }
  }

  // OSV explicit version lists are exact matches; they also work for versions
  // that are not parseable by the ecosystem comparator (string equality).
  const versions = Array.isArray(affected.versions) ? affected.versions : []
  for (const listed of versions) {
    if (typeof listed !== 'string') continue
    if (listed === candidate || versionsEqual(ecosystem, candidate, listed)) {
      affectedFlag = true
      break
    }
  }

  if (!affectedFlag) return { affected: false, reason: ranges.length > 0 || versions.length > 0 ? 'not-in-range' : 'no-range-data' }
  const fixedVersion = minVersion(ecosystem, fixes)
  return fixedVersion ? { affected: true, fixedVersion } : { affected: true }
}

/**
 * Collect every `fixed` event that lies after `version` across a set of
 * same-package `affected[]` entries.  Used to compute remediation candidates for
 * advisories whose ranges are discontiguous or whose union re-introduces a
 * version after a fix (OSV encodes excluded releases with alternating events).
 */
export function collectFixCandidates(
  ecosystem: Ecosystem | string | null | undefined,
  version: string | null | undefined,
  affectedEntries: Array<VulnAffected | null | undefined>,
): string[] {
  const candidate = version === null || version === undefined ? '' : String(version).trim()
  if (!candidate) return []
  const seen = new Set<string>()
  const fixes: string[] = []
  for (const affected of affectedEntries) {
    for (const range of affected?.ranges ?? []) {
      if (!isValidRange(range) || range.type === 'GIT') continue
      for (const event of range.events) {
        if (!event || typeof event !== 'object') continue
        const fixed = event.fixed
        if (typeof fixed !== 'string' || !fixed.trim()) continue
        const target = fixed.trim()
        if (seen.has(target)) continue
        if (compareVersionsForRangeType(range.type, ecosystem, candidate, target) < 0) {
          seen.add(target)
          fixes.push(target)
        }
      }
    }
  }
  return fixes.sort((a, b) => compareVersions(ecosystem, a, b))
}

/**
 * The nearest candidate fix that is not itself affected by **any** range of the
 * given entries (the same union the matcher evaluates).
 *
 * Candidates come from every `fixed` event after the matched version across all
 * entries; the first candidate that no entry flags is returned.  This is the
 * documented invariant: the reported `fixedVersion` must never itself match the
 * same advisory.  Returns undefined when the advisory has no such candidate
 * (e.g. an open-ended range), which is preferable to a misleading version.
 */
export function nearestSafeFix(
  ecosystem: Ecosystem | string | null | undefined,
  version: string | null | undefined,
  affectedEntries: Array<VulnAffected | null | undefined>,
): string | undefined {
  const candidate = version === null || version === undefined ? '' : String(version).trim()
  if (!candidate) return undefined
  const entries = affectedEntries.filter((affected): affected is VulnAffected => Boolean(affected))
  for (const fix of collectFixCandidates(ecosystem, candidate, entries)) {
    const stillAffected = entries.some((affected) => versionInAffected(ecosystem, fix, affected).affected)
    if (!stillAffected) return fix
  }
  return undefined
}

function isAffectedObject(value: VulnRange | VulnAffected): value is VulnAffected {
  return typeof (value as VulnAffected).package === 'object' && (value as VulnAffected).package !== null
}

/**
 * Evaluate a version against an OSV range *or* an `affected[]` entry.
 *
 * @example
 * versionAffected('npm', '4.17.15', { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] })
 * // -> { affected: true, fixedVersion: '4.17.21' }
 */
export function versionAffected(
  ecosystem: Ecosystem | string | null | undefined,
  version: string | null | undefined,
  rangeOrAffected: VulnRange | VulnAffected | null | undefined,
): VersionAffectedResult {
  if (!rangeOrAffected || typeof rangeOrAffected !== 'object') {
    return { affected: false, reason: 'no-range-data' }
  }
  if (isAffectedObject(rangeOrAffected)) {
    return versionInAffected(ecosystem, version, rangeOrAffected)
  }
  return versionInRange(ecosystem, version, rangeOrAffected as VulnRange)
}
