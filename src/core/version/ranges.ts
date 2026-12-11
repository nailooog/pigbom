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

/** `introduced: "0"` / empty / `value` markers mean "from the beginning". */
function isStartMarker(value: string | undefined): boolean {
  if (value === undefined) return true
  const text = value.trim()
  return text === '' || text === '0' || text === '0.0.0'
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
