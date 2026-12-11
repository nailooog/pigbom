/**
 * Matching of BOM components against advisory records from one shard.
 *
 * The caller has already resolved `normalizedName` and loaded the records that
 * live in the package's bucket.  This module filters those records down to the
 * ones that genuinely affect the component:
 *
 *  - withdrawn advisories are skipped,
 *  - only `affected[]` entries whose ecosystem *and* normalized package name
 *    match the component are evaluated,
 *  - version ranges are evaluated with the per-ecosystem comparators,
 *  - severity is normalized from all available evidence,
 *  - the earliest fix within the matched range becomes `fixedVersion`.
 */

import type { BomComponent, Ecosystem } from '@/types/bom'
import type { Severity, VulnAffected, VulnMatch, VulnRecord } from '@/types/vuln'
import { normalizeEcosystemString, normalizePackageName } from './bucket'
import { minVersion, nearestSafeFix, versionInAffected } from '@/core/version'
import { maxSeverity, normalizeSeverity, compareSeverity } from './severity'

/** True when the advisory has been withdrawn and must be ignored. */
export function isWithdrawn(record: Pick<VulnRecord, 'withdrawn'> | null | undefined): boolean {
  if (!record) return true
  const withdrawn = record.withdrawn
  return typeof withdrawn === 'string' && withdrawn.trim() !== ''
}

/** Normalize the ecosystem of an affected package entry. */
export function affectedEcosystem(entry: VulnAffected | null | undefined): Ecosystem | undefined {
  return normalizeEcosystemString(entry?.package?.ecosystem)
}

/** Normalized package name of an affected package entry. */
export function affectedPackageName(entry: VulnAffected | null | undefined): string {
  const ecosystem = affectedEcosystem(entry)
  const name = entry?.package?.name
  if (!ecosystem || typeof name !== 'string') return ''
  return normalizePackageName(ecosystem, name)
}

/** Effective severity of a record as matched against specific affected entries. */
export function effectiveSeverity(record: VulnRecord, matchedEntries: VulnAffected[]): Severity {
  const ecosystemSeverities: Array<string | null | undefined> = []
  for (const entry of matchedEntries) {
    if (typeof entry.severity === 'string') ecosystemSeverities.push(entry.severity)
    const databaseSpecific = entry.database_specific
    if (databaseSpecific && typeof databaseSpecific.severity === 'string') {
      ecosystemSeverities.push(databaseSpecific.severity)
    }
  }
  const databaseSpecific = record.database_specific
  const databaseSeverity =
    databaseSpecific && typeof databaseSpecific.severity === 'string' ? databaseSpecific.severity : undefined
  const recordSeverity = record.severity
  return normalizeSeverity({
    recordSeverity,
    cvssScore: record.cvss?.score,
    databaseSeverity,
    ecosystemSeverities,
  })
}

/** Denormalized "via" parent ref for transitive matches, when the scanner recorded one. */
function componentVia(component: BomComponent): string | undefined {
  const extra = component.extra
  if (!extra || typeof extra !== 'object') return undefined
  const via = (extra as Record<string, unknown>).via
  if (typeof via === 'string' && via) return via
  const parent = (extra as Record<string, unknown>).parent
  if (typeof parent === 'string' && parent) return parent
  return undefined
}

/**
 * Match one component against the advisory records found in its shard bucket.
 *
 * @param component     BOM component (must have a concrete version).
 * @param normalizedName Canonical name (see `normalizePackageName`) of the component.
 * @param records       Advisory records stored under that package name, if any.
 * @returns zero or more matches (one per advisory id, never duplicated).
 */
export function matchComponent(
  component: BomComponent,
  normalizedName: string,
  records: readonly VulnRecord[] | null | undefined,
): VulnMatch[] {
  if (!records || records.length === 0) return []
  const version = typeof component.version === 'string' ? component.version.trim() : ''
  if (!version) return []
  const ecosystem = normalizeEcosystemString(component.type)
  if (!ecosystem || !normalizedName) return []

  const results: VulnMatch[] = []
  const seen = new Set<string>()

  for (const record of records) {
    if (!record || typeof record !== 'object') continue
    if (seen.has(record.id)) continue
    if (isWithdrawn(record)) continue
    const affectedEntries = Array.isArray(record.affected) ? record.affected : []
    const matchedEntries: VulnAffected[] = []
    const packageEntries: VulnAffected[] = []
    for (const entry of affectedEntries) {
      const entryEcosystem = affectedEcosystem(entry)
      if (entryEcosystem !== ecosystem) continue
      if (affectedPackageName(entry) !== normalizedName) continue
      packageEntries.push(entry)
      const result = versionInAffected(ecosystem, version, entry)
      if (!result.affected) continue
      matchedEntries.push(entry)
    }
    if (matchedEntries.length === 0) continue

    seen.add(record.id)
    // The earliest fix is not always a *safe* upgrade target: OSV ranges for
    // one package are a union, and a candidate can still be affected by another
    // range of the same record (e.g. RustSec/OSV merges of "time").  Report the
    // nearest candidate that is no longer affected at all.
    const fixedVersion = nearestSafeFix(ecosystem, version, packageEntries)
    const severity = effectiveSeverity(record, matchedEntries)
    const match: VulnMatch = {
      ref: component.ref,
      componentName: component.name || normalizedName,
      componentVersion: version,
      ecosystem,
      direct: component.direct === true,
      vuln: record,
      matchedVersion: version,
      severity,
    }
    const via = componentVia(component)
    if (via) match.via = via
    if (fixedVersion) match.fixedVersion = fixedVersion
    results.push(match)
  }
  return results
}

/**
 * Sort matches for display: most severe first, then package name, then
 * advisory id.  Matches are returned as a new array (input is not mutated).
 */
export function sortMatches(matches: readonly VulnMatch[]): VulnMatch[] {
  return matches.slice().sort((a, b) => {
    const severity = compareSeverity(a.severity, b.severity)
    if (severity !== 0) return severity
    const nameA = (a.componentName || '').toLowerCase()
    const nameB = (b.componentName || '').toLowerCase()
    if (nameA !== nameB) return nameA < nameB ? -1 : 1
    const refCompare = (a.ref || '').localeCompare(b.ref || '')
    if (refCompare !== 0) return refCompare
    const idA = a.vuln?.id ?? ''
    const idB = b.vuln?.id ?? ''
    return idA.localeCompare(idB)
  })
}

/**
 * Merge two matches for the same (ref, advisory id) pair, keeping the earliest
 * fix and the most severe classification.
 */
export function mergeMatch(existing: VulnMatch, incoming: VulnMatch): VulnMatch {
  const severity = maxSeverity([existing.severity, incoming.severity])
  const merged: VulnMatch = { ...existing, severity }
  if (incoming.fixedVersion) {
    if (!merged.fixedVersion) merged.fixedVersion = incoming.fixedVersion
    else {
      const ecosystem = existing.ecosystem
      const earliest =
        minVersion(ecosystem, [merged.fixedVersion, incoming.fixedVersion]) ?? merged.fixedVersion
      merged.fixedVersion = earliest
    }
  }
  return merged
}
