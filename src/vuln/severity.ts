/**
 * Severity normalization shared by the offline DB builder and the client.
 *
 * Evidence merged in order of trust:
 *  1. CVSS base score (bands: 9.0+ critical, 7.0+ high, 4.0+ medium, 0.1+ low, 0 info)
 *  2. GHSA / OSV `database_specific.severity` strings ("CRITICAL", "MODERATE", ...)
 *  3. OSV ecosystem severity strings on `affected[]` entries ("HIGH", "IMPORTANT", ...)
 *  4. The record's pre-normalized `severity` field (set by the DB builder)
 *  5. `unknown`
 *
 * Because a single advisory can carry conflicting labels (e.g. GHSA says
 * "MODERATE" while a CVSS v3 score is 9.8) the implementation takes the
 * *highest* severity across all available evidence.
 */

import type { Severity } from '@/types/vuln'
import { SEVERITY_ORDER } from '@/types/vuln'

const SEVERITY_ALIASES: Record<string, Severity> = {
  critical: 'critical',
  crit: 'critical',
  severe: 'critical',
  high: 'high',
  important: 'high',
  moderate: 'medium',
  medium: 'medium',
  med: 'medium',
  low: 'low',
  minor: 'low',
  info: 'info',
  informational: 'info',
  none: 'info',
  unknown: 'unknown',
  negligible: 'low',
}

/** Parse a severity label from advisory data. */
export function severityFromString(raw: string | null | undefined): Severity | undefined {
  if (raw === null || raw === undefined) return undefined
  const key = String(raw).trim().toLowerCase()
  if (!key) return undefined
  return SEVERITY_ALIASES[key]
}

/** Map a CVSS base score (0-10) to a severity band. */
export function severityFromCvssScore(score: number | null | undefined): Severity | undefined {
  if (score === null || score === undefined) return undefined
  const value = Number(score)
  if (!Number.isFinite(value) || value < 0) return undefined
  if (value >= 9) return 'critical'
  if (value >= 7) return 'high'
  if (value >= 4) return 'medium'
  if (value > 0) return 'low'
  return 'info'
}

/** Rank a severity: 0 = most severe (critical). */
export function severityRank(severity: Severity | null | undefined): number {
  const index = severity ? SEVERITY_ORDER.indexOf(severity) : -1
  return index === -1 ? SEVERITY_ORDER.length : index
}

/** Pick the most severe of several severities. */
export function maxSeverity(severities: Array<Severity | null | undefined>): Severity {
  let best: Severity = 'unknown'
  let bestRank = Number.POSITIVE_INFINITY
  for (const severity of severities) {
    if (!severity) continue
    const rank = severityRank(severity)
    if (rank < bestRank) {
      best = severity
      bestRank = rank
    }
  }
  return best
}

export interface SeverityEvidence {
  /** Pre-normalized severity stored on the record. */
  recordSeverity?: string | null
  /** Numeric CVSS base score when known. */
  cvssScore?: number | null
  /** Severity string inside `database_specific` (GHSA / OSV / NVD). */
  databaseSeverity?: string | null
  /** Severity strings from the matched `affected[]` entries. */
  ecosystemSeverities?: Array<string | null | undefined>
}

/**
 * Compute the effective severity of a matched advisory.
 * Returns `unknown` when no evidence is usable.
 */
export function normalizeSeverity(evidence: SeverityEvidence): Severity {
  const candidates: Array<Severity | undefined> = []
  candidates.push(severityFromString(evidence.recordSeverity))
  candidates.push(severityFromCvssScore(evidence.cvssScore))
  candidates.push(severityFromString(evidence.databaseSeverity))
  if (evidence.ecosystemSeverities) {
    for (const raw of evidence.ecosystemSeverities) candidates.push(severityFromString(raw))
  }
  return maxSeverity(candidates)
}

/** Band ordering helper for sorts: 0 (critical) .. 5 (unknown). */
export function compareSeverity(a: Severity, b: Severity): number {
  return severityRank(a) - severityRank(b)
}
