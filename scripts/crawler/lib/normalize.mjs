/**
 * Normalization and deduplication of vulnerability records.
 *
 * Raw advisory documents from every source are first converted to an OSV-ish
 * intermediate shape (see the source modules), then `normalizeRecord()` maps
 * them to the frozen `VulnRecord` contract:
 *
 *  - unknown ecosystems, withdrawn advisories and packages without any
 *    matchable version data are dropped;
 *  - text is sanitized to plain text and capped (4k details / 300 summary);
 *  - references are deduplicated by URL and capped (15);
 *  - CVSS vectors are scored locally when a feed publishes no numeric score;
 *  - severity is the strongest evidence across CVSS score, GHSA/OSV labels and
 *    ecosystem-specific severity strings.
 *
 * `mergeRecords()` then collapses the alias graph (CVE <-> GHSA <-> RUSTSEC <->
 * PYSEC <-> GO <-> NVD) into one canonical record per advisory so a component
 * never shows the same vulnerability twice just because two feeds reported it.
 *
 * Primary-id rule (documented in docs/vulnerability-data.md): prefer the
 * package-aware advisory id from the highest-priority feed, with the precedence
 * GHSA > PYSEC > RUSTSEC > GO > CVE > other; CVEs always remain in `aliases`.
 */

import { LIMITS, SOURCE_PRIORITY } from './env.mjs'
import { SUPPORTED_ECOSYSTEMS, mapOsvEcosystem } from './ecosystems.mjs'
import { normalizePackageName } from './bucket.mjs'
import { normalizeCvss, scoreFromVector, severityFromScore } from './cvss.mjs'

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info', 'unknown']

const SEVERITY_ALIASES = {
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
  negligible: 'low',
  unknown: 'unknown',
}

/** Parse a severity label. */
export function severityFromLabel(value) {
  if (value === null || value === undefined) return undefined
  const key = String(value).trim().toLowerCase()
  if (!key) return undefined
  return SEVERITY_ALIASES[key]
}

/** Rank of a severity (0 = critical). */
export function severityRank(severity) {
  const index = SEVERITY_ORDER.indexOf(severity)
  return index === -1 ? SEVERITY_ORDER.length : index
}

/** Pick the most severe label. */
export function maxSeverity(labels) {
  let best = 'unknown'
  let bestRank = Number.POSITIVE_INFINITY
  for (const label of labels) {
    if (!label) continue
    const rank = severityRank(label)
    if (rank < bestRank) {
      best = label
      bestRank = rank
    }
  }
  return best
}

/**
 * Convert an arbitrary string into safe, capped plain text.
 * HTML tags are stripped (their text content is kept), entities decoded,
 * control characters removed and whitespace collapsed.
 */
export function sanitizeText(value, maxLength = LIMITS.maxDetailsLength) {
  if (value === null || value === undefined) return undefined
  if (typeof value !== 'string') return undefined
  let text = value
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|div|li|h[1-6]|tr)>/gi, '\n')
    .replace(/<li[^>]*>/gi, '• ')
    .replace(/<[^>]*>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#0*39;|&apos;/gi, "'")
    .replace(/&#(\d+);/g, (_, code) => {
      const point = Number.parseInt(code, 10)
      return Number.isFinite(point) && point > 0 && point <= 0x10ffff ? String.fromCodePoint(point) : ''
    })
  text = text
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\ufeff]/g, '')
    .replace(/\r\n/g, '\n')
    .replace(/[ \t]+/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim()
  if (!text) return undefined
  return text.length > maxLength ? `${text.slice(0, Math.max(0, maxLength - 1))}…` : text
}

/** Parse and canonicalize an ISO-8601 timestamp. */
export function toIsoTimestamp(value) {
  if (typeof value !== 'string' || !value.trim()) return undefined
  const time = Date.parse(value)
  if (!Number.isFinite(time)) return undefined
  try {
    return new Date(time).toISOString()
  } catch {
    return undefined
  }
}

function isObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function asStringArray(value) {
  if (!Array.isArray(value)) return []
  const result = []
  for (const item of value) {
    if (typeof item === 'string' && item.trim()) result.push(item.trim())
  }
  return result
}

/** Normalize an advisory identifier for alias-graph grouping. */
export function canonicalIdToken(id) {
  return String(id ?? '')
    .trim()
    .toUpperCase()
}

/** Serialize an object, dropping it when larger than `maxBytes`. */
function slimObject(value, maxBytes) {
  if (!isObject(value)) return undefined
  try {
    const serialized = JSON.stringify(value)
    if (serialized.length > maxBytes) return undefined
    return value
  } catch {
    return undefined
  }
}

/** Collect CVSS evidence from an OSV-ish record. */
function collectCvss(raw) {
  const candidates = []
  // OSV `severity[]` entries carry vectors.
  if (Array.isArray(raw.severity)) {
    for (const entry of raw.severity) {
      if (!isObject(entry)) continue
      const vector = typeof entry.score === 'string' ? entry.score : undefined
      if (!vector) continue
      if (/^CVSS:/i.test(vector)) {
        const normalized = normalizeCvss(vector)
        if (normalized) candidates.push(normalized)
      }
    }
  }
  // Some feeds (NVD enrichment, GHSA database_specific) provide numeric scores.
  for (const candidate of [raw.cvss, isObject(raw.database_specific) ? raw.database_specific.cvss : undefined]) {
    if (!isObject(candidate)) continue
    const explicitScore = Number(candidate.score)
    const vector = typeof candidate.vector === 'string' ? candidate.vector : undefined
    const normalizedVector = vector ? normalizeCvss(vector) : null
    const score = Number.isFinite(explicitScore) ? explicitScore : normalizedVector?.score
    const resolved = {
      ...(score !== undefined ? { score } : {}),
      ...(vector ? { vector } : {}),
      ...(typeof candidate.version === 'string' ? { version: candidate.version } : normalizedVector?.version ? { version: normalizedVector.version } : {}),
    }
    if (Object.keys(resolved).length > 0) candidates.push(resolved)
  }
  // RustSec-style top-level cvss string.
  if (typeof raw.cvss === 'string' && /^CVSS:/i.test(raw.cvss)) {
    const vector = normalizeCvss(raw.cvss)
    if (vector) candidates.push(vector)
  }
  if (candidates.length === 0) return { cvss: undefined, score: undefined }
  let best
  for (const candidate of candidates) {
    if (candidate.score === undefined) continue
    if (!best || candidate.score > best.score) best = candidate
  }
  if (!best) best = candidates.find((candidate) => candidate.vector) ?? candidates[0]
  return { cvss: best, score: best?.score }
}

/** Collect severity labels from all fields of an OSV-ish record. */
function collectSeverityLabels(raw, affectedEntries) {
  const labels = []
  if (isObject(raw.database_specific)) {
    labels.push(severityFromLabel(raw.database_specific.severity))
  }
  for (const entry of affectedEntries) {
    if (isObject(entry) && typeof entry.severity === 'string') labels.push(severityFromLabel(entry.severity))
    // GHSA style database_specific.severity on the affected entry.
    if (isObject(entry) && isObject(entry.database_specific)) {
      labels.push(severityFromLabel(entry.database_specific.severity))
    }
  }
  return labels.filter(Boolean)
}

function normalizeRange(range) {
  if (!isObject(range)) return null
  const type = range.type
  if (type !== 'SEMVER' && type !== 'ECOSYSTEM' && type !== 'GIT') return null
  // GIT ranges cannot be evaluated offline; dropping them keeps the DB small.
  if (type === 'GIT') return null
  if (!Array.isArray(range.events)) return null
  const events = []
  for (const rawEvent of range.events) {
    if (!isObject(rawEvent)) continue
    const event = {}
    for (const key of ['introduced', 'fixed', 'last_affected', 'limit']) {
      const value = rawEvent[key]
      if (typeof value === 'string' && value.trim() && value.trim().length <= 160) {
        event[key] = value.trim()
      }
    }
    if (Object.keys(event).length > 0) events.push(event)
    if (events.length >= 60) break
  }
  if (events.length === 0) return null
  return { type, events }
}

function normalizeAffectedEntry(entry) {
  if (!isObject(entry) || !isObject(entry.package)) return null
  const ecosystem = mapOsvEcosystem(entry.package.ecosystem)
  if (!ecosystem || !SUPPORTED_ECOSYSTEMS.includes(ecosystem)) return null
  const rawName = typeof entry.package.name === 'string' ? entry.package.name.trim() : ''
  if (!rawName) return null
  const name = normalizePackageName(ecosystem, rawName)
  if (!name) return null

  const ranges = []
  if (Array.isArray(entry.ranges)) {
    for (const range of entry.ranges) {
      const normalized = normalizeRange(range)
      if (normalized) ranges.push(normalized)
      if (ranges.length >= 32) break
    }
  }
  // OSV advisories usually list every affected version *in addition to* the
  // authoritative ranges.  The range data is what the matcher uses, so the
  // redundant (and often huge) enumeration is dropped to keep shards small.
  const versions =
    ranges.length > 0
      ? []
      : asStringArray(entry.versions)
          .filter((version) => version.length <= 160)
          .slice(0, LIMITS.maxVersionsPerPackage)

  if (ranges.length === 0 && versions.length === 0) return null

  const affected = {
    package: {
      ecosystem,
      name: rawName,
      ...(typeof entry.package.purl === 'string' && entry.package.purl.length <= 300
        ? { purl: entry.package.purl }
        : {}),
    },
    ...(ranges.length > 0 ? { ranges } : {}),
    ...(versions.length > 0 ? { versions } : {}),
  }
  if (typeof entry.severity === 'string' && entry.severity.trim()) affected.severity = entry.severity.trim().slice(0, 40)
  // `ecosystem_specific` (e.g. Go import lists) and per-entry
  // `database_specific` payloads are not needed for matching and dominate shard
  // size in some feeds, so they are intentionally not stored.
  return affected
}

function normalizeReferences(references) {
  if (!Array.isArray(references)) return []
  const seen = new Set()
  const result = []
  for (const reference of references) {
    if (!isObject(reference)) continue
    const url = typeof reference.url === 'string' ? reference.url.trim() : ''
    if (!url || url.length > 1000 || !/^https?:\/\//i.test(url)) continue
    if (seen.has(url)) continue
    seen.add(url)
    const type = typeof reference.type === 'string' && reference.type.trim() ? reference.type.trim().toUpperCase().slice(0, 40) : 'WEB'
    result.push({ type, url })
    if (result.length >= LIMITS.maxReferences) break
  }
  return result
}

function normalizeCwes(raw) {
  const values = []
  if (Array.isArray(raw.cwes)) values.push(...raw.cwes)
  if (isObject(raw.database_specific) && Array.isArray(raw.database_specific.cwe_ids)) {
    values.push(...raw.database_specific.cwe_ids)
  }
  if (isObject(raw.database_specific) && Array.isArray(raw.database_specific.cwes)) {
    values.push(...raw.database_specific.cwes)
  }
  const result = []
  const seen = new Set()
  for (const value of values) {
    if (typeof value !== 'string') continue
    const match = /^CWE-(\d+)$/i.exec(value.trim())
    if (!match) continue
    const id = `CWE-${match[1]}`
    if (seen.has(id)) continue
    seen.add(id)
    result.push(id)
    if (result.length >= LIMITS.maxCwes) break
  }
  return result
}

function compactDatabaseSpecific(raw) {
  if (!isObject(raw.database_specific)) return undefined
  const source = raw.database_specific
  const allowed = [
    'severity',
    'cvss',
    'cwe_ids',
    'informational',
    'github_reviewed',
    'nvd_published_at',
    'source',
    'ecosystem',
    'introduced_commits',
  ]
  const result = {}
  for (const key of allowed) {
    if (source[key] === undefined) continue
    const value = source[key]
    if (typeof value === 'string' && value.length > 300) continue
    if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'string') result[key] = value
    else if (Array.isArray(value) && value.length <= 20 && value.every((item) => typeof item === 'string' && item.length <= 80)) {
      result[key] = value
    } else if (isObject(value)) {
      const slim = slimObject(value, 600)
      if (slim) result[key] = slim
    }
  }
  return Object.keys(result).length > 0 ? result : undefined
}

/**
/** Canonical grouping key for an affected package entry. */
export function affectedPackageKey(entry) {
  const ecosystem = entry?.package?.ecosystem
  const name = entry?.package?.name
  if (!ecosystem || !name) return ''
  return `${ecosystem}:${normalizePackageName(ecosystem, name)}`
}

/**
 * Merge several normalized `affected[]` entries that refer to the same
 * package/ecosystem into one entry.  OSV advisories frequently split one
 * package over multiple entries because the affected ranges are discontiguous
 * (e.g. Log4Shell has three `log4j-core` entries covering 2.0-beta9-2.3.1,
 * 2.4-2.12.2 and 2.13.0-2.15.0).  All ranges must survive: the client matching
 * engine evaluates every range in an entry.
 *
 * Explicit `versions` enumerations are only kept when the merged entry has no
 * ranges at all (they are redundant for matching and dominate record size).
 */
export function mergeAffectedEntriesForPackage(entries) {
  const primary = entries[0]
  const ranges = []
  const rangeSeen = new Set()
  const versions = []
  const versionSeen = new Set()
  let severity
  for (const entry of entries) {
    for (const range of entry.ranges ?? []) {
      const serialized = `${range.type}:${JSON.stringify(range.events)}`
      if (rangeSeen.has(serialized)) continue
      rangeSeen.add(serialized)
      ranges.push(range)
    }
    for (const version of entry.versions ?? []) {
      if (versionSeen.has(version)) continue
      versionSeen.add(version)
      versions.push(version)
    }
    const entrySeverity = severityFromLabel(entry.severity)
    if (entrySeverity) severity = maxSeverity([severity, entrySeverity])
  }
  const keepVersions = ranges.length === 0
  const result = {
    package: {
      ecosystem: primary.package.ecosystem,
      name: primary.package.name,
      ...(primary.package.purl ? { purl: primary.package.purl } : {}),
    },
    ...(ranges.length > 0 ? { ranges: ranges.slice(0, LIMITS.maxRangesPerPackage) } : {}),
    ...(keepVersions && versions.length > 0
      ? { versions: versions.slice(0, LIMITS.maxVersionsPerPackage) }
      : {}),
  }
  if (severity) result.severity = severity
  return result
}

/**
 * Normalize one raw OSV-ish advisory from `sourceId`.
 * Returns null for records that cannot contribute a package match.
 */
export function normalizeRecord(raw, sourceId, options = {}) {
  if (!isObject(raw)) return null
  const id = typeof raw.id === 'string' ? raw.id.trim() : ''
  if (!id || id.length > 120) return null
  if (raw.withdrawn !== undefined && raw.withdrawn !== null && String(raw.withdrawn).trim() !== '') {
    // Withdrawn advisories must never be shipped.
    return null
  }

  const affectedEntries = Array.isArray(raw.affected) ? raw.affected : []
  // Group by canonical (ecosystem, package) and merge the entries: dropping
  // extra entries would permanently lose discontiguous vulnerability ranges
  // (Log4Shell-style multi-branch advisories).
  const entriesByPackage = new Map()
  const packageOrder = []
  let normalizedEntryCount = 0
  for (const entry of affectedEntries) {
    const normalized = normalizeAffectedEntry(entry)
    if (!normalized) continue
    normalizedEntryCount += 1
    if (normalizedEntryCount > 5000) break // defensive cap for hostile payloads
    const key = affectedPackageKey(normalized)
    if (!key) continue
    let group = entriesByPackage.get(key)
    if (!group) {
      if (entriesByPackage.size >= 300) continue // cap distinct packages per advisory
      group = []
      entriesByPackage.set(key, group)
      packageOrder.push(key)
    }
    group.push(normalized)
  }
  const affected = packageOrder.map((key) => mergeAffectedEntriesForPackage(entriesByPackage.get(key)))
  if (affected.length === 0) return null

  const { cvss: rawCvss, score } = collectCvss(raw)
  const severityLabels = collectSeverityLabels(raw, affectedEntries)
  severityLabels.push(severityFromScore(score))
  if (isObject(raw.database_specific) && typeof raw.database_specific.severity === 'string') {
    severityLabels.push(severityFromLabel(raw.database_specific.severity))
  }
  const severity = maxSeverity(severityLabels.filter(Boolean))

  const aliases = []
  const aliasSeen = new Set([canonicalIdToken(id)])
  for (const alias of asStringArray(raw.aliases)) {
    const token = canonicalIdToken(alias)
    if (!token || aliasSeen.has(token)) continue
    aliasSeen.add(token)
    aliases.push(alias)
    if (aliases.length >= LIMITS.maxAliases) break
  }

  const record = {
    id,
    aliases,
    ...(sanitizeText(raw.summary, LIMITS.maxSummaryLength) ? { summary: sanitizeText(raw.summary, LIMITS.maxSummaryLength) } : {}),
    ...(sanitizeText(raw.details, LIMITS.maxDetailsLength) ? { details: sanitizeText(raw.details, LIMITS.maxDetailsLength) } : {}),
    severity,
    ...(rawCvss ? { cvss: rawCvss } : {}),
    ...(normalizeCwes(raw).length > 0 ? { cwes: normalizeCwes(raw) } : {}),
    ...(toIsoTimestamp(raw.published) ? { published: toIsoTimestamp(raw.published) } : {}),
    ...(toIsoTimestamp(raw.modified) ? { modified: toIsoTimestamp(raw.modified) } : {}),
    affected,
    references: normalizeReferences(raw.references),
    sources: [sourceId],
  }
  return enforceRecordSize(record, options.maxRecordBytes ?? LIMITS.maxRecordBytes)
}

/**
 * Normalize an enrichment-only record (NVD).  Enrichment records never carry
 * `affected[]` entries and can therefore never create package matches; they
 * only add CVSS/description/references to records matched by CVE alias.
 */
export function normalizeEnrichmentRecord(raw, sourceId, options = {}) {
  if (!isObject(raw)) return null
  const id = typeof raw.id === 'string' ? raw.id.trim() : ''
  if (!id) return null
  if (options.withdrawn) return null
  const { cvss, score } = collectCvss(raw)
  const severityLabels = []
  severityLabels.push(severityFromScore(score))
  if (isObject(raw.database_specific)) severityLabels.push(severityFromLabel(raw.database_specific.severity))
  const record = {
    id,
    aliases: asStringArray(raw.aliases).slice(0, LIMITS.maxAliases),
    ...(sanitizeText(raw.summary, LIMITS.maxSummaryLength) ? { summary: sanitizeText(raw.summary, LIMITS.maxSummaryLength) } : {}),
    ...(sanitizeText(raw.details, LIMITS.maxDetailsLength) ? { details: sanitizeText(raw.details, LIMITS.maxDetailsLength) } : {}),
    severity: maxSeverity(severityLabels.filter(Boolean)),
    ...(cvss ? { cvss } : {}),
    ...(normalizeCwes(raw).length > 0 ? { cwes: normalizeCwes(raw) } : {}),
    ...(toIsoTimestamp(raw.published) ? { published: toIsoTimestamp(raw.published) } : {}),
    ...(toIsoTimestamp(raw.modified) ? { modified: toIsoTimestamp(raw.modified) } : {}),
    affected: [],
    references: normalizeReferences(raw.references),
    sources: [sourceId],
    enrichment: true,
  }
  return record
}

/**
 * Keep a record under the size budget by progressively trimming optional data.
 */
export function enforceRecordSize(record, maxBytes = LIMITS.maxRecordBytes) {
  const size = () => Buffer.byteLength(JSON.stringify(record))
  if (size() <= maxBytes) return record
  if (record.details) record.details = record.details.slice(0, 2000)
  if (size() <= maxBytes) return record
  if (record.references && record.references.length > 8) record.references = record.references.slice(0, 8)
  if (size() <= maxBytes) return record
  if (record.details) record.details = record.details.slice(0, 800)
  delete record.database_specific
  if (size() <= maxBytes) return record
  for (const affected of record.affected ?? []) {
    if (affected.versions && affected.versions.length > 50) affected.versions = affected.versions.slice(0, 50)
    if (affected.ranges) {
      for (const range of affected.ranges) {
        if (range.events.length > 60) range.events = range.events.slice(0, 60)
      }
      if (affected.ranges.length > 32) affected.ranges = affected.ranges.slice(0, 32)
    }
    delete affected.ecosystem_specific
  }
  if (size() <= maxBytes) return record
  if (record.details) record.details = record.details.slice(0, 400)
  if (record.references && record.references.length > 4) record.references = record.references.slice(0, 4)
  return record
}

/* -------------------------------------------------------------------------- */
/* Alias-graph deduplication                                                  */
/* -------------------------------------------------------------------------- */

function sourcePriority(sourceId) {
  const index = SOURCE_PRIORITY.indexOf(sourceId)
  return index === -1 ? SOURCE_PRIORITY.length : index
}

function recordPriority(record) {
  const source = Array.isArray(record.sources) && record.sources.length > 0 ? record.sources[0] : 'other'
  return sourcePriority(source)
}

/** Primary id precedence: ecosystem/OSV advisory ids first, CVE last. */
const PRIMARY_ID_PATTERNS = [
  [/^GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/i, 0],
  [/^PYSEC-\d{4}-\d+$/i, 1],
  [/^RUSTSEC-\d{4}-\d{4}$/i, 2],
  [/^GO-\d{4}-\d{4,}$/i, 3],
  [/^MAL-\d{4}-\d+$/i, 4],
  [/^CVE-\d{4}-\d{4,}$/i, 5],
]

function primaryIdRank(id) {
  for (const [pattern, rank] of PRIMARY_ID_PATTERNS) {
    if (pattern.test(id)) return rank
  }
  return 6
}

function choosePrimaryId(groupRecords) {
  const ids = []
  const seen = new Set()
  for (const record of groupRecords) {
    for (const id of [record.id, ...(record.aliases ?? [])]) {
      const token = canonicalIdToken(id)
      if (!token || seen.has(token)) continue
      seen.add(token)
      ids.push(id)
    }
  }
  if (ids.length === 0) return undefined
  ids.sort((a, b) => {
    const rank = primaryIdRank(a) - primaryIdRank(b)
    if (rank !== 0) return rank
    return a < b ? -1 : a > b ? 1 : 0
  })
  return ids[0]
}

/**
 * Range provenance policy (F11 / security accuracy).
 *
 * Multiple feeds can describe the same advisory with different fidelity.  OSV
 * records preserve the original `introduced` information; some ecosystem feeds
 * only publish remediation requirements and therefore have to be approximated
 * as "everything below the fix is affected", which is broad and can *widen* an
 * OSV range (e.g. nokogiri GHSA-qv4q-mr5r-qprj: OSV says 1.13.8-1.13.9 while
 * RubySec implies 0-1.13.10).
 *
 * Therefore ranges are **not** naively unioned across feeds.  For every
 * (ecosystem, package):
 *   1. the highest-fidelity feed that actually provides ranges for that package
 *      is authoritative and its ranges are used verbatim (deduplicated),
 *   2. other feeds only contribute ranges when no higher-fidelity feed has any
 *      ranges for that package,
 *   3. aliases/references/CVSS/sources still come from every feed.
 *
 * OSV range data takes precedence for every ecosystem: OSV is the curated
 * aggregate that preserves each advisory's `introduced` boundary (it mirrors
 * RustSec/PyPA/RubySec/Go/FriendsOfPHP), whereas the native-feature converters
 * (e.g. RustSec `patched`, FriendsOfPHP constraints, RubySec `patched_versions`)
 * only know "everything below the fix is affected" and would widen accurate OSV
 * ranges.  Native feeds (RustSec for cargo, PyPA for pypi, RubySec for gem, Go
 * vulndb for golang, FriendsOfPHP for composer) are therefore the fallback for
 * advisories/ranges that OSV does not carry, and other feeds fill in last.
 */
export const NATIVE_RANGE_SOURCE = {
  cargo: 'rustsec',
  golang: 'govulndb',
  pypi: 'pypa',
  gem: 'rubysec',
  composer: 'php',
}

const OSV_FIRST_RANGE_PRIORITY = [
  'osv',
  'ghsa',
  'rustsec',
  'govulndb',
  'pypa',
  'rubysec',
  'php',
  'cve',
  'nvd',
  'npm',
  'other',
]

/** Ordered list of feeds whose ranges may describe a package advisory. */
export function rangeSourcePriority(ecosystem) {
  const native = NATIVE_RANGE_SOURCE[ecosystem]
  const priority = ['osv', 'ghsa']
  if (native && !priority.includes(native)) priority.push(native)
  for (const source of OSV_FIRST_RANGE_PRIORITY) {
    if (!priority.includes(source)) priority.push(source)
  }
  return priority
}

function mergeAffectedEntries(groupRecords) {
  const byPackage = new Map()
  const order = []
  for (const record of groupRecords) {
    const source = Array.isArray(record.sources) && record.sources.length > 0 ? record.sources[0] : 'other'
    for (const entry of record.affected ?? []) {
      const key = affectedPackageKey(entry)
      if (!byPackage.has(key)) {
        byPackage.set(key, { entries: [], order: order.length })
        order.push(key)
      }
      byPackage.get(key).entries.push({ entry, source })
    }
  }
  const merged = []
  for (const key of order) {
    const group = byPackage.get(key)
    const entries = group.entries
    const primary = entries[0].entry
    const ecosystem = primary.package.ecosystem
    let severity
    let ecosystemSpecific
    let databaseSpecific
    for (const { entry } of entries) {
      const entrySeverity = severityFromLabel(entry.severity)
      if (entrySeverity) severity = maxSeverity([severity, entrySeverity])
      if (!ecosystemSpecific && entry.ecosystem_specific) ecosystemSpecific = entry.ecosystem_specific
      if (!databaseSpecific && entry.database_specific) databaseSpecific = entry.database_specific
    }

    // Pick the authoritative feed for this package's ranges.
    const rangesBySource = new Map()
    for (const { entry, source } of entries) {
      if (!Array.isArray(entry.ranges) || entry.ranges.length === 0) continue
      let list = rangesBySource.get(source)
      if (!list) {
        list = []
        rangesBySource.set(source, list)
      }
      list.push(...entry.ranges)
    }
    const authorativeSource = rangeSourcePriority(ecosystem).find((source) => (rangesBySource.get(source)?.length ?? 0) > 0)
    const rangeEntries = authorativeSource
      ? entries.filter(({ source }) => source === authorativeSource).map(({ entry }) => entry)
      : entries.map(({ entry }) => entry)

    const ranges = []
    const rangeSeen = new Set()
    const versions = []
    const versionSeen = new Set()
    for (const entry of rangeEntries) {
      for (const range of entry.ranges ?? []) {
        const serialized = `${range.type}:${JSON.stringify(range.events)}`
        if (rangeSeen.has(serialized)) continue
        rangeSeen.add(serialized)
        ranges.push(range)
      }
      for (const version of entry.versions ?? []) {
        if (versionSeen.has(version)) continue
        versionSeen.add(version)
        versions.push(version)
      }
    }
    // Only fall back to a cross-feed union of explicit version lists when no
    // feed provided comparable ranges for this package.
    const result = {
      package: {
        ecosystem,
        name: primary.package.name,
        ...(primary.package.purl ? { purl: primary.package.purl } : {}),
      },
      ...(ranges.length > 0 ? { ranges: ranges.slice(0, LIMITS.maxRangesPerPackage) } : {}),
      ...(ranges.length === 0 && versions.length > 0
        ? { versions: versions.slice(0, LIMITS.maxVersionsPerPackage) }
        : {}),
    }
    if (severity) result.severity = severity
    if (ecosystemSpecific) result.ecosystem_specific = ecosystemSpecific
    if (databaseSpecific) result.database_specific = databaseSpecific
    merged.push(result)
  }
  return merged
}

function mergeGroup(groupRecords) {
  const packageRecords = groupRecords.filter((record) => Array.isArray(record.affected) && record.affected.length > 0)
  if (packageRecords.length === 0) return null
  packageRecords.sort((a, b) => {
    const priority = recordPriority(a) - recordPriority(b)
    if (priority !== 0) return priority
    const lengthA = (a.details ?? '').length
    const lengthB = (b.details ?? '').length
    return lengthB - lengthA
  })
  const enrichmentRecords = groupRecords.filter((record) => !packageRecords.includes(record))

  const primaryId = choosePrimaryId(packageRecords)
  const primary = packageRecords[0]

  const aliases = []
  const aliasSeen = new Set([canonicalIdToken(primaryId)])
  const collectIds = [...groupRecords]
  for (const record of collectIds) {
    for (const id of [record.id, ...(record.aliases ?? [])]) {
      const token = canonicalIdToken(id)
      if (!token || aliasSeen.has(token)) continue
      aliasSeen.add(token)
      aliases.push(id)
    }
  }
  aliases.sort((a, b) => {
    const rank = primaryIdRank(a) - primaryIdRank(b)
    if (rank !== 0) return rank
    return a < b ? -1 : a > b ? 1 : 0
  })

  const sources = []
  const sourceSeen = new Set()
  for (const record of groupRecords) {
    for (const source of record.sources ?? []) {
      if (!sourceSeen.has(source)) {
        sourceSeen.add(source)
        sources.push(source)
      }
    }
  }
  sources.sort((a, b) => sourcePriority(a) - sourcePriority(b))

  // Severity/CVSS: strongest evidence wins across all feeds (NVD enrichment may
  // upgrade an advisory whose original feed only published a vector).
  let severity = 'unknown'
  let cvss
  for (const record of [...packageRecords, ...enrichmentRecords]) {
    severity = maxSeverity([severity, record.severity])
    if (record.cvss && record.cvss.score !== undefined) {
      if (!cvss || cvss.score === undefined || record.cvss.score > cvss.score) cvss = record.cvss
    } else if (record.cvss && !cvss) {
      cvss = record.cvss
    }
  }

  let summary
  let details
  for (const record of packageRecords) {
    if (!summary && record.summary) summary = record.summary
    if (!details && record.details) details = record.details
    if (summary && details) break
  }
  if (!summary) {
    for (const record of enrichmentRecords) {
      if (record.summary) {
        summary = record.summary
        break
      }
    }
  }

  let published
  let modified
  for (const record of groupRecords) {
    if (record.published && (!published || record.published < published)) published = record.published
    if (record.modified && (!modified || record.modified > modified)) modified = record.modified
  }

  const cwes = []
  const cweSeen = new Set()
  for (const record of [...packageRecords, ...enrichmentRecords]) {
    for (const cwe of record.cwes ?? []) {
      if (cweSeen.has(cwe)) continue
      cweSeen.add(cwe)
      cwes.push(cwe)
      if (cwes.length >= LIMITS.maxCwes) break
    }
  }

  const references = []
  const referenceSeen = new Set()
  for (const record of [...packageRecords, ...enrichmentRecords]) {
    for (const reference of record.references ?? []) {
      if (referenceSeen.has(reference.url)) continue
      referenceSeen.add(reference.url)
      references.push(reference)
      if (references.length >= LIMITS.maxReferences) break
    }
  }

  const affected = mergeAffectedEntries(packageRecords)
  if (affected.length === 0) return null

  const merged = {
    id: primaryId ?? primary.id,
    aliases: aliases.slice(0, LIMITS.maxAliases),
    ...(summary ? { summary } : {}),
    ...(details ? { details } : {}),
    severity,
    ...(cvss ? { cvss } : {}),
    ...(cwes.length > 0 ? { cwes } : {}),
    ...(published ? { published } : {}),
    ...(modified ? { modified } : {}),
    affected,
    references,
    sources,
  }
  return enforceRecordSize(merged)
}

/** Union-find over advisory-id tokens (id + aliases). */
class UnionFind {
  constructor() {
    this.parent = new Map()
  }

  find(token) {
    let current = token
    let root = current
    while (this.parent.has(root) && this.parent.get(root) !== root) root = this.parent.get(root)
    while (this.parent.has(current) && this.parent.get(current) !== current) {
      const next = this.parent.get(current)
      this.parent.set(current, root)
      current = next
    }
    if (!this.parent.has(root)) this.parent.set(root, root)
    return root
  }

  union(a, b) {
    const rootA = this.find(a)
    const rootB = this.find(b)
    if (rootA === rootB) return
    this.parent.set(rootB, rootA)
  }
}

/**
 * Merge normalized records across feeds into canonical advisories.
 * Enrichment-only groups are dropped so package matches are never invented.
 *
 * @param {Array<object>} records normalized records (with optional `enrichment: true`)
 * @returns {Array<object>} canonical `VulnRecord`s sorted by id
 */
export function mergeRecords(records) {
  const list = []
  for (const record of records) {
    if (!record || typeof record !== 'object' || !record.id) continue
    list.push(record)
  }
  const uf = new UnionFind()
  const recordTokens = []
  for (const record of list) {
    const tokens = [canonicalIdToken(record.id)]
    for (const alias of record.aliases ?? []) {
      const token = canonicalIdToken(alias)
      if (token) tokens.push(token)
    }
    for (const token of tokens) uf.find(token)
    for (let i = 1; i < tokens.length; i += 1) uf.union(tokens[0], tokens[i])
    recordTokens.push(tokens)
  }

  const groups = new Map()
  for (let i = 0; i < list.length; i += 1) {
    const tokens = recordTokens[i]
    const root = uf.find(tokens[0])
    let group = groups.get(root)
    if (!group) {
      group = []
      groups.set(root, group)
    }
    group.push(list[i])
  }

  const merged = []
  for (const groupRecords of groups.values()) {
    const record = mergeGroup(groupRecords)
    if (record) merged.push(record)
  }
  merged.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
  return merged
}

/** Ecosystems that a canonical record can affect. */
export function recordEcosystems(record) {
  const result = new Set()
  for (const entry of record.affected ?? []) {
    if (entry?.package?.ecosystem) result.add(entry.package.ecosystem)
  }
  return [...result]
}

/** Normalized package names covered by a record, grouped per ecosystem. */
export function recordPackages(record) {
  const result = []
  const seen = new Set()
  for (const entry of record.affected ?? []) {
    const ecosystem = entry?.package?.ecosystem
    const name = entry?.package?.name
    if (!ecosystem || !name) continue
    const normalized = normalizePackageName(ecosystem, name)
    if (!normalized) continue
    const key = `${ecosystem}:${normalized}`
    if (seen.has(key)) continue
    seen.add(key)
    result.push({ ecosystem, name: normalized })
  }
  return result
}

/** Whether a record has at least one package entry the client can match. */
export function isMatchableRecord(record) {
  for (const entry of record.affected ?? []) {
    if (!entry?.package?.ecosystem || !entry?.package?.name) continue
    const hasRanges = Array.isArray(entry.ranges) && entry.ranges.length > 0
    const hasVersions = Array.isArray(entry.versions) && entry.versions.length > 0
    if (hasRanges || hasVersions) return true
  }
  return false
}
