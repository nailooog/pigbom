/**
 * Vulnerability database data model, shared by the offline database builders
 * (GitHub Actions crawlers) and the client-side matching engine.
 *
 * The database is stored as compact, content-addressed shards that are fetched
 * lazily only for ecosystems present in the scanned BOM. The bucket assignment
 * function must be identical in the builder and in the client:
 *
 *   bucket = fnv1a32(normalizePackageName(ecosystem, name)) % shardCount
 *
 * where `normalizePackageName` lowercases the purl full name (namespace + "/" +
 * name for npm scoped packages, maven groupId:artifactId, golang module path,
 * etc.). See `src/vuln/bucket.ts` for the reference implementation.
 */

import type { BomComponent, Ecosystem } from './bom'

/** Normalized severity level used for sorting and filtering. */
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'unknown'

/** Ordered from most to least severe. */
export const SEVERITY_ORDER: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info', 'unknown']

/** Advisory feeds. A single advisory may be corroborated by several sources. */
export type VulnSourceId =
  | 'osv'
  | 'ghsa'
  | 'nvd'
  | 'cve'
  | 'rustsec'
  | 'govulndb'
  | 'pypa'
  | 'rubysec'
  | 'php'
  | 'npm'
  | 'other'

/** One range event as defined by the OSV schema. */
export interface VulnRangeEvent {
  /** First affected version (inclusive). Omit for "from the beginning". */
  introduced?: string
  /** First fixed version (exclusive). */
  fixed?: string
  /** Last affected version (inclusive) — alternative to `fixed`. */
  last_affected?: string
  /** Last unaffected version (exclusive). */
  limit?: string
}

/** OSV range with comparison semantics. GIT ranges are usually not matchable offline. */
export interface VulnRange {
  type: 'SEMVER' | 'ECOSYSTEM' | 'GIT'
  events: VulnRangeEvent[]
}

/** Affected package entry of an advisory. */
export interface VulnAffected {
  package: {
    ecosystem: Ecosystem
    /** purl full name (namespace preserved, no version). */
    name: string
    /** Optional canonical purl without version. */
    purl?: string
  }
  ranges?: VulnRange[]
  /** Explicit list of affected versions (exact strings). */
  versions?: string[]
  /** Source-specific severity, e.g. "HIGH". */
  severity?: string
  /** OSV ecosystem_specific payload (e.g. affected functions). */
  ecosystem_specific?: Record<string, unknown>
  /** OSV database_specific payload (e.g. GHSA severity, CVSS). */
  database_specific?: Record<string, unknown>
}

/** External reference for an advisory. */
export interface VulnReference {
  /** OSV reference type: ADVISORY, ARTICLE, WEB, FIX, PACKAGE, REPORT, ... */
  type: string
  url: string
}

/** A normalized advisory record stored in the offline database. */
export interface VulnRecord {
  /** Primary advisory id, usually the OSV id (e.g. "GHSA-...", "PYSEC-...", "CVE-..."). */
  id: string
  /** Cross-reference ids such as CVE / GHSA / PYSEC / RUSTSEC ids. */
  aliases: string[]
  summary?: string
  details?: string
  /** Normalized severity; "unknown" when no source provided one. */
  severity: Severity
  cvss?: {
    score?: number
    vector?: string
    /** CVSS version string, e.g. "3.1". */
    version?: string
  }
  cwes?: string[]
  /** ISO-8601 timestamps. */
  published?: string
  modified?: string
  withdrawn?: string
  affected: VulnAffected[]
  references: VulnReference[]
  /** Feeds that contributed to this record (deduplicated advisory). */
  sources: VulnSourceId[]
  database_specific?: Record<string, unknown>
}

/**
 * A single offline shard file: `data/vuln/<ecosystem>/<bucket>.json`.
 * `packages` is keyed by the normalized package name.
 */
export interface VulnShard {
  schema: 1
  ecosystem: Ecosystem
  bucket: number
  generatedAt: string
  /** package name (normalized) -> advisories affecting it. */
  packages: Record<string, VulnRecord[]>
}

/** Metadata describing the database build. */
export interface VulnDbSourceInfo {
  id: VulnSourceId
  name: string
  url: string
  /** ISO-8601 timestamp of the last successful ingestion. */
  updatedAt: string
  /** Number of advisory records contributed before deduplication. */
  records: number
  /** Optional human-readable license of the source. */
  license?: string
}

/** `data/vuln/meta.json` — fetch this first to discover shards and provenance. */
export interface VulnDbMeta {
  schema: 1
  /** ISO-8601 timestamp of the database build. */
  generatedAt: string
  sources: VulnDbSourceInfo[]
  ecosystems: Partial<
    Record<
      Ecosystem,
      {
        /** Number of shard buckets (0 means no advisories for this ecosystem). */
        buckets: number
        /** Number of normalized advisories in this ecosystem. */
        records: number
        /** Number of distinct package names covered. */
        packages: number
      }
    >
  >
  /** Total number of normalized advisories across all ecosystems. */
  totalRecords: number
  /** Minimum Pig BOM client version that can consume this database. */
  minClientVersion?: string
}

/** A vulnerability match against one BOM component. */
export interface VulnMatch {
  /** `BomComponent.ref` of the affected component. */
  ref: string
  /** Denormalized component data for fast rendering in the UI. */
  componentName: string
  componentVersion: string
  ecosystem: Ecosystem
  /** Whether the component was declared directly by a root manifest. */
  direct: boolean
  /** Parent ref for transitive dependencies, when known. */
  via?: string
  vuln: VulnRecord
  /** Version of the component that matched an affected range. */
  matchedVersion: string
  /** Earliest fixed version within the matched range, when provided by the advisory. */
  fixedVersion?: string
  /** Severity of the matched advisory. */
  severity: Severity
}

/** Progress emitted while loading shards and matching the BOM. */
export interface VulnQueryProgress {
  phase: 'loading-meta' | 'fetching' | 'matching' | 'done'
  /** Number of shards completed (fetch + parse). */
  loaded: number
  /** Total number of shards needed for this BOM. */
  total: number
  fetched: number
  cacheHits: number
  matched: number
}

export interface VulnQueryOptions {
  /** Base URL of the vulnerability database. Defaults to BASE_URL + "data/vuln/". */
  dataUrl?: string
  signal?: AbortSignal
  onProgress?: (progress: VulnQueryProgress) => void
  /** Status -> matches while the query is running. */
  onPartial?: (matches: VulnMatch[]) => void
  /** Maximum number of parallel shard requests. Defaults to 6. */
  concurrency?: number
}

export interface VulnQueryResult {
  matches: VulnMatch[]
  meta: VulnDbMeta | null
  warnings: string[]
  stats: {
    requestedShards: number
    fetchedShards: number
    cacheHits: number
    durationMs: number
    matchedPackages: number
    matchedVulnerabilities: number
  }
}

/** Convenience type used by UI filters and exports. */
export interface VulnMatchWithComponent extends VulnMatch {
  component?: BomComponent
}
