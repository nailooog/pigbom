/**
 * Core BOM (Software Bill of Materials) data model.
 *
 * This file is the frozen contract shared between the scanning engine, the
 * vulnerability engine, exporters and the UI. Implementations live elsewhere;
 * do not change exported shapes without updating every consumer.
 */

/**
 * Package ecosystems recognized by Pig BOM.
 *
 * Identifiers follow the Package URL (purl) specification so a component can be
 * converted to a canonical purl and matched against OSV-style advisories.
 * https://github.com/package-url/purl-spec
 */
export type Ecosystem =
  | 'npm'
  | 'pypi'
  | 'golang'
  | 'cargo'
  | 'maven'
  | 'nuget'
  | 'gem'
  | 'composer'
  | 'cocoapods'
  | 'swift'
  | 'pub'
  | 'hex'
  | 'conan'
  | 'vcpkg'
  | 'luarocks'
  | 'cran'
  | 'hackage'
  | 'conda'
  | 'other'

/** Human-facing ecosystem metadata used by the UI and exports. */
export interface EcosystemInfo {
  id: Ecosystem
  /** Registry / ecosystem display name, e.g. "npm", "PyPI", "Maven Central". */
  label: string
  /** Package registry homepage used to build outbound package links. */
  homepage?: string
  /** Function building the canonical package page URL for a component. */
  packageUrl?: (name: string, version?: string, namespace?: string) => string
}

/** Dependency scope of a component, mirroring CycloneDX/SPDX concepts. */
export type PackageScope = 'required' | 'optional' | 'dev' | 'peer' | 'build' | 'test' | 'unknown'

/** SPDX-style license reference. */
export interface BomLicense {
  /** SPDX license identifier when known, e.g. "MIT". */
  id?: string
  /** Free-form license name when no SPDX identifier could be resolved. */
  name?: string
  /** License text / reference URL when available. */
  url?: string
}

/** Content hash of the package artifact, when the source manifest provides one. */
export interface BomHash {
  alg: 'sha1' | 'sha256' | 'sha512' | 'md5' | 'unknown'
  content: string
}

/** Where a component declaration was discovered inside the uploaded source tree. */
export interface ComponentSource {
  /** Archive-relative path of the manifest that declared the component. */
  manifest: string
  /** Lockfile key, resolved install path or other ecosystem-specific locator. */
  path?: string
  /** Raw declared range / requirement line, e.g. "^4.17.21" or "requests==2.31.0". */
  raw?: string
  /** How the version in the BOM was obtained. */
  resolvedBy: 'lockfile' | 'manifest' | 'installed-tree' | 'import'
}

/**
 * A single inventory entry.
 *
 * `ref` is unique inside one document and is the key used by edges, the UI and
 * vulnerability matches. For components with a known version it equals the
 * canonical purl; for unresolved entries a synthetic stable id is used.
 */
export interface BomComponent {
  /** Unique, stable identifier inside the document (normally the purl). */
  ref: string
  /** Canonical Package URL, e.g. "pkg:npm/lodash@4.17.21". */
  purl: string
  type: Ecosystem
  /** purl namespace, e.g. "@scope", "org.springframework", "github.com/foo". */
  namespace?: string
  /** purl name without its namespace, e.g. "lodash", "requests", "spring-core". */
  name: string
  /** Resolved version; empty string when the source manifest only declares a range. */
  version: string
  scope: PackageScope
  /** Declared directly by a project manifest (as opposed to transitive). */
  direct: boolean
  /** Development-only dependency. */
  dev: boolean
  /** Optional / peer dependency metadata. */
  optional: boolean
  licenses: BomLicense[]
  hashes?: BomHash[]
  source: ComponentSource
  /** Registry page for the package/version, when the ecosystem is known. */
  registryUrl?: string
  homepage?: string
  description?: string
  /** SRI / integrity string from the lockfile, e.g. "sha512-...". */
  integrity?: string
  /** Discovered by scanning an installed package tree rather than a lockfile. */
  installed?: boolean
  /** Refs of direct dependency children resolved from the lockfile graph. */
  dependencies?: string[]
  /** Ecosystem-specific extras that must not be relied on by other modules. */
  extra?: Record<string, unknown>
}

/** A resolved dependency edge between two components. */
export interface BomEdge {
  /** Component ref of the dependent node. */
  from: string
  /** Component ref of the dependency node. */
  to: string
  /** Optional scope override carried by the edge. */
  scope?: PackageScope
}

/** One manifest file that contributed to the document. */
export interface ManifestInfo {
  /** Archive-relative path, e.g. "apps/web/package-lock.json". */
  path: string
  ecosystem: Ecosystem
  /** Detected format: "package-lock.json", "poetry.lock", "go.mod", ... */
  format: string
  /** Project / package name declared by the manifest, when present. */
  name?: string
  /** Declared root version, when present. */
  version?: string
  /** Number of requirements declared by the manifest itself. */
  declared: number
  /** Number of components that could be resolved to a concrete version. */
  resolved: number
  /** Non-fatal parsing problems (unknown syntax, unresolved ranges, ...). */
  errors?: string[]
}

/** Aggregated, human-oriented project information for the scanned source tree. */
export interface BomProject {
  /** Best-effort project name: root manifest name or uploaded archive name. */
  name: string
  version?: string
  /** Distinct ecosystems detected in the source tree. */
  ecosystems: Ecosystem[]
  /** Component refs that are roots declared directly by a manifest. */
  roots: string[]
  /** Detected monorepo tools, e.g. ["npm-workspaces", "pnpm-workspace"]. */
  monorepo?: string[]
}

/** Summary counters shown on the dashboard and used by exports. */
export interface BomStats {
  manifests: number
  components: number
  direct: number
  transitive: number
  dev: number
  optional: number
  /** Components without a concrete version (range-only declarations). */
  unresolved: number
  ecosystems: Partial<Record<Ecosystem, number>>
  filesScanned: number
  bytesRead: number
  durationMs: number
}

/** Provenance of the uploaded input. */
export interface BomSourceInfo {
  kind: 'archive' | 'folder' | 'files'
  /** Display name, e.g. "project.zip" or "my-app/". */
  name: string
  fileCount: number
  totalSize: number
}

/** A complete generated bill of materials. */
export interface BomDocument {
  schemaVersion: 1
  /** Random id, e.g. "bom_01h...". */
  id: string
  /** ISO-8601 timestamp of when the scan finished. */
  generatedAt: string
  generator: {
    name: 'Pig BOM'
    version: string
  }
  project: BomProject
  components: BomComponent[]
  edges: BomEdge[]
  manifests: ManifestInfo[]
  stats: BomStats
  source: BomSourceInfo
  /** Non-fatal problems surfaced to the user. */
  warnings: string[]
}
