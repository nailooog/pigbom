/**
 * Internal, non-frozen shapes exchanged between the scan stages.
 *
 * Parsers are pure synchronous functions producing `ParsedManifest` values;
 * the document assembler turns those into the frozen `BomDocument` contract.
 * Everything here must stay structured-clone friendly: parsed manifests cross
 * the worker boundary.
 */

import type { BomHash, BomLicense, ComponentSource, Ecosystem, PackageScope } from '@/types'

/** A component discovered by one manifest, before cross-manifest dedupe. */
export interface RawComponent {
  type: Ecosystem
  /** purl namespace, e.g. "@scope", "org.springframework", "github.com/foo". */
  namespace?: string
  /** purl name without its namespace. */
  name: string
  /** Resolved version or '' when the manifest only declares a range. */
  version: string
  scope: PackageScope
  direct: boolean
  dev: boolean
  optional: boolean
  licenses?: BomLicense[]
  hashes?: BomHash[]
  /** SRI / integrity string from the lockfile. */
  integrity?: string
  /** Archive-relative path of the declaring manifest. */
  source: ComponentSource
  registryUrl?: string
  homepage?: string
  description?: string
  installed?: boolean
  extra?: Record<string, unknown>
  /** False when the source does not know whether the package is dev-only. */
  devKnown?: boolean
  /** False when the source does not know whether the package is optional. */
  optionalKnown?: boolean
  /** False when the declaring section does not carry scope information. */
  scopeKnown?: boolean
  /**
   * Only used to resolve version/flag information for another manifest (for
   * example go.sum hash entries or central NuGet package versions). Components
   * that are never merged with a real declaration are dropped.
   */
  support?: boolean
  /**
   * Parser-local node key. Graph edges refer to these keys; the assembler maps
   * them to final component refs after dedupe.
   */
  key?: string
  /** Parser-local keys of this node's resolved dependencies. */
  depKeys?: string[]
}

/** A dependency edge expressed in parser-local node keys. */
export interface RawEdge {
  fromKey: string
  toKey: string
  scope?: PackageScope
}

/** Result of parsing a single manifest file. */
export interface ParsedManifest {
  /** Archive-relative, wrapper-normalized path of the manifest. */
  path: string
  ecosystem: Ecosystem
  /** Detected format, e.g. "package-lock.json", "Cargo.lock". */
  format: string
  name?: string
  version?: string
  components: RawComponent[]
  edges?: RawEdge[]
  /** Number of requirements declared by the manifest itself. */
  declared: number
  /** Number of parsed components with a concrete version. */
  resolved: number
  /** Non-fatal problems found while parsing. */
  warnings?: string[]
  /** Monorepo tools detected from this manifest (e.g. "npm-workspaces"). */
  monorepoTools?: string[]
  /** Set for installed-tree pseudo manifests so assembly aggregates their info. */
  installedTree?: boolean
}

/** Candidate file materialized from an archive or the upload itself. */
export interface CandidateFile {
  /** Normalized, wrapper-stripped archive-relative path. */
  path: string
  /** Raw UTF-8 bytes (or a view into a larger buffer). */
  bytes: Uint8Array
  /** Uncompressed byte length. */
  size: number
  category: CandidateCategory
}

export type CandidateCategory = 'manifest' | 'support' | 'installed'

/** A raw file payload sent from the main thread to a parser worker. */
export interface ParseTaskPayload {
  path: string
  buffer: ArrayBuffer
  byteOffset: number
  byteLength: number
}

/** Worker response payload for one file. */
export interface ParseTaskResult {
  path: string
  manifest?: ParsedManifest
  /** Set when parsing failed unexpectedly (the scan continues with a warning). */
  error?: string
}

/** Progress counters shared by the extraction stage. */
export interface IntakeCounters {
  filesRead: number
  bytesRead: number
  manifests: number
  components: number
}
