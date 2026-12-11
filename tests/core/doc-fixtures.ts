/**
 * Document builders shared by assembler/export/scan tests.
 */

import type { Ecosystem, PackageScope } from '@/types'
import { assembleDocument, type AssembleInput } from '@/core/assemble'
import { finalizeManifest, hashesFromIntegrity } from '@/core/parsers/shared'
import type { ParsedManifest, RawComponent, RawEdge } from '@/core/internal-types'
import { resolveLimits } from '@/core/limits'

export interface RawComponentSpec {
  type: Ecosystem
  namespace?: string
  name: string
  version?: string
  scope?: PackageScope
  direct?: boolean
  dev?: boolean
  optional?: boolean
  licenses?: RawComponent['licenses']
  hashes?: RawComponent['hashes']
  integrity?: string
  installed?: boolean
  devKnown?: boolean
  optionalKnown?: boolean
  scopeKnown?: boolean
  support?: boolean
  key?: string
  depKeys?: string[]
  manifest?: string
  raw?: string
  path?: string
}

export function makeRawComponent(spec: RawComponentSpec): RawComponent {
  const dev = spec.dev ?? false
  const optional = spec.optional ?? false
  const component: RawComponent = {
    type: spec.type,
    name: spec.name,
    version: spec.version ?? '',
    scope: spec.scope ?? (dev ? 'dev' : optional ? 'optional' : 'required'),
    direct: spec.direct ?? false,
    dev,
    optional,
    licenses: spec.licenses ?? [],
    source: {
      manifest: spec.manifest ?? 'package-lock.json',
      resolvedBy: 'lockfile',
      ...(spec.raw ? { raw: spec.raw } : {}),
      ...(spec.path ? { path: spec.path } : {}),
    },
  }
  if (spec.namespace) component.namespace = spec.namespace
  if (spec.hashes) component.hashes = spec.hashes
  else if (spec.integrity) component.hashes = hashesFromIntegrity(spec.integrity)
  if (spec.integrity) component.integrity = spec.integrity
  if (spec.installed) component.installed = true
  if (spec.devKnown === false) component.devKnown = false
  if (spec.optionalKnown === false) component.optionalKnown = false
  if (spec.scopeKnown === false) component.scopeKnown = false
  if (spec.support) component.support = true
  if (spec.key) component.key = spec.key
  if (spec.depKeys) component.depKeys = spec.depKeys
  return component
}

export interface ManifestSpec {
  path: string
  ecosystem: Ecosystem
  format?: string
  name?: string
  version?: string
  components: RawComponent[]
  edges?: RawEdge[]
  installedTree?: boolean
  monorepoTools?: string[]
}

export function makeManifest(spec: ManifestSpec): ParsedManifest {
  const manifest: ParsedManifest = {
    path: spec.path,
    ecosystem: spec.ecosystem,
    format: spec.format ?? spec.path.split('/').pop() ?? spec.path,
    components: spec.components,
    declared: 0,
    resolved: 0,
  }
  if (spec.name) manifest.name = spec.name
  if (spec.version) manifest.version = spec.version
  if (spec.edges) manifest.edges = spec.edges
  if (spec.installedTree) manifest.installedTree = true
  if (spec.monorepoTools) manifest.monorepoTools = spec.monorepoTools
  return finalizeManifest(manifest)
}

export interface BuildDocumentOptions extends Partial<Omit<AssembleInput, 'manifests'>> {
  includeDev?: boolean
  maxComponents?: number
}

export function buildDocument(manifests: ParsedManifest[], options: BuildDocumentOptions = {}): ReturnType<typeof assembleDocument> {
  const limits = resolveLimits({
    includeDev: options.includeDev,
    maxComponents: options.maxComponents,
  })
  return assembleDocument({
    manifests,
    source: options.source ?? { kind: 'archive', name: 'fixture.zip', fileCount: 10, totalSize: 1024 },
    markers: options.markers ?? [],
    filesScanned: options.filesScanned ?? 10,
    bytesRead: options.bytesRead ?? 1024,
    limits,
    warnings: options.warnings ?? [],
    startedAt: options.startedAt ?? 0,
    now: options.now ?? (() => new Date('2024-01-02T03:04:05.000Z')),
    documentId: options.documentId ?? 'bom_test',
  })
}
