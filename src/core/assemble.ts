/**
 * Document assembly: cross-manifest dedupe, dependency graph, monorepo
 * detection and `BomDocument` construction.
 *
 * Determinism is a hard requirement (exports and tests compare output), so:
 *  - manifests are processed in sorted path order
 *  - components merge in a fixed "first source by manifest path" order
 *  - final components and edges are sorted by stable keys
 */

import type {
  BomComponent,
  BomDocument,
  BomEdge,
  BomHash,
  BomLicense,
  BomProject,
  BomSourceInfo,
  BomStats,
  Ecosystem,
  ManifestInfo,
  PackageScope,
} from '@/types'
import { CORE_VERSION, GENERATOR_NAME, MAX_COMPONENT_DEPENDENCIES, MAX_DOCUMENT_WARNINGS, MAX_MANIFEST_ERRORS } from './constants'
import { compareLooseVersions, satisfies } from './semver'
import { ECOSYSTEM_ORDER, registryUrlFor, sortEcosystems } from './ecosystems'
import { componentPurl, normalizeNameForIdentity, unresolvedRef } from './purl'
import type { ParsedManifest, RawComponent } from './internal-types'
import { addWarning } from './parsers/shared'
import type { ResolvedLimits } from './limits'

export interface AssembleInput {
  manifests: ParsedManifest[]
  source: BomSourceInfo
  /** Monorepo marker indicators discovered during intake. */
  markers: string[]
  filesScanned: number
  bytesRead: number
  limits: ResolvedLimits
  warnings: string[]
  /** `Date.now()` when the scan started. */
  startedAt: number
  /** Clock override for deterministic tests. */
  now?: () => Date
  /** Document id override for deterministic tests. */
  documentId?: string
}

const SCOPE_PRIORITY: Record<PackageScope, number> = {
  required: 0,
  build: 1,
  test: 2,
  peer: 3,
  dev: 4,
  optional: 5,
  unknown: 6,
}

const ECOSYSTEM_RANK = new Map<Ecosystem, number>(ECOSYSTEM_ORDER.map((ecosystem, index) => [ecosystem, index]))

const MANIFEST_NAME_PRIORITY = new Map<string, number>([
  ['package.json', 0],
  ['pyproject.toml', 1],
  ['Cargo.toml', 2],
  ['go.mod', 3],
  ['pom.xml', 4],
  ['composer.json', 5],
  ['Gemfile', 6],
  ['pubspec.yaml', 7],
  ['DESCRIPTION', 8],
  ['build.gradle', 9],
  ['build.gradle.kts', 9],
  ['conanfile.txt', 10],
  ['vcpkg.json', 11],
])

const MONOREPO_ORDER = [
  'npm-workspaces',
  'pnpm-workspace',
  'lerna',
  'nx',
  'turborepo',
  'rush',
  'cargo-workspace',
  'maven-modules',
  'go-workspace',
  'pub-workspace',
  'uv-workspace',
  'deno-workspace',
  'moon',
]

interface Occurrence {
  raw: RawComponent
  manifestPath: string
  manifestIndex: number
}

interface MergedComponent {
  component: BomComponent
  occurrences: Occurrence[]
}

interface ResolveGroupResult {
  components: MergedComponent[]
  /** Extra warnings keyed by manifest path. */
  warnings: Map<string, string[]>
}

/* -------------------------------------------------------------------------- */
/* Helpers                                                                     */
/* -------------------------------------------------------------------------- */

type IdentityFields = Pick<RawComponent, 'type' | 'name'> & Pick<Partial<RawComponent>, 'namespace'>

function identityKey(raw: IdentityFields): string {
  const namespace = (raw.namespace ?? '').trim().toLowerCase()
  const name = normalizeNameForIdentity(raw.type, raw.name)
  return `${raw.type}\u0000${namespace}\u0000${name}`
}

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0
}

function ecosystemRank(ecosystem: Ecosystem): number {
  return ECOSYSTEM_RANK.get(ecosystem) ?? ECOSYSTEM_ORDER.length
}

function compareComponents(a: BomComponent, b: BomComponent): number {
  const type = ecosystemRank(a.type) - ecosystemRank(b.type)
  if (type !== 0) return type
  const name = compareStrings(a.name, b.name)
  if (name !== 0) return name
  const namespace = compareStrings(a.namespace ?? '', b.namespace ?? '')
  if (namespace !== 0) return namespace
  const version = compareLooseVersions(a.version, b.version)
  if (version !== null && version !== 0) return version
  if (version === null) {
    const rawVersion = compareStrings(a.version, b.version)
    if (rawVersion !== 0) return rawVersion
  }
  return compareStrings(a.ref, b.ref)
}

function mergeLicenses(target: BomLicense[], incoming: readonly BomLicense[] | undefined): void {
  if (!incoming || incoming.length === 0) return
  const seen = new Set(target.map((license) => `${license.id ?? ''}\u0000${license.name ?? ''}\u0000${license.url ?? ''}`))
  for (const license of incoming) {
    const key = `${license.id ?? ''}\u0000${license.name ?? ''}\u0000${license.url ?? ''}`
    if (seen.has(key)) continue
    seen.add(key)
    target.push({ ...license })
  }
}

function mergeHashes(target: BomHash[], incoming: readonly BomHash[] | undefined): void {
  if (!incoming || incoming.length === 0) return
  const seen = new Set(target.map((hash) => `${hash.alg}:${hash.content}`))
  for (const hash of incoming) {
    const key = `${hash.alg}:${hash.content}`
    if (seen.has(key)) continue
    seen.add(key)
    target.push({ alg: hash.alg, content: hash.content })
  }
}

interface MergedFlags {
  direct: boolean
  dev: boolean
  optional: boolean
  scope: PackageScope
}

/**
 * Union flags across sources. Sources that explicitly do not know a flag
 * (`devKnown: false`, ...) do not vote; this keeps lockfile parsers without
 * dev information from clearing the dev flag of a declaring manifest.
 */
function mergeFlags(occurrences: readonly Occurrence[]): MergedFlags {
  let direct = false
  const devVotes: boolean[] = []
  const optionalVotes: boolean[] = []
  const scopeVotes: PackageScope[] = []
  for (const occurrence of occurrences) {
    const raw = occurrence.raw
    if (raw.direct) direct = true
    if (raw.devKnown !== false) devVotes.push(raw.dev)
    if (raw.optionalKnown !== false) optionalVotes.push(raw.optional)
    if (raw.scopeKnown !== false) scopeVotes.push(raw.scope)
  }
  const dev = devVotes.length > 0 ? devVotes.every(Boolean) : occurrences.every((occurrence) => occurrence.raw.dev)
  const optional =
    optionalVotes.length > 0
      ? optionalVotes.every(Boolean)
      : occurrences.every((occurrence) => occurrence.raw.optional)
  let scope: PackageScope = 'unknown'
  if (scopeVotes.length > 0) {
    scope = scopeVotes.reduce((best, candidate) =>
      SCOPE_PRIORITY[candidate] < SCOPE_PRIORITY[best] ? candidate : best,
    )
  } else if (occurrences.length > 0) {
    scope = (occurrences[0] as Occurrence).raw.scope
  }
  if (dev) scope = 'dev'
  else if (optional && scope !== 'required') scope = scope === 'unknown' ? 'optional' : scope
  return { direct, dev, optional, scope }
}

function buildComponent(
  type: Ecosystem,
  namespace: string | undefined,
  name: string,
  version: string,
  occurrences: readonly Occurrence[],
): BomComponent {
  const flags = mergeFlags(occurrences)
  const first = occurrences[0] as Occurrence
  const resolved = version.length > 0
  const purl = componentPurl(type, namespace, name, version)
  const ref = resolved ? purl : unresolvedRef(type, namespace, name)
  const licenses: BomLicense[] = []
  const hashes: BomHash[] = []
  let integrity: string | undefined
  let homepage: string | undefined
  let description: string | undefined
  let registryUrl: string | undefined
  const installed = occurrences.every((occurrence) => occurrence.raw.installed === true)
  const extra: Record<string, unknown> = {}
  let sawExtra = false
  for (const occurrence of occurrences) {
    mergeLicenses(licenses, occurrence.raw.licenses)
    mergeHashes(hashes, occurrence.raw.hashes)
    if (!integrity && occurrence.raw.integrity) integrity = occurrence.raw.integrity
    if (!homepage && occurrence.raw.homepage) homepage = occurrence.raw.homepage
    if (!description && occurrence.raw.description) description = occurrence.raw.description
    if (!registryUrl && occurrence.raw.registryUrl) registryUrl = occurrence.raw.registryUrl
    if (!sawExtra && occurrence.raw.extra) {
      Object.assign(extra, occurrence.raw.extra)
      sawExtra = true
    }
  }
  const component: BomComponent = {
    ref,
    purl,
    type,
    name,
    version,
    scope: flags.scope,
    direct: flags.direct,
    dev: flags.dev,
    optional: flags.optional,
    licenses,
    source: first.raw.source,
  }
  if (namespace) component.namespace = namespace
  if (hashes.length > 0) component.hashes = hashes
  if (integrity) component.integrity = integrity
  if (installed) component.installed = true
  const computedRegistryUrl = registryUrlFor(type, name, resolved ? version : undefined, namespace)
  if (registryUrl) component.registryUrl = registryUrl
  else if (computedRegistryUrl) component.registryUrl = computedRegistryUrl
  if (homepage) component.homepage = homepage
  if (description) component.description = description
  if (sawExtra && Object.keys(extra).length > 0) component.extra = extra
  return component
}

/* -------------------------------------------------------------------------- */
/* Range matching for unresolved -> resolved reconciliation                    */
/* -------------------------------------------------------------------------- */

function pythonSpecifierMatches(version: string, condition: string): boolean | null {
  const clauses = condition
    .split(',')
    .map((clause) => clause.trim())
    .filter(Boolean)
  if (clauses.length === 0) return null
  const parsedVersion = version.replace(/^v/i, '')
  const compare = (a: string, b: string): number => compareLooseVersions(a, b) ?? 0
  for (const clause of clauses) {
    const match = /^(===|==|~=|>=|<=|>|<|!=)\s*(.+)$/.exec(clause)
    if (!match) return null
    const operator = match[1] ?? ''
    const rawTarget = (match[2] ?? '').replace(/^v/i, '')
    if (operator === '===') {
      if (parsedVersion !== rawTarget) return false
      continue
    }
    if (operator === '==') {
      if (rawTarget.endsWith('.*')) {
        if (!parsedVersion.startsWith(rawTarget.slice(0, -1))) return false
      } else if (parsedVersion !== rawTarget) return false
      continue
    }
    if (operator === '!=') {
      if (parsedVersion === rawTarget) return false
      continue
    }
    if (operator === '~=') {
      // PEP 440 compatible release: >= target, same prefix depending on length.
      const targetParts = rawTarget.split('.')
      const prefixLength = Math.max(1, targetParts.length - 1)
      if (compare(parsedVersion, rawTarget) < 0) return false
      const versionParts = parsedVersion.split('.')
      for (let index = 0; index < Math.min(prefixLength, versionParts.length); index += 1) {
        if (versionParts[index] !== targetParts[index]) return false
      }
      continue
    }
    const diff = compare(parsedVersion, rawTarget)
    if (operator === '>=' && diff < 0) return false
    if (operator === '>' && diff <= 0) return false
    if (operator === '<=' && diff > 0) return false
    if (operator === '<' && diff >= 0) return false
  }
  return true
}

/** Tri-state range match used to attach unresolved declarations to resolved versions. */
function rangeMatches(ecosystem: Ecosystem, version: string, range: string): boolean | null {
  const trimmed = range.trim()
  if (!trimmed || trimmed === '*' || trimmed === 'any') return true
  switch (ecosystem) {
    case 'npm':
    case 'cargo':
    case 'composer':
    case 'swift':
    case 'pub':
      return satisfies(version, trimmed)
    case 'pypi': {
      const result = pythonSpecifierMatches(version, trimmed)
      return result
    }
    case 'gem': {
      // Gem constraints (`~> 1.2`, `>= 1.0`) are semver-compatible enough.
      const normalized = trimmed.replace(/~>\s*/g, '~')
      return satisfies(version, normalized) || trimmed === version
    }
    case 'maven':
      return trimmed === version || trimmed.endsWith(`:${version}`) ? true : null
    default:
      return trimmed === version ? true : null
  }
}

/* -------------------------------------------------------------------------- */
/* Group resolution                                                            */
/* -------------------------------------------------------------------------- */

function mergeOutcomeWarnings(
  warnings: Map<string, string[]>,
  manifestPath: string,
  message: string,
): void {
  const list = warnings.get(manifestPath)
  if (list) list.push(message)
  else warnings.set(manifestPath, [message])
}

function resolveGroup(
  type: Ecosystem,
  namespace: string | undefined,
  name: string,
  occurrences: Occurrence[],
): ResolveGroupResult {
  const warnings = new Map<string, string[]>()
  const sorted = [...occurrences].sort((a, b) => {
    const path = compareStrings(a.manifestPath, b.manifestPath)
    if (path !== 0) return path
    const key = compareStrings(a.raw.key ?? '', b.raw.key ?? '')
    if (key !== 0) return key
    return compareStrings(a.raw.version, b.raw.version)
  })
  const resolvedByVersion = new Map<string, Occurrence[]>()
  const unresolved: Occurrence[] = []
  for (const occurrence of sorted) {
    const version = occurrence.raw.version.trim()
    if (!version) {
      unresolved.push(occurrence)
      continue
    }
    const bucket = resolvedByVersion.get(version)
    if (bucket) bucket.push(occurrence)
    else resolvedByVersion.set(version, [occurrence])
  }

  const components: MergedComponent[] = []
  if (resolvedByVersion.size === 0) {
    // Purely unresolved identity: one synthetic component.
    const merged = buildComponent(type, namespace, name, '', sorted)
    components.push({ component: merged, occurrences: sorted })
    return { components, warnings }
  }

  const sortedVersions = [...resolvedByVersion.keys()].sort((a, b) => {
    const compared = compareLooseVersions(a, b)
    if (compared !== null && compared !== 0) return compared
    return compareStrings(a, b)
  })
  for (const version of sortedVersions) {
    const bucket = resolvedByVersion.get(version) ?? []
    components.push({
      component: buildComponent(type, namespace, name, version, bucket),
      occurrences: bucket,
    })
  }

  const leftovers: Occurrence[] = []
  for (const occurrence of unresolved) {
    const range = occurrence.raw.source.raw ?? ''
    let target: { version: string; occurrences: Occurrence[] } | null = null
    if (sortedVersions.length === 1) {
      const only = sortedVersions[0] as string
      target = { version: only, occurrences: resolvedByVersion.get(only) ?? [] }
      const matched = rangeMatches(type, only, range)
      if (matched === false) {
        mergeOutcomeWarnings(
          warnings,
          occurrence.manifestPath,
          `declared "${range}" but the resolved version in the lockfile is ${only}`,
        )
      }
    } else {
      let best: { version: string; occurrences: Occurrence[] } | null = null
      for (const version of sortedVersions) {
        const matched = rangeMatches(type, version, range)
        if (matched !== true) continue
        if (!best) {
          best = { version, occurrences: resolvedByVersion.get(version) ?? [] }
          continue
        }
        const compared = compareLooseVersions(version, best.version)
        if (compared !== null && compared > 0) {
          best = { version, occurrences: resolvedByVersion.get(version) ?? [] }
        }
      }
      target = best
      if (!best) {
        mergeOutcomeWarnings(
          warnings,
          occurrence.manifestPath,
          `could not match declared range "${range}" to any resolved version`,
        )
      }
    }
    if (!target) {
      leftovers.push(occurrence)
      continue
    }
    // Merge declaration data into the resolved component; components are
    // rebuilt from their occurrence lists below.
    target.occurrences.push(occurrence)
  }

  if (leftovers.length > 0) {
    const merged = buildComponent(type, namespace, name, '', leftovers)
    components.push({ component: merged, occurrences: leftovers })
  }

  // Rebuild resolved components after their occurrence lists were extended.
  for (let index = 0; index < components.length; index += 1) {
    const entry = components[index] as MergedComponent
    if (entry.component.version === '') continue
    const rebuilt = buildComponent(type, namespace, name, entry.component.version, entry.occurrences)
    components[index] = { component: rebuilt, occurrences: entry.occurrences }
  }
  return { components, warnings }
}
/* -------------------------------------------------------------------------- */
/* Installed-tree manifest aggregation                                         */
/* -------------------------------------------------------------------------- */

function aggregateManifests(manifests: readonly ParsedManifest[]): ManifestInfo[] {
  const info: ManifestInfo[] = []
  const installedByEcosystem = new Map<Ecosystem, ParsedManifest[]>()
  for (const manifest of manifests) {
    if (manifest.installedTree) {
      const list = installedByEcosystem.get(manifest.ecosystem)
      if (list) list.push(manifest)
      else installedByEcosystem.set(manifest.ecosystem, [manifest])
      continue
    }
    const entry: ManifestInfo = {
      path: manifest.path,
      ecosystem: manifest.ecosystem,
      format: manifest.format,
      declared: manifest.declared,
      resolved: manifest.resolved,
    }
    if (manifest.name) entry.name = manifest.name
    if (manifest.version) entry.version = manifest.version
    if (manifest.warnings && manifest.warnings.length > 0) {
      entry.errors = manifest.warnings.slice(0, MAX_MANIFEST_ERRORS)
    }
    info.push(entry)
  }
  for (const [ecosystem, installed] of installedByEcosystem) {
    const paths = installed.map((manifest) => manifest.path).sort(compareStrings)
    const errors: string[] = []
    for (const manifest of installed) {
      for (const warning of manifest.warnings ?? []) {
        if (errors.length >= MAX_MANIFEST_ERRORS) break
        errors.push(warning)
      }
    }
    info.push({
      path: installedTreePath(paths[0] ?? '', ecosystem),
      ecosystem,
      format: 'installed-tree',
      declared: installed.reduce((count, manifest) => count + manifest.declared, 0),
      resolved: installed.reduce((count, manifest) => count + manifest.resolved, 0),
      ...(errors.length > 0 ? { errors } : {}),
    })
  }
  return info.sort((a, b) => compareStrings(a.path, b.path))
}

function installedTreePath(firstPath: string, ecosystem: Ecosystem): string {
  const segments = firstPath.split('/')
  const markers: Record<string, string> = {
    npm: 'node_modules',
    pypi: 'site-packages',
    composer: 'vendor',
    go: 'vendor',
  }
  const marker = markers[ecosystem]
  if (marker) {
    const index = segments.indexOf(marker)
    if (index !== -1) return [...segments.slice(0, index + 1), '**'].join('/')
  }
  const slash = firstPath.lastIndexOf('/')
  return slash === -1 ? firstPath : `${firstPath.slice(0, slash)}/**`
}

/* -------------------------------------------------------------------------- */
/* Project info                                                               */
/* -------------------------------------------------------------------------- */

function cleanProjectName(name: string): string {
  return name
    .trim()
    .replace(/[-_](main|master)$/i, '')
    .replace(/[-_](v|version[-_]?)?\d+(\.\d+){1,3}$/i, '')
    .trim()
}

function rootNameCandidate(manifests: readonly ParsedManifest[]): ParsedManifest | null {
  const candidates = manifests.filter((manifest) => !manifest.installedTree && manifest.name)
  if (candidates.length === 0) return null
  const scored = [...candidates].sort((a, b) => {
    const aPath = a.path
    const bPath = b.path
    const aDepth = aPath.includes('/') ? aPath.split('/').length : 0
    const bDepth = bPath.includes('/') ? bPath.split('/').length : 0
    const depth = aDepth - bDepth
    if (depth !== 0) return depth
    const aFormat = a.format.split(' ')[0] ?? a.format
    const bFormat = b.format.split(' ')[0] ?? b.format
    const aPriority = MANIFEST_NAME_PRIORITY.get(aFormat) ?? 50
    const bPriority = MANIFEST_NAME_PRIORITY.get(bFormat) ?? 50
    if (aPriority !== bPriority) return aPriority - bPriority
    return compareStrings(aPath, bPath)
  })
  return scored[0] ?? null
}

function buildProject(
  manifests: readonly ParsedManifest[],
  components: readonly BomComponent[],
  roots: string[],
  markers: readonly string[],
  sourceName: string,
): BomProject {
  const candidate = rootNameCandidate(manifests)
  let name = candidate?.name ? cleanProjectName(candidate.name) : ''
  if (!name) {
    const fromSource = cleanProjectName(
      sourceName.replace(/\.(zip|tar|tgz|tar\.gz)$/i, '').replace(/\/+$/, ''),
    )
    name = fromSource || 'project'
  }
  const project: BomProject = {
    name,
    ecosystems: sortEcosystems(components.map((component) => component.type)),
    roots: [...roots],
  }
  if (candidate?.version) project.version = candidate.version
  const monorepos = new Set<string>(markers)
  for (const manifest of manifests) {
    for (const tool of manifest.monorepoTools ?? []) monorepos.add(tool)
  }
  if (monorepos.size > 0) {
    project.monorepo = [...monorepos].sort((a, b) => {
      const aIndex = MONOREPO_ORDER.indexOf(a)
      const bIndex = MONOREPO_ORDER.indexOf(b)
      const aRank = aIndex === -1 ? MONOREPO_ORDER.length : aIndex
      const bRank = bIndex === -1 ? MONOREPO_ORDER.length : bIndex
      if (aRank !== bRank) return aRank - bRank
      return compareStrings(a, b)
    })
  }
  return project
}

/* -------------------------------------------------------------------------- */
/* Document id / timestamp                                                     */
/* -------------------------------------------------------------------------- */

function defaultDocumentId(): string {
  const cryptoApi = globalThis.crypto as { randomUUID?: () => string } | undefined
  if (cryptoApi && typeof cryptoApi.randomUUID === 'function') {
    return `bom_${cryptoApi.randomUUID().replace(/-/g, '')}`
  }
  let id = 'bom_'
  for (let index = 0; index < 32; index += 1) id += Math.floor(Math.random() * 16).toString(16)
  return id
}

/**
 * Identity of a project manifest itself (workspace member/project package).
 * Components that match one of these identities are internal packages, not
 * third-party dependencies, and are excluded from the inventory.
 */
function manifestInternalIdentities(manifests: readonly ParsedManifest[]): Set<string> {
  const identities = new Set<string>()
  for (const manifest of manifests) {
    if (manifest.installedTree || !manifest.name) continue
    const name = manifest.name.trim()
    if (!name) continue
    switch (manifest.ecosystem) {
      case 'npm':
      case 'composer': {
        const slash = name.indexOf('/')
        if (slash > 0 && slash < name.length - 1) {
          identities.add(identityKey({ type: manifest.ecosystem, namespace: name.slice(0, slash), name: name.slice(slash + 1) }))
        } else {
          identities.add(identityKey({ type: manifest.ecosystem, name }))
        }
        break
      }
      case 'pypi':
      case 'cargo':
      case 'gem':
      case 'pub':
      case 'hex':
      case 'conda':
      case 'cran':
      case 'hackage':
      case 'luarocks':
      case 'cocoapods':
        identities.add(identityKey({ type: manifest.ecosystem, name }))
        break
      default:
        break
    }
  }
  return identities
}

/* -------------------------------------------------------------------------- */
/* Assembly                                                                    */
/* -------------------------------------------------------------------------- */

/**
 * Assemble the final document from parsed manifests.
 *
 * The pipeline: dedupe by identity -> reconcile resolved/unresolved versions ->
 * assign refs -> rebuild graph -> filter dev/limits -> stats/project.
 */
export function assembleDocument(input: AssembleInput): BomDocument {
  const manifests = [...input.manifests].sort((a, b) => compareStrings(a.path, b.path))
  const warnings: string[] = [...input.warnings]
  const warningKeys = new Set(warnings)

  const pushWarning = (message: string): void => {
    const normalized = message.trim()
    if (!normalized || warningKeys.has(normalized)) return
    warningKeys.add(normalized)
    warnings.push(normalized)
  }

  // 1. Flatten components, skipping internal project/workspace packages.
  const internalIdentities = manifestInternalIdentities(manifests)
  const groups = new Map<string, { type: Ecosystem; namespace: string | undefined; name: string; occurrences: Occurrence[] }>()
  for (let manifestIndex = 0; manifestIndex < manifests.length; manifestIndex += 1) {
    const manifest = manifests[manifestIndex] as ParsedManifest
    for (const raw of manifest.components) {
      const name = raw.name.trim()
      if (!name) {
        if (!manifest.installedTree) {
          addWarning(manifest, 'ignored a component with an empty name')
        }
        continue
      }
      const namespace = raw.namespace?.trim() || undefined
      const key = identityKey({ ...raw, name, namespace })
      if (internalIdentities.has(key)) continue
      const occurrence: Occurrence = { raw, manifestPath: manifest.path, manifestIndex }
      const existing = groups.get(key)
      if (existing) existing.occurrences.push(occurrence)
      else groups.set(key, { type: raw.type, namespace, name, occurrences: [occurrence] })
    }
  }

  // 2. Resolve each identity group into one or more versioned components.
  const merged: MergedComponent[] = []
  const groupWarnings = new Map<string, string[]>()
  for (const group of groups.values()) {
    const result = resolveGroup(group.type, group.namespace, group.name, group.occurrences)
    merged.push(...result.components)
    for (const [manifestPath, messages] of result.warnings) {
      const list = groupWarnings.get(manifestPath)
      if (list) list.push(...messages)
      else groupWarnings.set(manifestPath, [...messages])
    }
  }
  for (const [manifestPath, messages] of groupWarnings) {
    const manifest = manifests.find((candidate) => candidate.path === manifestPath)
    if (manifest) {
      for (const message of messages) addWarning(manifest, message)
    }
  }

  // 3. Assign final refs, guarding against pathological collisions.
  const byRef = new Map<string, MergedComponent>()
  const keyMaps = new Map<number, Map<string, string>>()
  const duplicateRefs: MergedComponent[] = []
  for (const entry of merged) {
    const ref = entry.component.ref
    const existing = byRef.get(ref)
    if (existing) {
      duplicateRefs.push(entry)
      continue
    }
    byRef.set(ref, entry)
  }
  for (const entry of duplicateRefs) {
    let suffix = 2
    let ref = `${entry.component.ref}#${suffix}`
    while (byRef.has(ref)) {
      suffix += 1
      ref = `${entry.component.ref}#${suffix}`
    }
    entry.component.ref = ref
    byRef.set(ref, entry)
    pushWarning(`duplicate component reference "${entry.component.ref}" was disambiguated`)
  }
  for (const entry of merged) {
    for (const occurrence of entry.occurrences) {
      const raw = occurrence.raw
      if (!raw.key) continue
      let map = keyMaps.get(occurrence.manifestIndex)
      if (!map) {
        map = new Map()
        keyMaps.set(occurrence.manifestIndex, map)
      }
      if (!map.has(raw.key)) map.set(raw.key, entry.component.ref)
    }
  }

  // 4. Rebuild the dependency graph through the dedupe mapping.
  const edgeMap = new Map<string, BomEdge>()
  for (let manifestIndex = 0; manifestIndex < manifests.length; manifestIndex += 1) {
    const manifest = manifests[manifestIndex] as ParsedManifest
    if (!manifest.edges || manifest.edges.length === 0) continue
    const keyMap = keyMaps.get(manifestIndex)
    if (!keyMap) continue
    for (const edge of manifest.edges) {
      const from = keyMap.get(edge.fromKey)
      const to = keyMap.get(edge.toKey)
      if (!from || !to || from === to) continue
      if (!byRef.has(from) || !byRef.has(to)) continue
      const key = `${from}\u0000${to}`
      const existing = edgeMap.get(key)
      if (!existing) {
        const built: BomEdge = { from, to }
        if (edge.scope) built.scope = edge.scope
        edgeMap.set(key, built)
      } else if (!existing.scope && edge.scope) {
        existing.scope = edge.scope
      }
    }
  }

  // 5. Dev filtering / component cap, keeping ordering deterministic.
  let components = [...byRef.values()].map((entry) => entry.component)
  components.sort(compareComponents)
  if (!input.limits.includeDev) {
    const before = components.length
    components = components.filter((component) => !component.dev)
    if (components.length !== before) {
      pushWarning(`excluded ${before - components.length} development-only component(s)`)
    }
  }
  if (components.length > input.limits.maxComponents) {
    const dropped = components.length - input.limits.maxComponents
    components = components.slice(0, input.limits.maxComponents)
    pushWarning(
      `component limit of ${input.limits.maxComponents} reached; ${dropped} component(s) were omitted`,
    )
  }
  const keptRefs = new Set(components.map((component) => component.ref))

  // 6. Prune edges and attach per-component dependency lists.
  const edges = [...edgeMap.values()]
    .filter((edge) => keptRefs.has(edge.from) && keptRefs.has(edge.to))
    .sort((a, b) => compareStrings(a.from, b.from) || compareStrings(a.to, b.to))
  const childrenByRef = new Map<string, string[]>()
  const hasIncoming = new Set<string>()
  for (const edge of edges) {
    hasIncoming.add(edge.to)
    const children = childrenByRef.get(edge.from)
    if (children) {
      if (!children.includes(edge.to) && children.length < MAX_COMPONENT_DEPENDENCIES) children.push(edge.to)
    } else {
      childrenByRef.set(edge.from, [edge.to])
    }
  }
  for (const component of components) {
    const children = childrenByRef.get(component.ref)
    if (children && children.length > 0) component.dependencies = children.sort(compareStrings)
  }

  // 7. Roots: direct components plus a graph-derived fallback for ecosystems
  //    whose lockfiles do not record direct dependencies (composer.lock,
  //    Poetry, ...). The UI builds the hierarchy from these roots.
  let roots = components.filter((component) => component.direct).map((component) => component.ref).sort(compareStrings)
  const ecosystemsWithDirect = new Set(
    components.filter((component) => component.direct).map((component) => component.type),
  )
  const inferredRoots: string[] = []
  const inferredEcosystems = new Set<Ecosystem>()
  for (const ecosystem of sortEcosystems(components.map((component) => component.type))) {
    if (ecosystemsWithDirect.has(ecosystem)) continue
    const candidates = components.filter(
      (component) => component.type === ecosystem && !hasIncoming.has(component.ref),
    )
    if (candidates.length === 0) continue
    inferredEcosystems.add(ecosystem)
    for (const candidate of candidates) inferredRoots.push(candidate.ref)
  }
  if (inferredRoots.length > 0) {
    for (const ecosystem of inferredEcosystems) {
      pushWarning(`direct dependencies were not recorded for ${ecosystem}; roots were inferred from the dependency graph`)
    }
    const inferred = [...new Set([...roots, ...inferredRoots])].sort(compareStrings)
    roots = inferred.slice(0, 2000)
  }
  if (roots.length === 0 && components.length > 0) {
    const fallback = components
      .filter((component) => !hasIncoming.has(component.ref))
      .map((component) => component.ref)
      .sort(compareStrings)
    if (fallback.length > 0) {
      roots = fallback.slice(0, 1000)
      pushWarning('project roots were inferred from the dependency graph')
    }
  }

  // 8. Manifest info + warnings.
  const manifestInfo = aggregateManifests(manifests)
  const manifestWarnings: string[] = []
  for (const manifest of manifests) {
    for (const manifestWarning of manifest.warnings ?? []) {
      manifestWarnings.push(`${manifest.path}: ${manifestWarning}`)
    }
  }
  for (const manifestWarning of manifestWarnings) pushWarning(manifestWarning)
  if (warnings.length > MAX_DOCUMENT_WARNINGS) {
    const suppressed = warnings.length - MAX_DOCUMENT_WARNINGS + 1
    warnings.length = MAX_DOCUMENT_WARNINGS - 1
    warnings.push(`… ${suppressed} additional warning(s) were suppressed`)
  }

  // 9. Stats.
  const ecosystems: Partial<Record<Ecosystem, number>> = {}
  for (const ecosystem of sortEcosystems(components.map((component) => component.type))) {
    ecosystems[ecosystem] = 0
  }
  let direct = 0
  let dev = 0
  let optional = 0
  let unresolved = 0
  for (const component of components) {
    ecosystems[component.type] = (ecosystems[component.type] ?? 0) + 1
    if (component.direct) direct += 1
    if (component.dev) dev += 1
    if (component.optional) optional += 1
    if (component.version === '') unresolved += 1
  }
  const now = input.now ? input.now() : new Date()
  const stats: BomStats = {
    manifests: manifestInfo.length,
    components: components.length,
    direct,
    transitive: components.length - direct,
    dev,
    optional,
    unresolved,
    ecosystems,
    filesScanned: input.filesScanned,
    bytesRead: input.bytesRead,
    durationMs: Math.max(0, now.getTime() - input.startedAt),
  }

  const project = buildProject(manifests, components, roots, input.markers, input.source.name)
  roots = roots.filter((ref) => keptRefs.has(ref))
  project.roots = roots

  return {
    schemaVersion: 1,
    id: input.documentId ?? defaultDocumentId(),
    generatedAt: now.toISOString(),
    generator: { name: GENERATOR_NAME, version: CORE_VERSION },
    project,
    components,
    edges,
    manifests: manifestInfo,
    stats,
    source: input.source,
    warnings,
  }
}
