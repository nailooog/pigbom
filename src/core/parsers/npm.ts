/**
 * npm ecosystem parsers.
 *
 * Formats:
 *  - `package.json` (direct dependencies, workspaces, local alias protocols)
 *  - `package-lock.json` / `npm-shrinkwrap.json` v1 (nested dependency tree) and
 *    v2/v3 (`packages` install-path map), including workspace packages and the
 *    lockfile dependency graph
 *  - installed `node_modules/**\/package.json` fallback
 *
 * Graph resolution for v2/v3 follows Node's module resolution algorithm at the
 * `packages` key level: look for `node_modules/<dep>` inside the dependent
 * package first, then hoist up through every ancestor. For v1 the same walk is
 * applied to the nested JSON tree, with semver range matching to disambiguate
 * multiple candidate versions.
 */

import type { PackageScope } from '@/types'
import type { ParsedManifest, RawComponent } from '../internal-types'
import { basename, dirname } from '../path'
import { isExactVersion, satisfies } from '../semver'
import {
  addEdge,
  addWarning,
  asRecord,
  asString,
  cleanVersion,
  componentSource,
  createManifest,
  exactVersionFromRange,
  finalizeManifest,
  hashesFromIntegrity,
  licensesFrom,
  npmNameFromInstallPath,
  npmNameParts,
  parseJson,
  rawComponent,
  readRecord,
  readString,
} from './shared'

const LOCAL_DEPENDENCY_PROTOCOL = /^(file|link|workspace|portal|patch):/i

export interface NpmDependencyScope {
  field: 'dependencies' | 'devDependencies' | 'optionalDependencies' | 'peerDependencies'
  scope: PackageScope
  dev: boolean
  optional: boolean
}

const NPM_DEPENDENCY_FIELDS: readonly NpmDependencyScope[] = [
  { field: 'dependencies', scope: 'required', dev: false, optional: false },
  { field: 'devDependencies', scope: 'dev', dev: true, optional: false },
  { field: 'optionalDependencies', scope: 'optional', dev: false, optional: true },
  { field: 'peerDependencies', scope: 'peer', dev: false, optional: false },
]

interface DeclaredDependency {
  raw: string
  /** Target package name (differs from the key for `npm:` aliases). */
  target: string
  dev: boolean
  optional: boolean
  scope: PackageScope
}

/** Parse a dependency declaration, resolving `npm:` aliases. */
function normalizeDeclaration(name: string, rawValue: string): { target: string; raw: string } | null {
  const raw = rawValue.trim()
  if (!raw) return null
  if (LOCAL_DEPENDENCY_PROTOCOL.test(raw)) return null
  if (raw.startsWith('npm:')) {
    const targetSpec = raw.slice(4)
    const at = targetSpec.lastIndexOf('@')
    if (at > 0) {
      const targetName = targetSpec.slice(0, at)
      const range = targetSpec.slice(at + 1)
      return { target: targetName, raw: range || '*' }
    }
    return { target: targetSpec, raw: '*' }
  }
  return { target: name, raw }
}

/** Merge duplicated declarations across dependency fields (prod wins over dev). */
function mergeDeclaredDependencies(
  record: Record<string, unknown>,
): Map<string, DeclaredDependency> {
  const declared = new Map<string, DeclaredDependency>()
  for (const { field, scope, dev, optional } of NPM_DEPENDENCY_FIELDS) {
    const dependencies = readRecord(record, field)
    if (!dependencies) continue
    for (const [rawName, rawValue] of Object.entries(dependencies)) {
      const name = rawName.trim()
      if (!name) continue
      const normalized = normalizeDeclaration(name, asString(rawValue))
      if (!normalized) continue
      const existing = declared.get(name)
      if (!existing) {
        declared.set(name, { raw: normalized.raw, target: normalized.target, dev, optional, scope })
        continue
      }
      // A dependency that is both prod and dev is a production dependency.
      existing.dev = existing.dev && dev
      existing.optional = existing.optional && optional
      if (!dev && (existing.scope === 'dev' || existing.scope === 'optional')) {
        existing.scope = scope
      }
    }
  }
  return declared
}

/** Parse `package.json`. */
export function parseNpmPackageJson(path: string, text: string): ParsedManifest {
  const record = asRecord(parseJson(text))
  if (!record) throw new Error('package.json must contain a JSON object')
  const manifest = createManifest(path, 'npm', 'package.json', {
    name: readString(record, 'name') || undefined,
    version: cleanVersion(record.version) || undefined,
  })
  const declared = mergeDeclaredDependencies(record)
  for (const [declarationName, declaration] of [...declared.entries()].sort(([a], [b]) =>
    a.localeCompare(b),
  )) {
    const parts = npmNameParts(declaration.target)
    if (!parts.name) continue
    const version = exactVersionFromRange(declaration.raw)
    const component = rawComponent({
      type: 'npm',
      namespace: parts.namespace,
      name: parts.name,
      version,
      scope: declaration.scope,
      direct: true,
      dev: declaration.dev,
      optional: declaration.optional,
      source: componentSource(path, 'manifest', {
        raw: declaration.raw,
        path: undefined,
      }),
      key: declarationName,
      extra:
        declaration.target !== declarationName
          ? { alias: declarationName }
          : undefined,
    })
    if (!version && !isExactVersion(declaration.raw) && declaration.raw !== '*') {
      addWarning(
        manifest,
        `unresolved range "${declaration.raw}" for ${declaration.target} (no exact version declared)`,
      )
    }
    manifest.components.push(component)
  }

  const workspaces = record.workspaces
  const hasWorkspaces =
    Array.isArray(workspaces) ||
    (asRecord(workspaces) !== null && Array.isArray((asRecord(workspaces) ?? {}).packages))
  if (hasWorkspaces) manifest.monorepoTools = ['npm-workspaces']

  return finalizeManifest(manifest)
}

/* -------------------------------------------------------------------------- */
/* package-lock.json                                                           */
/* -------------------------------------------------------------------------- */

const NODE_MODULES = 'node_modules/'

function resolveInstallPath(
  packages: Record<string, unknown>,
  parentPath: string,
  depName: string,
): string | null {
  let base = parentPath
  for (;;) {
    const candidate = base === '' ? `${NODE_MODULES}${depName}` : `${base}/${NODE_MODULES}${depName}`
    if (candidate in packages) return candidate
    if (base === '') return null
    const marker = base.lastIndexOf(`/${NODE_MODULES}`)
    base = marker === -1 ? '' : base.slice(0, marker)
  }
}

interface DirectFlag {
  raw: string
  scope: PackageScope
}

/** Collect root/workspace dependency declarations and resolve them to install paths. */
function collectRootDirectFlags(
  packages: Record<string, unknown>,
  roots: Array<{ path: string; record: Record<string, unknown> }>,
): Map<string, DirectFlag> {
  const flags = new Map<string, DirectFlag>()
  for (const { path: basePath, record } of roots) {
    for (const { field, scope } of NPM_DEPENDENCY_FIELDS) {
      const dependencies = readRecord(record, field)
      if (!dependencies) continue
      for (const [rawName, rawValue] of Object.entries(dependencies)) {
        const declaration = normalizeDeclaration(rawName.trim(), asString(rawValue))
        if (!declaration) continue
        const key = resolveInstallPath(packages, basePath, rawName.trim())
        if (!key) continue
        const existing = flags.get(key)
        if (!existing || (existing.scope === 'dev' && scope === 'required')) {
          flags.set(key, { raw: declaration.raw, scope })
        }
      }
    }
  }
  return flags
}

interface LockPackageInfo {
  key: string
  name: string
  version: string
}

function packageNameFromKey(key: string): string {
  return npmNameFromInstallPath(key)
}

function isWorkspaceKey(key: string): boolean {
  return key !== '' && !key.includes(NODE_MODULES)
}

function parsePackageLockV2(
  manifest: ParsedManifest,
  rootRecord: Record<string, unknown> | null,
  packages: Record<string, unknown>,
): void {
  const workspaceKeys = new Set(Object.keys(packages).filter(isWorkspaceKey))
  const roots: Array<{ path: string; record: Record<string, unknown> }> = []
  if (rootRecord) roots.push({ path: '', record: rootRecord })
  for (const key of [...workspaceKeys].sort()) {
    const record = asRecord(packages[key])
    if (record) roots.push({ path: key, record })
  }
  if (workspaceKeys.size > 0) manifest.monorepoTools = ['npm-workspaces']
  const directFlags = collectRootDirectFlags(packages, roots)

  const entries = new Map<string, LockPackageInfo>()
  for (const [key, rawEntry] of Object.entries(packages)) {
    if (key === '' || workspaceKeys.has(key)) continue
    const entry = asRecord(rawEntry)
    if (!entry) continue
    if (entry.link === true) continue
    if (entry.extraneous === true && entry.version === undefined) continue
    const name = readString(entry, 'name') || packageNameFromKey(key)
    if (!name) continue
    entries.set(key, { key, name, version: cleanVersion(entry.version) })
  }

  for (const [key, rawEntry] of Object.entries(packages)) {
    if (key === '' || workspaceKeys.has(key)) continue
    const entry = asRecord(rawEntry)
    if (!entry) continue
    if (entry.link === true || entry.extraneous === true) continue
    const info = entries.get(key)
    if (!info) continue
    const parts = npmNameParts(info.name)
    const dev = entry.dev === true
    const optional = entry.optional === true || entry.devOptional === true
    const peer = entry.peer === true
    const scope: PackageScope = dev
      ? 'dev'
      : optional
        ? 'optional'
        : peer
          ? 'peer'
          : 'required'
    const directFlag = directFlags.get(key)
    const integrity = readString(entry, 'integrity')
    const hashes = integrity ? hashesFromIntegrity(integrity) : []
    const license = licensesFrom(entry.license)
    const depKeys: string[] = []
    const addResolvedDependencies = (
      field: 'dependencies' | 'optionalDependencies' | 'peerDependencies',
      edgeScope?: PackageScope,
    ): void => {
      const dependencies = readRecord(entry, field)
      if (!dependencies) return
      for (const dependencyName of Object.keys(dependencies)) {
        const targetKey = resolveInstallPath(packages, key, dependencyName)
        if (!targetKey || !entries.has(targetKey)) continue
        if (!depKeys.includes(targetKey)) depKeys.push(targetKey)
        addEdge(manifest, key, targetKey, edgeScope)
      }
    }
    addResolvedDependencies('dependencies')
    addResolvedDependencies('optionalDependencies', 'optional')
    addResolvedDependencies('peerDependencies', 'peer')

    const component: RawComponent = rawComponent({
      type: 'npm',
      namespace: parts.namespace,
      name: parts.name,
      version: info.version,
      scope: directFlag ? (directFlag.scope === 'dev' ? 'dev' : scope) : scope,
      direct: directFlag !== undefined,
      dev,
      optional,
      licenses: license,
      hashes,
      integrity: integrity || undefined,
      source: componentSource(manifest.path, 'lockfile', {
        path: key,
        raw: directFlag?.raw,
      }),
      key,
      depKeys,
      extra: { installPath: key },
    })
    manifest.components.push(component)
  }
}

interface V1Entry {
  key: string
  name: string
  record: Record<string, unknown>
  version: string
  parent: V1Entry | null
  children: Map<string, V1Entry>
}

function buildV1Tree(dependencies: Record<string, unknown>): { topLevel: Map<string, V1Entry>; root: V1Entry } {
  // A virtual root entry lets dependency resolution hoist all the way to the
  // top-level `dependencies` map, matching npm's installation algorithm.
  const root: V1Entry = { key: '', name: '', record: {}, version: '', parent: null, children: new Map() }
  const visit = (parent: V1Entry, deps: Record<string, unknown>, parentPath: string): void => {
    for (const [name, rawValue] of Object.entries(deps)) {
      const record = asRecord(rawValue)
      if (!record) continue
      const key = parentPath === '' ? `${NODE_MODULES}${name}` : `${parentPath}/${NODE_MODULES}${name}`
      const entry: V1Entry = {
        key,
        name,
        record,
        version: cleanVersion(record.version),
        parent,
        children: new Map(),
      }
      parent.children.set(name, entry)
      const nested = readRecord(record, 'dependencies')
      if (nested) visit(entry, nested, key)
    }
  }
  visit(root, dependencies, '')
  return { topLevel: root.children, root }
}

function resolveV1Entry(entry: V1Entry, depName: string, range: string): V1Entry | null {
  let fallback: V1Entry | null = null
  let ancestors: V1Entry | null = entry.parent
  // First search the dependent's own nested tree, then walk up the hoist chain.
  const ownChild = entry.children.get(depName)
  if (ownChild) {
    if (!range || !ownChild.version || satisfies(ownChild.version, range)) return ownChild
    fallback = ownChild
  }
  while (ancestors) {
    const candidate = ancestors.children.get(depName)
    if (candidate) {
      if (!range || !candidate.version || satisfies(candidate.version, range)) return candidate
      fallback ??= candidate
    }
    ancestors = ancestors.parent
  }
  return fallback
}

function parsePackageLockV1(
  manifest: ParsedManifest,
  rootRecord: Record<string, unknown> | null,
  dependencies: Record<string, unknown>,
): void {
  const { topLevel, root } = buildV1Tree(dependencies)
  const entries: V1Entry[] = []
  const collect = (map: Map<string, V1Entry>): void => {
    for (const entry of map.values()) {
      entries.push(entry)
      collect(entry.children)
    }
  }
  collect(topLevel)

  const directNames = new Set<string>()
  if (rootRecord) {
    for (const { field } of NPM_DEPENDENCY_FIELDS) {
      const declared = readRecord(rootRecord, field)
      if (!declared) continue
      for (const name of Object.keys(declared)) directNames.add(name)
    }
  }

  for (const entry of entries) {
    const record = entry.record
    const dev = record.dev === true
    const optional = record.optional === true
    const parts = npmNameParts(entry.name)
    const requires = readRecord(record, 'requires')
    const depKeys: string[] = []
    if (requires) {
      for (const [depName, rawRange] of Object.entries(requires)) {
        const range = asString(rawRange)
        const target = resolveV1Entry(entry, depName, range)
        if (target) {
          depKeys.push(target.key)
          addEdge(manifest, entry.key, target.key)
        }
      }
    }
    const integrity = readString(record, 'integrity')
    const component = rawComponent({
      type: 'npm',
      namespace: parts.namespace,
      name: parts.name,
      version: entry.version,
      scope: dev ? 'dev' : optional ? 'optional' : 'required',
      direct: directNames.has(entry.name) && entry.parent === root,
      dev,
      optional,
      licenses: licensesFrom(record.license),
      hashes: integrity ? hashesFromIntegrity(integrity) : [],
      integrity: integrity || undefined,
      source: componentSource(manifest.path, 'lockfile', { path: entry.key }),
      key: entry.key,
      depKeys,
      extra: { installPath: entry.key },
    })
    manifest.components.push(component)
  }
}

/** Parse `package-lock.json` / `npm-shrinkwrap.json` v1, v2 or v3. */
export function parseNpmPackageLock(path: string, text: string): ParsedManifest {
  const record = asRecord(parseJson(text))
  if (!record) throw new Error('package-lock.json must contain a JSON object')
  const format = basename(path) === 'npm-shrinkwrap.json' ? 'npm-shrinkwrap.json' : 'package-lock.json'
  const rootRecord = readRecord(record, 'packages')?.[''] as Record<string, unknown> | undefined
  const root = asRecord(rootRecord) ?? null
  const manifest = createManifest(path, 'npm', format, {
    name: root ? readString(root, 'name') || undefined : readString(record, 'name') || undefined,
    version: root
      ? cleanVersion(root.version) || undefined
      : cleanVersion(record.version) || undefined,
  })
  const packages = readRecord(record, 'packages')
  const legacyDependencies = readRecord(record, 'dependencies')
  if (packages && Object.keys(packages).length > 0) {
    parsePackageLockV2(manifest, root, packages)
  } else if (legacyDependencies) {
    parsePackageLockV1(manifest, root, legacyDependencies)
  } else {
    addWarning(manifest, 'lockfile has neither a "packages" nor a "dependencies" section')
  }
  return finalizeManifest(manifest)
}

/* -------------------------------------------------------------------------- */
/* Installed node_modules fallback                                             */
/* -------------------------------------------------------------------------- */

function nameFromInstalledPath(path: string): string {
  const segments = path.split('/')
  const index = segments.lastIndexOf('node_modules')
  if (index !== -1) {
    const rest = segments.slice(index + 1)
    if (rest.length >= 2 && (rest[0] ?? '').startsWith('@')) return `${rest[0]}/${rest[1]}`
    return rest[0] ?? ''
  }
  return basename(dirname(path))
}

/** Parse an installed `node_modules/**\/package.json` as a fallback inventory entry. */
export function parseInstalledNpmPackage(path: string, text: string): ParsedManifest {
  const record = asRecord(parseJson(text))
  if (!record) throw new Error('package.json must contain a JSON object')
  const manifest = createManifest(path, 'npm', 'node_modules/package.json', { installedTree: true })
  const name = readString(record, 'name') || nameFromInstalledPath(path)
  const version = cleanVersion(record.version)
  if (!name) {
    addWarning(manifest, 'installed package.json has no package name')
    return finalizeManifest(manifest)
  }
  if (!version) {
    addWarning(manifest, `installed package "${name}" has no version`)
  }
  const parts = npmNameParts(name)
  manifest.components.push(
    rawComponent({
      type: 'npm',
      namespace: parts.namespace,
      name: parts.name,
      version,
      scope: 'unknown',
      direct: false,
      dev: false,
      optional: false,
      licenses: licensesFrom(record.license ?? record.licenses),
      homepage: readString(record, 'homepage') || undefined,
      description: readString(record, 'description') || undefined,
      source: componentSource(path, 'installed-tree', { path }),
      installed: true,
      key: path,
    }),
  )
  return finalizeManifest(manifest)
}
