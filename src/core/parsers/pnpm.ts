/**
 * pnpm lockfile parser (v5/v6 and v9 layouts).
 *
 * pnpm locks record the dependency graph per importer (workspace project) and a
 * flat `packages` (v6) / `snapshots` (v9) section. We:
 *  1. resolve importer dependency specs to concrete package identities (direct)
 *  2. build the package graph from `dependencies` maps
 *  3. propagate dev-ness: a package reachable from a production importer edge
 *     is a production dependency, dev-only reachable packages are dev
 */

import type { PackageScope } from '@/types'
import type { ParsedManifest, RawComponent } from '../internal-types'
import {
  addEdge,
  addWarning,
  asRecord,
  asString,
  componentSource,
  createManifest,
  finalizeManifest,
  hashesFromIntegrity,
  licensesFrom,
  npmNameParts,
  parseYamlText,
  rawComponent,
  readRecord,
  readString,
} from './shared'

interface PnpmPackageId {
  name: string
  version: string
  /** Peer-resolution suffix, e.g. `(react@18.2.0)`. */
  suffix: string
  key: string
}

/** Strip peer-resolution suffixes from a pnpm version reference. */
export function cleanPnpmVersion(version: string): { version: string; suffix: string } {
  const paren = version.indexOf('(')
  if (paren !== -1) return { version: version.slice(0, paren), suffix: version.slice(paren) }
  // pnpm v5/v6 peer suffixes use `_react@17.0.2` (a single underscore + peer name).
  const underscore = version.indexOf('_')
  if (underscore > 0) {
    const rest = version.slice(underscore + 1)
    if (/^@?[a-z0-9]/.test(rest) && !/^[0-9]/.test(rest)) {
      return { version: version.slice(0, underscore), suffix: version.slice(underscore) }
    }
  }
  return { version, suffix: '' }
}

/** Parse a pnpm package key from v9 (`name@version`) or v5/v6 (`/name/version`). */
export function parsePnpmPackageKey(key: string): PnpmPackageId | null {
  const raw = key.trim()
  if (!raw) return null
  if (raw.startsWith('/')) {
    const rest = raw.slice(1)
    if (rest.startsWith('@')) {
      const slash = rest.indexOf('/')
      if (slash <= 1) return null
      const name = rest.slice(0, slash)
      const versionPart = rest.slice(slash + 1)
      const { version, suffix } = cleanPnpmVersion(versionPart)
      if (!version) return null
      return { name, version, suffix, key: raw }
    }
    const slash = rest.lastIndexOf('/')
    if (slash <= 0) return null
    const name = rest.slice(0, slash)
    const versionPart = rest.slice(slash + 1)
    const { version, suffix } = cleanPnpmVersion(versionPart)
    if (!version) return null
    return { name, version, suffix, key: raw }
  }
  const at = raw.lastIndexOf('@')
  if (at <= 0) return null
  const name = raw.slice(0, at)
  const { version, suffix } = cleanPnpmVersion(raw.slice(at + 1))
  if (!version || !/^\d/.test(version)) return null
  return { name, version, suffix, key: raw }
}

interface ImporterDependency {
  name: string
  specifier: string
  version: string
  dev: boolean
  optional: boolean
}

interface PnpmPackageNode {
  id: PnpmPackageId
  record: Record<string, unknown>
  dev: boolean
  optional: boolean
  integrity: string
  license: string
  dependencies: Map<string, string>
  optionalDependencies: Map<string, string>
}

function readVersionSpec(value: unknown): { specifier: string; version: string } {
  if (typeof value === 'string') {
    return { specifier: value, version: value }
  }
  const record = asRecord(value)
  if (!record) return { specifier: '', version: '' }
  const version = readString(record, 'version')
  const specifier = readString(record, 'specifier') || version
  return { specifier, version }
}

/** Map of resolved version string -> try to match package. */
function depVersionForResolution(value: unknown): string {
  if (typeof value === 'string') return cleanPnpmVersion(value).version
  const record = asRecord(value)
  if (!record) return ''
  return cleanPnpmVersion(readString(record, 'version')).version
}

function collectImporters(record: Record<string, unknown>): ImporterDependency[] {
  const importers = readRecord(record, 'importers')
  const declarations: ImporterDependency[] = []
  if (importers) {
    for (const rawImporter of Object.values(importers)) {
      const importer = asRecord(rawImporter)
      if (!importer) continue
      const sections: Array<[string, boolean, boolean]> = [
        ['dependencies', false, false],
        ['devDependencies', true, false],
        ['optionalDependencies', false, true],
      ]
      for (const [section, dev, optional] of sections) {
        const dependencies = readRecord(importer, section)
        if (!dependencies) continue
        for (const [name, rawSpec] of Object.entries(dependencies)) {
          const spec = readVersionSpec(rawSpec)
          declarations.push({
            name,
            specifier: spec.specifier,
            version: cleanPnpmVersion(spec.version).version,
            dev,
            optional,
          })
        }
      }
    }
    return declarations
  }
  // v5 lockfiles have no importers section: the root spec lives in `specifiers`.
  const specifiers = readRecord(record, 'specifiers')
  const dependencies = readRecord(record, 'dependencies')
  if (specifiers && dependencies) {
    for (const [name, rawSpec] of Object.entries(dependencies)) {
      const version = depVersionForResolution(rawSpec)
      const specifier = asString(specifiers[name])
      declarations.push({ name, specifier, version, dev: false, optional: false })
    }
    const devDependencies = readRecord(record, 'devDependencies')
    if (devDependencies) {
      for (const [name, rawSpec] of Object.entries(devDependencies)) {
        const version = depVersionForResolution(rawSpec)
        declarations.push({ name, specifier: asString(specifiers[name]), version, dev: true, optional: false })
      }
    }
  }
  return declarations
}

/** Parse `pnpm-lock.yaml`. */
export function parsePnpmLock(path: string, text: string): ParsedManifest {
  const root = asRecord(parseYamlText(text))
  if (!root) throw new Error('pnpm-lock.yaml must be a YAML mapping')
  const manifest = createManifest(path, 'npm', 'pnpm-lock.yaml')
  const importers = readRecord(root, 'importers')
  if (importers && Object.keys(importers).length > 1) {
    manifest.monorepoTools = ['pnpm-workspace']
  }

  const packageNodes = new Map<string, PnpmPackageNode>()
  const packagesSection = readRecord(root, 'packages')
  const snapshotsSection = readRecord(root, 'snapshots')
  const graphSection = snapshotsSection ?? packagesSection
  const metadataSection = packagesSection ?? snapshotsSection

  if (metadataSection) {
    for (const [key, rawRecord] of Object.entries(metadataSection)) {
      const id = parsePnpmPackageKey(key)
      if (!id) continue
      const record = asRecord(rawRecord) ?? {}
      const resolution = readRecord(record, 'resolution')
      const node: PnpmPackageNode = {
        id,
        record,
        dev: record.dev === true,
        optional: record.optional === true,
        integrity: resolution ? readString(resolution, 'integrity') : '',
        license: readString(record, 'license'),
        dependencies: new Map(),
        optionalDependencies: new Map(),
      }
      packageNodes.set(key, node)
    }
  }
  if (graphSection) {
    for (const [key, rawRecord] of Object.entries(graphSection)) {
      const node = packageNodes.get(key)
      if (!node) continue
      const record = asRecord(rawRecord) ?? {}
      const dependencies = readRecord(record, 'dependencies')
      if (dependencies) {
        for (const [name, version] of Object.entries(dependencies)) {
          const resolved = depVersionForResolution(version)
          if (resolved) node.dependencies.set(name, resolved)
        }
      }
      const optionalDependencies = readRecord(record, 'optionalDependencies')
      if (optionalDependencies) {
        for (const [name, version] of Object.entries(optionalDependencies)) {
          const resolved = depVersionForResolution(version)
          if (resolved) node.optionalDependencies.set(name, resolved)
        }
      }
    }
  }

  // Index name -> version -> node key (multiple peer variants possible).
  const byNameVersion = new Map<string, string[]>()
  for (const [key, node] of packageNodes) {
    const indexKey = `${node.id.name}\u0000${node.id.version}`
    const list = byNameVersion.get(indexKey)
    if (list) list.push(key)
    else byNameVersion.set(indexKey, [key])
  }
  const lookup = (name: string, version: string): string | null => {
    const list = byNameVersion.get(`${name}\u0000${version}`)
    if (!list || list.length === 0) return null
    // Prefer the variant without peer-resolution suffix for stable graph output.
    for (const key of list) {
      const node = packageNodes.get(key)
      if (node && !node.id.suffix) return key
    }
    return list[0] ?? null
  }

  const declarations = collectImporters(root)
  const directFlags = new Map<string, { specifier: string; scope: PackageScope }>()
  for (const declaration of declarations) {
    const targetKey = lookup(declaration.name, declaration.version)
    if (!targetKey) {
      if (declaration.version) {
        addWarning(
          manifest,
          `pnpm importer dependency ${declaration.name}@${declaration.version} was not found in the package graph`,
        )
      }
      continue
    }
    const scope: PackageScope = declaration.dev ? 'dev' : declaration.optional ? 'optional' : 'required'
    const existing = directFlags.get(targetKey)
    const priority: Record<PackageScope, number> = {
      required: 0,
      build: 1,
      test: 2,
      peer: 3,
      dev: 4,
      optional: 5,
      unknown: 6,
    }
    if (!existing || priority[scope] < priority[existing.scope]) {
      directFlags.set(targetKey, { specifier: declaration.specifier, scope })
    }
  }

  // Reachability propagation: production roots beat dev roots; a package only
  // reachable from dev importers is a development dependency.
  const productionReachable = new Set<string>()
  const devReachable = new Set<string>()
  const walk = (roots: Iterable<string>, visited: Set<string>): void => {
    const queue = [...roots]
    while (queue.length > 0) {
      const key = queue.pop() ?? ''
      if (!key || visited.has(key)) continue
      visited.add(key)
      const node = packageNodes.get(key)
      if (!node) continue
      for (const [dependencyName, version] of node.dependencies) {
        const targetKey = lookup(dependencyName, version)
        if (targetKey && !visited.has(targetKey)) queue.push(targetKey)
      }
      for (const [dependencyName, version] of node.optionalDependencies) {
        const targetKey = lookup(dependencyName, version)
        if (targetKey && !visited.has(targetKey)) queue.push(targetKey)
      }
    }
  }
  const productionRoots: string[] = []
  const devRoots: string[] = []
  for (const [key, flag] of directFlags) {
    if (flag.scope === 'dev') devRoots.push(key)
    else productionRoots.push(key)
  }
  walk(productionRoots, productionReachable)
  walk(devRoots, devReachable)

  for (const [key, node] of packageNodes) {
    const parts = npmNameParts(node.id.name)
    if (!parts.name) continue
    const directFlag = directFlags.get(key)
    const dev =
      node.dev ||
      (directFlag
        ? directFlag.scope === 'dev'
        : !productionReachable.has(key) && devReachable.has(key))
    const optional = node.optional || directFlag?.scope === 'optional'
    const scope: PackageScope = directFlag
      ? directFlag.scope
      : dev
        ? 'dev'
        : optional
          ? 'optional'
          : 'required'
    const depKeys: string[] = []
    for (const [dependencyName, version] of node.dependencies) {
      const targetKey = lookup(dependencyName, version)
      if (!targetKey || targetKey === key) continue
      if (!depKeys.includes(targetKey)) depKeys.push(targetKey)
      addEdge(manifest, key, targetKey)
    }
    for (const [dependencyName, version] of node.optionalDependencies) {
      const targetKey = lookup(dependencyName, version)
      if (!targetKey || targetKey === key) continue
      if (!depKeys.includes(targetKey)) depKeys.push(targetKey)
      addEdge(manifest, key, targetKey, 'optional')
    }
    const hashes = node.integrity ? hashesFromIntegrity(node.integrity) : []
    const component: RawComponent = rawComponent({
      type: 'npm',
      namespace: parts.namespace,
      name: parts.name,
      version: node.id.version,
      scope,
      direct: directFlag !== undefined,
      dev,
      optional,
      licenses: licensesFrom(node.license),
      hashes,
      integrity: node.integrity || undefined,
      source: componentSource(path, 'lockfile', {
        path: key,
        raw: directFlag?.specifier,
      }),
      key,
      depKeys,
      extra: node.id.suffix ? { peerSuffix: node.id.suffix } : undefined,
    })
    manifest.components.push(component)
  }

  return finalizeManifest(manifest)
}
