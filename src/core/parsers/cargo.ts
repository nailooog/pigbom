/**
 * Rust ecosystem parsers: Cargo.lock (full package graph) and Cargo.toml
 * (direct dependencies + workspace detection).
 */

import type { ParsedManifest } from '../internal-types'
import { compareLooseVersions } from '../semver'
import {
  addEdge,
  addWarning,
  asRecord,
  asString,
  cleanVersion,
  componentSource,
  createManifest,
  finalizeManifest,
  hashFromHex,
  parseTomlText,
  rawComponent,
  readArray,
  readRecord,
  readString,
} from './shared'

interface CargoLockPackage {
  name: string
  version: string
  source: string
  checksum: string
  local: boolean
  dependencies: Array<{ name: string; version: string; source: string }>
}

function parseCargoDependencyString(value: string): { name: string; version: string; source: string } {
  const text = value.trim()
  const sourceMatch = /\(([^)]+)\)\s*$/.exec(text)
  const source = sourceMatch?.[1] ?? ''
  const withoutSource = sourceMatch ? text.slice(0, sourceMatch.index).trim() : text
  const parts = withoutSource.split(/\s+/)
  return {
    name: parts[0] ?? '',
    version: parts[1] ?? '',
    source,
  }
}

/** Parse `Cargo.lock`. */
export function parseCargoLock(path: string, text: string): ParsedManifest {
  const root = asRecord(parseTomlText(text))
  if (!root) throw new Error('Cargo.lock must be a TOML table')
  const manifest = createManifest(path, 'cargo', 'Cargo.lock')
  const lockPackages: CargoLockPackage[] = []
  for (const rawPackage of readArray(root, 'package')) {
    const pkg = asRecord(rawPackage)
    if (!pkg) continue
    const name = readString(pkg, 'name')
    const version = cleanVersion(pkg.version)
    if (!name || !version) continue
    const source = readString(pkg, 'source')
    const dependencies: CargoLockPackage['dependencies'] = []
    for (const rawDependency of readArray(pkg, 'dependencies')) {
      const value = asString(rawDependency)
      if (!value) continue
      const parsed = parseCargoDependencyString(value)
      if (parsed.name) dependencies.push(parsed)
    }
    lockPackages.push({
      name,
      version,
      source,
      checksum: readString(pkg, 'checksum'),
      local: source === '',
      dependencies,
    })
  }

  const byName = new Map<string, CargoLockPackage[]>()
  for (const pkg of lockPackages) {
    const list = byName.get(pkg.name)
    if (list) list.push(pkg)
    else byName.set(pkg.name, [pkg])
  }
  const keyOf = (pkg: CargoLockPackage): string => `${pkg.name} ${pkg.version}`
  const resolve = (dependency: { name: string; version: string }): CargoLockPackage | null => {
    const candidates = byName.get(dependency.name)
    if (!candidates || candidates.length === 0) return null
    if (dependency.version) {
      const exact = candidates.find((candidate) => candidate.version === dependency.version)
      if (exact) return exact
    }
    if (candidates.length === 1) return candidates[0] ?? null
    let best: CargoLockPackage | null = null
    for (const candidate of candidates) {
      if (!best) {
        best = candidate
        continue
      }
      const compared = compareLooseVersions(candidate.version, best.version) ?? 0
      if (compared > 0) best = candidate
    }
    return best
  }

  const localPackages = lockPackages.filter((pkg) => pkg.local)
  if (localPackages.length > 1) manifest.monorepoTools = ['cargo-workspace']
  // Workspace/local crates are the project itself, not components: their lock
  // dependencies are the direct roots of the resolved graph.
  const directFlags = new Set<CargoLockPackage>()
  for (const localPackage of localPackages) {
    for (const dependency of localPackage.dependencies) {
      const target = resolve(dependency)
      if (target && !target.local) directFlags.add(target)
    }
  }

  for (const pkg of lockPackages) {
    if (pkg.local) continue
    const depKeys: string[] = []
    for (const dependency of pkg.dependencies) {
      const target = resolve(dependency)
      if (!target || target.local) continue
      const targetKey = keyOf(target)
      if (!depKeys.includes(targetKey)) depKeys.push(targetKey)
      addEdge(manifest, keyOf(pkg), targetKey)
    }
    const checksum = hashFromHex(pkg.checksum)
    manifest.components.push(
      rawComponent({
        type: 'cargo',
        name: pkg.name,
        version: pkg.version,
        scope: 'required',
        direct: directFlags.has(pkg),
        dev: false,
        optional: false,
        devKnown: false,
        optionalKnown: false,
        scopeKnown: false,
        hashes: checksum ? [checksum] : [],
        source: componentSource(path, 'lockfile', {
          path: keyOf(pkg),
          raw: pkg.source || undefined,
        }),
        key: keyOf(pkg),
        depKeys,
      }),
    )
  }
  return finalizeManifest(manifest)
}

interface CargoTomlDependency {
  name: string
  raw: string
  version: string
  optional: boolean
  local: boolean
}

function readCargoDependency(name: string, value: unknown): CargoTomlDependency {
  if (typeof value === 'string') {
    return {
      name,
      raw: value,
      // Cargo bare versions are caret ranges; only `=1.2.3` is exact.
      version: value.startsWith('=') ? cleanVersion(value.slice(1)) : '',
      optional: false,
      local: false,
    }
  }
  const record = asRecord(value) ?? {}
  const actualName = readString(record, 'package') || name
  const versionSpec = readString(record, 'version')
  const path = readString(record, 'path')
  const git = readString(record, 'git')
  const raw = versionSpec || git || (path ? `path:${path}` : '*')
  return {
    name: actualName,
    raw,
    version: versionSpec.startsWith('=') ? cleanVersion(versionSpec.slice(1)) : '',
    optional: record.optional === true,
    local: path !== '',
  }
}

interface DependencySection {
  key: string
  dev: boolean
  scope: 'required' | 'dev' | 'build'
}

const CARGO_DEPENDENCY_SECTIONS: readonly DependencySection[] = [
  { key: 'dependencies', dev: false, scope: 'required' },
  { key: 'dev-dependencies', dev: true, scope: 'dev' },
  { key: 'build-dependencies', dev: false, scope: 'build' },
]

/** Parse `Cargo.toml`. */
export function parseCargoToml(path: string, text: string): ParsedManifest {
  const root = asRecord(parseTomlText(text))
  if (!root) throw new Error('Cargo.toml must be a TOML table')
  const pkg = readRecord(root, 'package')
  const manifest = createManifest(path, 'cargo', 'Cargo.toml', {
    name: pkg ? readString(pkg, 'name') || undefined : undefined,
    version: pkg ? cleanVersion(pkg.version) || undefined : undefined,
  })
  if (readRecord(root, 'workspace')) {
    manifest.monorepoTools = ['cargo-workspace']
  }

  const addSection = (record: Record<string, unknown>, section: DependencySection): void => {
    for (const [name, value] of Object.entries(record)) {
      const dependency = readCargoDependency(name, value)
      if (dependency.local) {
        continue
      }
      manifest.components.push(
        rawComponent({
          type: 'cargo',
          name: dependency.name,
          version: dependency.version,
          scope: section.scope,
          direct: true,
          dev: section.dev,
          optional: dependency.optional,
          source: componentSource(path, 'manifest', { raw: dependency.raw }),
          key: `${section.key}:${dependency.name}`,
        }),
      )
    }
  }

  for (const section of CARGO_DEPENDENCY_SECTIONS) {
    const record = readRecord(root, section.key)
    if (record) addSection(record, section)
  }
  // Target-specific dependency tables (best effort).
  const target = readRecord(root, 'target')
  if (target) {
    for (const rawTarget of Object.values(target)) {
      const targetRecord = asRecord(rawTarget)
      if (!targetRecord) continue
      for (const section of CARGO_DEPENDENCY_SECTIONS) {
        const record = readRecord(targetRecord, section.key)
        if (record) addSection(record, section)
      }
    }
  }
  // Workspace dependency declarations are constraints for member crates; they
  // are resolved through each member manifest, but the lockfile still maps them.
  const workspace = readRecord(root, 'workspace')
  if (workspace) {
    const workspaceDependencies = readRecord(workspace, 'dependencies')
    if (workspaceDependencies) {
      for (const [name, value] of Object.entries(workspaceDependencies)) {
        const dependency = readCargoDependency(name, value)
        if (dependency.local) continue
        addWarning(
          manifest,
          `workspace dependency "${dependency.name}" is declared centrally (resolved through member crates)`,
        )
      }
    }
    const members = readArray(workspace, 'members')
    if (members.length > 0) manifest.monorepoTools = ['cargo-workspace']
  }

  return finalizeManifest(manifest)
}
