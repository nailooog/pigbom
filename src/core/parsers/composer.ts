/**
 * PHP / Composer ecosystem parsers: composer.lock (packages + packages-dev,
 * resolved require graph), composer.json (direct requirements) and the
 * installed `vendor/composer/installed.json` fallback.
 */

import type { BomHash } from '@/types'
import type { ParsedManifest } from '../internal-types'
import {
  addEdge,
  addWarning,
  asRecord,
  asString,
  cleanVersion,
  componentSource,
  createManifest,
  finalizeManifest,
  licensesFrom,
  parseJson,
  rawComponent,
  readRecord,
  readString,
} from './shared'

interface ComposerPackage {
  name: string
  version: string
  dev: boolean
  license: string[]
  require: Map<string, string>
  description: string
  homepage: string
  distUrl: string
  distSha1: string
  sourceUrl: string
}

/** Composer package names are always `vendor/package`. */
export function composerNameParts(name: string): { namespace?: string; name: string } {
  const slash = name.indexOf('/')
  if (slash > 0 && slash < name.length - 1) {
    return { namespace: name.slice(0, slash), name: name.slice(slash + 1) }
  }
  return { name }
}

function isPlatformPackage(name: string): boolean {
  const lower = name.toLowerCase()
  return (
    lower === 'php' ||
    lower === 'php-64bit' ||
    lower === 'hhvm' ||
    lower === 'composer-runtime-api' ||
    lower === 'composer-plugin-api' ||
    lower === 'composer' ||
    lower.startsWith('ext-') ||
    lower.startsWith('lib-')
  )
}

function readComposerPackages(rawList: unknown, dev: boolean): ComposerPackage[] {
  const packages: ComposerPackage[] = []
  if (!Array.isArray(rawList)) return packages
  for (const rawPackage of rawList) {
    const record = asRecord(rawPackage)
    if (!record) continue
    const name = readString(record, 'name')
    const version = cleanVersion(record.version, true)
    if (!name) continue
    const require = new Map<string, string>()
    const requireRecord = readRecord(record, 'require')
    if (requireRecord) {
      for (const [dependencyName, constraint] of Object.entries(requireRecord)) {
        if (isPlatformPackage(dependencyName)) continue
        require.set(dependencyName, asString(constraint))
      }
    }
    const dist = readRecord(record, 'dist')
    const source = readRecord(record, 'source')
    packages.push({
      name,
      version,
      dev,
      license: readLicenseList(record.license),
      require,
      description: readString(record, 'description'),
      homepage: readString(record, 'homepage'),
      distUrl: dist ? readString(dist, 'url') : '',
      distSha1: dist ? readString(dist, 'shasum') : '',
      sourceUrl: source ? readString(source, 'url') : '',
    })
  }
  return packages
}

function readLicenseList(value: unknown): string[] {
  if (typeof value === 'string') return value ? [value] : []
  if (!Array.isArray(value)) return []
  return value.filter((entry): entry is string => typeof entry === 'string')
}

function composerHash(pkg: ComposerPackage): BomHash | null {
  if (!pkg.distSha1) return null
  const content = pkg.distSha1.trim().toLowerCase()
  return /^[0-9a-f]{40}$/.test(content) ? { alg: 'sha1', content } : null
}

/** Parse `composer.lock`. */
export function parseComposerLock(path: string, text: string): ParsedManifest {
  const root = asRecord(parseJson(text))
  if (!root) throw new Error('composer.lock must contain a JSON object')
  const manifest = createManifest(path, 'composer', 'composer.lock')
  const packages = [
    ...readComposerPackages(root.packages, false),
    ...readComposerPackages(root['packages-dev'], true),
  ]
  if (packages.length === 0) {
    addWarning(manifest, 'composer.lock contains no packages')
    return finalizeManifest(manifest)
  }
  const byName = new Map<string, ComposerPackage[]>()
  for (const pkg of packages) {
    const list = byName.get(pkg.name)
    if (list) list.push(pkg)
    else byName.set(pkg.name, [pkg])
  }
  // composer.lock does not record root requirements; direct flags come from a
  // sibling composer.json (merged by the assembler). Lock-only uploads fall back
  // to graph-derived roots during assembly.
  for (const pkg of packages) {
    const parts = composerNameParts(pkg.name)
    const depKeys: string[] = []
    for (const dependencyName of pkg.require.keys()) {
      const candidates = byName.get(dependencyName)
      if (!candidates || candidates.length === 0) continue
      const target = candidates[0] as ComposerPackage
      if (!depKeys.includes(target.name)) depKeys.push(target.name)
      addEdge(manifest, pkg.name, target.name)
    }
    const hash = composerHash(pkg)
    manifest.components.push(
      rawComponent({
        type: 'composer',
        namespace: parts.namespace,
        name: parts.name,
        version: pkg.version,
        scope: pkg.dev ? 'dev' : 'required',
        direct: false,
        dev: pkg.dev,
        optional: false,
        licenses: licensesFrom(pkg.license),
        hashes: hash ? [hash] : [],
        homepage: pkg.homepage || pkg.sourceUrl || undefined,
        description: pkg.description || undefined,
        source: componentSource(path, 'lockfile', {
          path: pkg.name,
          raw: pkg.distUrl || undefined,
        }),
        key: pkg.name,
        depKeys,
        extra: pkg.distUrl ? { distUrl: pkg.distUrl } : undefined,
      }),
    )
  }
  return finalizeManifest(manifest)
}

/** Parse `composer.json` (direct requirements). */
export function parseComposerJson(path: string, text: string): ParsedManifest {
  const root = asRecord(parseJson(text))
  if (!root) throw new Error('composer.json must contain a JSON object')
  const manifest = createManifest(path, 'composer', 'composer.json', {
    name: readString(root, 'name') || undefined,
    version: cleanVersion(readString(root, 'version'), true) || undefined,
  })
  const sections: Array<[string, boolean]> = [
    ['require', false],
    ['require-dev', true],
  ]
  for (const [section, dev] of sections) {
    const record = readRecord(root, section)
    if (!record) continue
    for (const [dependencyName, rawConstraint] of Object.entries(record)) {
      if (isPlatformPackage(dependencyName)) continue
      const constraint = asString(rawConstraint)
      const parts = composerNameParts(dependencyName)
      manifest.components.push(
        rawComponent({
          type: 'composer',
          namespace: parts.namespace,
          name: parts.name,
          // Composer constraints are ranges except for bare `1.2.3`.
          version: /^\d+(\.\d+){1,3}$/.test(constraint.trim()) ? cleanVersion(constraint, true) : '',
          scope: dev ? 'dev' : 'required',
          direct: true,
          dev,
          optional: false,
          source: componentSource(path, 'manifest', { raw: constraint }),
          key: dependencyName,
        }),
      )
    }
  }
  return finalizeManifest(manifest)
}

/** Parse `vendor/composer/installed.json` (installed-tree fallback). */
export function parseComposerInstalled(path: string, text: string): ParsedManifest {
  const root = asRecord(parseJson(text))
  if (!root) throw new Error('installed.json must contain a JSON object')
  const manifest = createManifest(path, 'composer', 'installed.json', { installedTree: true })
  const rawPackages = Array.isArray(root.packages) ? root.packages : []
  const devNames = new Set<string>(
    Array.isArray(root['dev-package-names'])
      ? root['dev-package-names'].filter((name): name is string => typeof name === 'string')
      : [],
  )
  for (const rawPackage of rawPackages) {
    const record = asRecord(rawPackage)
    if (!record) continue
    const name = readString(record, 'name')
    const version = cleanVersion(record.version, true)
    if (!name) continue
    const parts = composerNameParts(name)
    manifest.components.push(
      rawComponent({
        type: 'composer',
        namespace: parts.namespace,
        name: parts.name,
        version,
        scope: devNames.has(name) ? 'dev' : 'required',
        direct: false,
        dev: devNames.has(name),
        optional: false,
        scopeKnown: false,
        licenses: licensesFrom(record.license),
        homepage: readString(record, 'homepage') || undefined,
        description: readString(record, 'description') || undefined,
        installed: true,
        source: componentSource(path, 'installed-tree', { path: name }),
        key: name,
      }),
    )
  }
  return finalizeManifest(manifest)
}
