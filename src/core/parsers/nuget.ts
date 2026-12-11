/**
 * .NET / NuGet ecosystem parsers.
 *
 * Formats: `packages.lock.json` (target-framework dependency graphs),
 * `packages.config` (legacy projects), `*.csproj`/`*.fsproj`/`*.vbproj`
 * PackageReference declarations and `Directory.Packages.props` central package
 * versions (support entries that resolve version-less PackageReferences).
 */

import type { PackageScope } from '@/types'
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
  hashFromHex,
  parseJson,
  parseXmlText,
  rawComponent,
  readRecord,
  readString,
  xmlChild,
  xmlChildText,
  xmlChildren,
} from './shared'

function looksLikeExactVersion(value: string): boolean {
  return /^\d+(\.\d+){1,3}([-+][0-9A-Za-z.-]+)?$/.test(value)
}

/* -------------------------------------------------------------------------- */
/* packages.lock.json                                                          */
/* -------------------------------------------------------------------------- */

interface NugetLockEntry {
  name: string
  version: string
  type: string
  requested: string
  contentHash: string
  framework: string
  dependencies: Map<string, string>
}

/** Parse `packages.lock.json`. */
export function parseNugetLock(path: string, text: string): ParsedManifest {
  const root = asRecord(parseJson(text))
  if (!root) throw new Error('packages.lock.json must contain a JSON object')
  const manifest = createManifest(path, 'nuget', 'packages.lock.json')
  const dependencies = readRecord(root, 'dependencies')
  if (!dependencies) return finalizeManifest(manifest)

  const entries: NugetLockEntry[] = []
  for (const [framework, rawTargets] of Object.entries(dependencies)) {
    const targets = asRecord(rawTargets)
    if (!targets) continue
    for (const [name, rawEntry] of Object.entries(targets)) {
      const entry = asRecord(rawEntry)
      if (!entry) continue
      const type = readString(entry, 'type')
      if (type.toLowerCase() === 'project') continue
      const version = cleanVersion(entry.resolved)
      if (!name) continue
      const dependenciesMap = readRecord(entry, 'dependencies')
      entries.push({
        name,
        version,
        type,
        requested: readString(entry, 'requested'),
        contentHash: readString(entry, 'contentHash'),
        framework,
        dependencies: new Map(
          dependenciesMap
            ? Object.entries(dependenciesMap).map(([key, value]) => [key, cleanVersion(value)])
            : [],
        ),
      })
    }
  }

  const byName = new Map<string, NugetLockEntry[]>()
  for (const entry of entries) {
    const list = byName.get(entry.name)
    if (list) list.push(entry)
    else byName.set(entry.name, [entry])
  }
  const keyOf = (entry: NugetLockEntry): string => `${entry.framework}:${entry.name}`
  for (const entry of entries) {
    const depKeys: string[] = []
    for (const [dependencyName, dependencyVersion] of entry.dependencies) {
      const candidates = byName.get(dependencyName)
      if (!candidates || candidates.length === 0) continue
      const target =
        candidates.find((candidate) => candidate.version === dependencyVersion && candidate.framework === entry.framework) ??
        candidates.find((candidate) => candidate.version === dependencyVersion) ??
        candidates[0]
      if (!target) continue
      const targetKey = keyOf(target)
      if (!depKeys.includes(targetKey)) depKeys.push(targetKey)
      addEdge(manifest, keyOf(entry), targetKey)
    }
    const hash = hashFromHex(entry.contentHash) ?? (entry.contentHash ? { alg: 'sha512' as const, content: entry.contentHash } : null)
    manifest.components.push(
      rawComponent({
        type: 'nuget',
        name: entry.name,
        version: entry.version,
        scope: 'required',
        direct: entry.type.toLowerCase() === 'direct',
        dev: false,
        optional: false,
        devKnown: false,
        optionalKnown: false,
        source: componentSource(path, 'lockfile', {
          path: keyOf(entry),
          raw: entry.requested || undefined,
        }),
        hashes: hash ? [hash] : [],
        key: keyOf(entry),
        depKeys,
        extra: { framework: entry.framework },
      }),
    )
  }
  return finalizeManifest(manifest)
}

/* -------------------------------------------------------------------------- */
/* packages.config                                                             */
/* -------------------------------------------------------------------------- */

/** Parse legacy `packages.config`. */
export function parsePackagesConfig(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'nuget', 'packages.config')
  const root = asRecord(parseXmlText(text))
  const packages = root ? asRecord(xmlChild(root, 'packages')) : null
  for (const node of xmlChildren(packages, 'package')) {
    const id = asString(node['@_id']).trim()
    const version = cleanVersion(node['@_version'])
    if (!id) continue
    const dev = asString(node['@_developmentDependency']).toLowerCase() === 'true'
    manifest.components.push(
      rawComponent({
        type: 'nuget',
        name: id,
        version: looksLikeExactVersion(version) ? version : '',
        scope: dev ? 'dev' : 'required',
        direct: true,
        dev,
        optional: false,
        source: componentSource(path, 'manifest', { raw: version || undefined }),
        key: id,
      }),
    )
  }
  return finalizeManifest(manifest)
}

/* -------------------------------------------------------------------------- */
/* csproj / fsproj / vbproj                                                    */
/* -------------------------------------------------------------------------- */

interface ProjectReferenceDependency {
  name: string
  version: string
  raw: string
  dev: boolean
}

function csprojFormat(path: string): string {
  if (path.endsWith('.fsproj')) return 'fsproj'
  if (path.endsWith('.vbproj')) return 'vbproj'
  return 'csproj'
}

/** Parse an SDK-style project file's PackageReference items. */
export function parseProjectFile(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'nuget', csprojFormat(path))
  const root = asRecord(parseXmlText(text))
  const project = root ? asRecord(xmlChild(root, 'Project')) ?? root : null
  if (!project) throw new Error('project file must contain a <Project> element')

  const dependencies: ProjectReferenceDependency[] = []
  for (const itemGroup of xmlChildren(project, 'ItemGroup')) {
    const condition = asString(itemGroup['@_Condition'])
    const dev = /test|benchmark/i.test(condition)
    for (const reference of xmlChildren(itemGroup, 'PackageReference')) {
      const include = asString(reference['@_Include']).trim()
      if (!include) continue
      if (asString(reference['@_Update']).trim() !== '') continue
      const versionAttribute = asString(reference['@_Version']).trim()
      const versionChild = xmlChildText(reference, 'Version').trim()
      const raw = versionAttribute || versionChild
      const version = raw.includes('$') || raw.includes('[') || raw.includes('*') ? '' : cleanVersion(raw)
      dependencies.push({ name: include, version: looksLikeExactVersion(version) ? version : '', raw, dev })
    }
  }
  for (const dependency of dependencies) {
    if (!dependency.version) {
      addWarning(
        manifest,
        `version for PackageReference "${dependency.name}" is not resolved (central package management or a property)`,
      )
    }
    manifest.components.push(
      rawComponent({
        type: 'nuget',
        name: dependency.name,
        version: dependency.version,
        scope: dependency.dev ? 'dev' : 'required',
        direct: true,
        dev: dependency.dev,
        optional: false,
        source: componentSource(path, 'manifest', { raw: dependency.raw || undefined }),
        key: dependency.name,
      }),
    )
  }

  const projectName = basenameWithoutExtension(path)
  if (projectName) manifest.name = projectName
  return finalizeManifest(manifest)
}

function basenameWithoutExtension(path: string): string {
  const name = path.split('/').pop() ?? path
  const dot = name.lastIndexOf('.')
  return dot > 0 ? name.slice(0, dot) : name
}

/* -------------------------------------------------------------------------- */
/* Directory.Packages.props                                                    */
/* -------------------------------------------------------------------------- */

/**
 * Parse central package management versions. These are `support` components:
 * they only provide a resolved version for a `PackageReference` declared in a
 * project file; unused package versions are dropped during assembly.
 */
export function parseCentralPackageVersions(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'nuget', 'Directory.Packages.props')
  const root = asRecord(parseXmlText(text))
  const project = root ? asRecord(xmlChild(root, 'Project')) ?? root : null
  if (!project) throw new Error('Directory.Packages.props must contain a <Project> element')
  for (const itemGroup of xmlChildren(project, 'ItemGroup')) {
    for (const node of xmlChildren(itemGroup, 'PackageVersion')) {
      const name = asString(node['@_Include']).trim()
      if (!name) continue
      const rawVersion = asString(node['@_Version']).trim() || xmlChildText(node, 'Version').trim()
      if (!rawVersion || rawVersion.includes('$')) continue
      manifest.components.push(
        rawComponent({
          type: 'nuget',
          name,
          version: looksLikeExactVersion(rawVersion) ? cleanVersion(rawVersion) : '',
          scope: 'required',
          direct: false,
          dev: false,
          optional: false,
          devKnown: false,
          optionalKnown: false,
          support: true,
          source: componentSource(path, 'lockfile', { raw: rawVersion }),
          key: name,
        }),
      )
    }
    for (const node of xmlChildren(itemGroup, 'GlobalPackageReference')) {
      const name = asString(node['@_Include']).trim()
      if (!name) continue
      const rawVersion = asString(node['@_Version']).trim()
      manifest.components.push(
        rawComponent({
          type: 'nuget',
          name,
          version: looksLikeExactVersion(rawVersion) ? cleanVersion(rawVersion) : '',
          scope: 'build',
          direct: false,
          dev: false,
          optional: false,
          devKnown: false,
          optionalKnown: false,
          support: true,
          source: componentSource(path, 'lockfile', { raw: rawVersion || undefined }),
          key: `global:${name}`,
        }),
      )
    }
  }
  return finalizeManifest(manifest)
}

export type { PackageScope }
