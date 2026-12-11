/**
 * JVM ecosystem parsers.
 *
 * Formats: `pom.xml` (properties + dependencyManagement + parent best-effort,
 * profiles), `gradle.lockfile`, `build.gradle` / `build.gradle.kts` regex
 * fallback and the canonical `gradle/libs.versions.toml` version catalog.
 */

import type { PackageScope } from '@/types'
import type { ParsedManifest } from '../internal-types'
import {
  addWarning,
  asArray,
  asRecord,
  asString,
  cleanVersion,
  componentSource,
  createManifest,
  finalizeManifest,
  licensesFrom,
  parseTomlText,
  parseXmlText,
  rawComponent,
  readRecord,
  readString,
  xmlChild,
  xmlChildText,
  xmlChildren,
  xmlText,
} from './shared'

/* -------------------------------------------------------------------------- */
/* Maven pom.xml                                                               */
/* -------------------------------------------------------------------------- */

function propertyBag(project: Record<string, unknown>, parent: Record<string, unknown> | null): Map<string, string> {
  const properties = new Map<string, string>()
  const propertiesNode = asRecord(xmlChild(project, 'properties'))
  if (propertiesNode) {
    for (const [key, value] of Object.entries(propertiesNode)) {
      properties.set(key, xmlText(value))
    }
  }
  const groupId = xmlChildText(project, 'groupId') || (parent ? xmlChildText(parent, 'groupId') : '')
  const artifactId = xmlChildText(project, 'artifactId')
  const version = xmlChildText(project, 'version') || (parent ? xmlChildText(parent, 'version') : '')
  const parentGroupId = parent ? xmlChildText(parent, 'groupId') : ''
  const parentVersion = parent ? xmlChildText(parent, 'version') : ''
  if (groupId) properties.set('project.groupId', groupId)
  if (artifactId) properties.set('project.artifactId', artifactId)
  if (version) properties.set('project.version', version)
  if (parentGroupId) properties.set('project.parent.groupId', parentGroupId)
  if (parentVersion) properties.set('project.parent.version', parentVersion)
  if (groupId) properties.set('pom.groupId', groupId)
  if (version) properties.set('pom.version', version)
  return properties
}

function resolveProperties(value: string, properties: Map<string, string>, depth = 0): string {
  if (depth > 8 || !value.includes('${')) return value
  const replaced = value.replace(/\$\{([^}]+)\}/g, (match, name: string) => {
    const resolved = properties.get(name)
    if (resolved === undefined) return match
    return resolveProperties(resolved, properties, depth + 1)
  })
  if (replaced === value) return value
  return resolveProperties(replaced, properties, depth + 1)
}

interface MavenDependency {
  groupId: string
  artifactId: string
  version: string
  scope: PackageScope
  dev: boolean
  optional: boolean
  raw: string
}

function mavenScope(scope: string): { scope: PackageScope; dev: boolean } {
  switch (scope) {
    case 'test':
      return { scope: 'test', dev: true }
    case 'provided':
    case 'system':
      return { scope: 'optional', dev: false }
    case 'runtime':
    case 'compile':
    case '':
      return { scope: 'required', dev: false }
    default:
      return { scope: 'required', dev: false }
  }
}

function readMavenDependency(
  node: Record<string, unknown>,
  properties: Map<string, string>,
  managedVersions: Map<string, string>,
): MavenDependency | null {
  const groupId = resolveProperties(xmlChildText(node, 'groupId'), properties)
  const artifactId = resolveProperties(xmlChildText(node, 'artifactId'), properties)
  if (!groupId || !artifactId) return null
  const rawVersion = xmlChildText(node, 'version')
  const managed = managedVersions.get(`${groupId}:${artifactId}`)
  const version = resolveProperties(rawVersion || managed || '', properties)
  const scopeSpec = xmlChildText(node, 'scope').toLowerCase()
  const { scope, dev } = mavenScope(scopeSpec)
  return {
    groupId,
    artifactId,
    version: version.includes('${') ? '' : cleanVersion(version),
    scope,
    dev,
    optional: xmlChildText(node, 'optional').toLowerCase() === 'true' || scope === 'optional',
    raw: [groupId, artifactId, rawVersion || managed || ''].join(':'),
  }
}

function collectDependencies(
  container: Record<string, unknown> | null,
  key: string,
): Record<string, unknown>[] {
  if (!container) return []
  const dependencies = asRecord(xmlChild(container, key))
  if (!dependencies) return []
  return xmlChildren(dependencies, 'dependency')
}

/** Parse `pom.xml`. */
export function parsePom(path: string, text: string): ParsedManifest {
  const root = asRecord(parseXmlText(text))
  const project = root ? asRecord(xmlChild(root, 'project')) ?? root : null
  if (!project) throw new Error('pom.xml must contain a <project> element')
  const parent = asRecord(xmlChild(project, 'parent'))
  const properties = propertyBag(project, parent)
  const manifest = createManifest(path, 'maven', 'pom.xml')
  const artifactId = xmlChildText(project, 'artifactId')
  if (artifactId) manifest.name = artifactId
  const version = xmlChildText(project, 'version') || (parent ? xmlChildText(parent, 'version') : '')
  const resolvedVersion = resolveProperties(version, properties)
  if (resolvedVersion && !resolvedVersion.includes('${')) manifest.version = cleanVersion(resolvedVersion)

  const managedVersions = new Map<string, string>()
  const dependencyManagement = asRecord(xmlChild(project, 'dependencyManagement'))
  if (dependencyManagement) {
    const managed = readRecord(dependencyManagement, 'dependencies')
    for (const node of xmlChildren(managed, 'dependency')) {
      const groupId = resolveProperties(xmlChildText(node, 'groupId'), properties)
      const managedArtifact = resolveProperties(xmlChildText(node, 'artifactId'), properties)
      const managedVersion = resolveProperties(
        xmlChildText(node, 'version') || (parent ? xmlChildText(parent, 'version') : ''),
        properties,
      )
      const scope = xmlChildText(node, 'scope').toLowerCase()
      if (scope === 'import') continue
      if (groupId && managedArtifact && managedVersion && !managedVersion.includes('${')) {
        managedVersions.set(`${groupId}:${managedArtifact}`, managedVersion)
      }
    }
  }

  const addDependencies = (nodes: Record<string, unknown>[]): void => {
    for (const node of nodes) {
      const dependency = readMavenDependency(node, properties, managedVersions)
      if (!dependency) continue
      if (!dependency.version) {
        addWarning(
          manifest,
          `unresolved Maven version for ${dependency.groupId}:${dependency.artifactId} (missing property or dependencyManagement entry)`,
        )
      }
      manifest.components.push(
        rawComponent({
          type: 'maven',
          namespace: dependency.groupId,
          name: dependency.artifactId,
          version: dependency.version,
          scope: dependency.scope,
          direct: true,
          dev: dependency.dev,
          optional: dependency.optional,
          licenses: licensesFrom(xmlChild(project, 'licenses')),
          source: componentSource(path, 'manifest', { raw: dependency.raw }),
          key: `${dependency.groupId}:${dependency.artifactId}`,
        }),
      )
    }
  }

  addDependencies(collectDependencies(project, 'dependencies'))
  // Profile-specific dependencies are included (activation conditions ignored).
  for (const profile of xmlChildren(project, 'profiles')) addDependencies(collectDependencies(profile, 'dependencies'))

  const modulesNode = asRecord(xmlChild(project, 'modules'))
  const moduleValues = modulesNode ? asArray(modulesNode.module) : []
  if (moduleValues.length > 0) {
    manifest.monorepoTools = ['maven-modules']
  }
  return finalizeManifest(manifest)
}

/* -------------------------------------------------------------------------- */
/* Gradle                                                                      */
/* -------------------------------------------------------------------------- */

const GRADLE_DEV_CONFIG = /(test|debug|androidTest|uiTest|lint|benchmark|qa)/i

/** Parse `gradle.lockfile`. */
export function parseGradleLock(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'maven', 'gradle.lockfile')
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith('#')) continue
    const equals = line.indexOf('=')
    const coordinates = (equals === -1 ? line : line.slice(0, equals)).trim()
    const configurations = equals === -1 ? '' : line.slice(equals + 1).trim()
    const parts = coordinates.split(':')
    if (parts.length < 3) continue
    const groupId = parts[0] ?? ''
    const artifactId = parts[1] ?? ''
    const version = cleanVersion(parts[2] ?? '')
    const dev = GRADLE_DEV_CONFIG.test(configurations)
    manifest.components.push(
      rawComponent({
        type: 'maven',
        namespace: groupId,
        name: artifactId,
        version,
        scope: dev ? 'dev' : 'required',
        direct: false,
        dev,
        optional: false,
        devKnown: false,
        optionalKnown: false,
        scopeKnown: false,
        source: componentSource(path, 'lockfile', { raw: configurations || undefined }),
        key: `${groupId}:${artifactId}:${version}`,
        extra: configurations ? { configurations } : undefined,
      }),
    )
  }
  return finalizeManifest(manifest)
}

interface GradleDependencyMatch {
  configuration: string
  group: string
  artifact: string
  version: string
}

const GRADLE_CONFIGURATIONS =
  '(?:implementation|api|compileOnly|compileOnlyApi|compile|runtimeOnly|runtime|testImplementation|testCompileOnly|testRuntimeOnly|androidTestImplementation|debugImplementation|releaseImplementation|classpath|kapt|ksp|annotationProcessor|developmentOnly|providedCompile|providedRuntime)'

function matchGradleDependencies(text: string): GradleDependencyMatch[] {
  const matches: GradleDependencyMatch[] = []
  const seen = new Set<string>()
  const push = (match: GradleDependencyMatch): void => {
    const key = `${match.configuration}:${match.group}:${match.artifact}:${match.version}`
    if (seen.has(key)) return
    seen.add(key)
    matches.push(match)
  }
  const stringNotation = new RegExp(
    `(${GRADLE_CONFIGURATIONS})\\s*\\(?\\s*['"]([^'":]+):([^'":]+):([^'"]+)['"]`,
    'g',
  )
  for (const match of text.matchAll(stringNotation)) {
    push({
      configuration: match[1] ?? '',
      group: match[2] ?? '',
      artifact: match[3] ?? '',
      version: match[4] ?? '',
    })
  }
  const mapNotation = new RegExp(
    `(${GRADLE_CONFIGURATIONS})\\s*\\(?\\s*(?:group\\s*[:=]\\s*['"]([^'"]+)['"]\\s*,\\s*name\\s*[:=]\\s*['"]([^'"]+)['"]\\s*,\\s*version\\s*[:=]\\s*['"]([^'"]+)['"])`,
    'g',
  )
  for (const match of text.matchAll(mapNotation)) {
    push({
      configuration: match[1] ?? '',
      group: match[2] ?? '',
      artifact: match[3] ?? '',
      version: match[4] ?? '',
    })
  }
  return matches
}

/** Parse `build.gradle` / `build.gradle.kts` with a regex fallback. */
export function parseGradleBuild(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'maven', path.endsWith('.kts') ? 'build.gradle.kts' : 'build.gradle')
  for (const match of matchGradleDependencies(text)) {
    const dev = GRADLE_DEV_CONFIG.test(match.configuration)
    const isBuildscript = match.configuration === 'classpath'
    const unresolved = match.version.includes('$') || match.version.includes('+')
    manifest.components.push(
      rawComponent({
        type: 'maven',
        namespace: match.group,
        name: match.artifact,
        version: unresolved ? '' : cleanVersion(match.version),
        scope: isBuildscript ? 'build' : dev ? 'dev' : 'required',
        direct: true,
        dev,
        optional: false,
        source: componentSource(path, 'manifest', { raw: `${match.configuration} ${match.version}` }),
        key: `${match.configuration}:${match.group}:${match.artifact}`,
        extra: unresolved ? { specifier: match.version } : undefined,
      }),
    )
  }
  if (/include\s*[('"]/.test(text)) manifest.monorepoTools = ['gradle-multi-project']
  return finalizeManifest(manifest)
}

/* -------------------------------------------------------------------------- */
/* Gradle version catalog                                                      */
/* -------------------------------------------------------------------------- */

/** Parse `gradle/libs.versions.toml`. */
export function parseGradleCatalog(path: string, text: string): ParsedManifest {
  const root = asRecord(parseTomlText(text))
  if (!root) throw new Error('libs.versions.toml must be a TOML table')
  const manifest = createManifest(path, 'maven', 'libs.versions.toml')
  const versions = new Map<string, string>()
  const versionSection = readRecord(root, 'versions')
  if (versionSection) {
    for (const [key, value] of Object.entries(versionSection)) versions.set(key, asString(value).trim())
  }
  const libraries = readRecord(root, 'libraries')
  if (libraries) {
    for (const [alias, rawValue] of Object.entries(libraries)) {
      const entry =
        typeof rawValue === 'string'
          ? (() => {
              const parts = rawValue.split(':')
              return { module: `${parts[0] ?? ''}:${parts[1] ?? ''}`, version: parts[2] ?? '' }
            })()
          : (() => {
              const record = asRecord(rawValue) ?? {}
              const module = readString(record, 'module')
              const versionValue = record.version
              const versionRecord = asRecord(versionValue)
              const directVersion = typeof versionValue === 'string' ? versionValue.trim() : ''
              const versionRef =
                (versionRecord ? readString(versionRecord, 'ref') : '') || readString(record, 'version.ref')
              const version = directVersion || (versionRef ? (versions.get(versionRef) ?? '') : '')
              return { module, version }
            })()
      const [group, artifact] = entry.module.split(':')
      if (!group || !artifact) {
        addWarning(manifest, `catalog library "${alias}" has no module coordinates`)
        continue
      }
      const unresolved = entry.version.includes('[') || entry.version.includes('$') || entry.version === ''
      manifest.components.push(
        rawComponent({
          type: 'maven',
          namespace: group,
          name: artifact,
          version: unresolved ? '' : cleanVersion(entry.version),
          scope: 'required',
          direct: false,
          dev: false,
          optional: false,
          devKnown: false,
          optionalKnown: false,
          source: componentSource(path, 'lockfile', { raw: entry.version || undefined }),
          key: alias,
          extra: { alias },
        }),
      )
    }
  }
  return finalizeManifest(manifest)
}
