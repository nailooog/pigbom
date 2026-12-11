/**
 * conda ecosystem parsers: `environment.yml` (conda + nested pip specs) and
 * `conda-lock.yml` (multi-platform lockfile).
 */

import type { ParsedManifest } from '../internal-types'
import {
  addWarning,
  asRecord,
  asString,
  cleanVersion,
  componentSource,
  createManifest,
  finalizeManifest,
  parseYamlText,
  rawComponent,
  readString,
} from './shared'
import { parseRequirementLine } from './pypi'

/** Parse a conda match spec: `numpy=1.23.5`, `python>=3.10`, `numpy 1.2.*`. */
export function parseCondaSpec(value: string): { name: string; version: string; specifier: string } | null {
  const text = value.trim()
  if (!text) return null
  const match = /^([A-Za-z0-9._-]+)(?:\s*([=<>!~]+)\s*([0-9][0-9A-Za-z.*+_-]*))?/.exec(text)
  if (!match) return null
  const name = (match[1] ?? '').toLowerCase()
  const operator = match[2] ?? ''
  const versionPart = match[3] ?? ''
  const specifier = operator ? `${operator}${versionPart}` : ''
  // Conda `=1.2.3` is an exact-match operator; `>=`/`<` are ranges.
  const exact = (operator === '=' || operator === '==') && versionPart !== '' && !versionPart.includes('*') ? versionPart : ''
  return { name, version: exact, specifier }
}

/** Parse `environment.yml`. */
export function parseCondaEnvironment(path: string, text: string): ParsedManifest {
  const root = asRecord(parseYamlText(text))
  if (!root) throw new Error('environment.yml must be a YAML mapping')
  const manifest = createManifest(path, 'conda', 'environment.yml', {
    name: readString(root, 'name') || undefined,
  })
  const dependencies = Array.isArray(root.dependencies) ? root.dependencies : []
  for (const rawDependency of dependencies) {
    if (typeof rawDependency === 'string') {
      const spec = parseCondaSpec(rawDependency)
      if (!spec) continue
      manifest.components.push(
        rawComponent({
          type: 'conda',
          name: spec.name,
          version: spec.version,
          scope: 'required',
          direct: true,
          dev: false,
          optional: false,
          source: componentSource(path, 'manifest', { raw: rawDependency }),
          key: spec.name,
          extra: spec.specifier ? { specifier: spec.specifier } : undefined,
        }),
      )
      continue
    }
    const nested = asRecord(rawDependency)
    if (!nested) continue
    // Nested manager lists, e.g. `pip: [requests==2.31.0]`.
    for (const [manager, rawList] of Object.entries(nested)) {
      if (!Array.isArray(rawList)) continue
      for (const rawSpec of rawList) {
        const spec = asString(rawSpec)
        if (manager.toLowerCase() === 'pip') {
          const parsed = parseRequirementLine(spec)?.requirement
          if (!parsed) continue
          manifest.components.push(
            rawComponent({
              type: 'pypi',
              name: parsed.name,
              version: parsed.exactVersion,
              scope: 'required',
              direct: true,
              dev: false,
              optional: false,
              source: componentSource(path, 'manifest', { raw: spec }),
              key: `pip:${parsed.name}`,
            }),
          )
        } else {
          const parsed = parseCondaSpec(spec)
          if (!parsed) continue
          manifest.components.push(
            rawComponent({
              type: 'conda',
              name: parsed.name,
              version: parsed.version,
              scope: 'required',
              direct: true,
              dev: false,
              optional: false,
              source: componentSource(path, 'manifest', { raw: spec }),
              key: parsed.name,
            }),
          )
        }
      }
    }
  }
  return finalizeManifest(manifest)
}

/** Parse `conda-lock.yml`. */
export function parseCondaLock(path: string, text: string): ParsedManifest {
  const root = asRecord(parseYamlText(text))
  if (!root) throw new Error('conda-lock.yml must be a YAML mapping')
  const manifest = createManifest(path, 'conda', 'conda-lock.yml')
  const packages = Array.isArray(root.package) ? root.package : []
  interface LockEntry {
    name: string
    version: string
    manager: string
    platform: string
    dependencies: Array<{ name: string; version: string }>
    key: string
  }
  const entries: LockEntry[] = []
  for (const rawPackage of packages) {
    const pkg = asRecord(rawPackage)
    if (!pkg) continue
    const name = readString(pkg, 'name')
    const version = cleanVersion(pkg.version)
    const manager = (readString(pkg, 'manager') || 'conda').toLowerCase()
    const platform = readString(pkg, 'platform')
    if (!name) continue
    const dependencies: LockEntry['dependencies'] = []
    for (const rawDependency of Array.isArray(pkg.dependencies) ? pkg.dependencies : []) {
      const dependency = asRecord(rawDependency)
      if (!dependency) continue
      const dependencyName = readString(dependency, 'name')
      const dependencyVersion = cleanVersion(dependency.version)
      if (dependencyName) dependencies.push({ name: dependencyName, version: dependencyVersion })
    }
    entries.push({
      name,
      version,
      manager,
      platform,
      dependencies,
      key: `${manager}:${name}@${version}`,
    })
  }
  const byNameVersion = new Map<string, LockEntry>()
  for (const entry of entries) {
    const key = `${entry.manager}:${entry.name}@${entry.version}`
    if (!byNameVersion.has(key)) byNameVersion.set(key, entry)
  }
  const seen = new Set<string>()
  for (const entry of entries) {
    if (seen.has(entry.key)) continue
    seen.add(entry.key)
    if (!entry.version) {
      addWarning(manifest, `conda-lock entry "${entry.name}" has no version`)
      continue
    }
    const depKeys: string[] = []
    for (const dependency of entry.dependencies) {
      const target = byNameVersion.get(`${entry.manager}:${dependency.name}@${dependency.version}`)
      if (!target || target.key === entry.key) continue
      if (!depKeys.includes(target.key)) depKeys.push(target.key)
    }
    const isPip = entry.manager === 'pip'
    manifest.components.push(
      rawComponent({
        type: isPip ? 'pypi' : 'conda',
        name: entry.name,
        version: entry.version,
        scope: 'required',
        direct: false,
        dev: false,
        optional: false,
        devKnown: false,
        optionalKnown: false,
        scopeKnown: false,
        source: componentSource(path, 'lockfile', {
          path: entry.key,
          raw: entry.platform || undefined,
        }),
        key: entry.key,
        depKeys,
        extra: entry.platform ? { platform: entry.platform } : undefined,
      }),
    )
  }
  return finalizeManifest(manifest)
}
