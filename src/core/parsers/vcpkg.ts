/**
 * vcpkg manifest parser (`vcpkg.json`).
 *
 * vcpkg resolves dependency versions from the `builtin-baseline` of the vcpkg
 * registry, which is not available offline. Explicit `overrides` are applied;
 * otherwise the manifest version constraint is preserved as the declared raw
 * specifier and the component stays unresolved.
 */

import type { ParsedManifest } from '../internal-types'
import {
  addWarning,
  asRecord,
  cleanVersion,
  componentSource,
  createManifest,
  finalizeManifest,
  parseJson,
  rawComponent,
  readString,
} from './shared'

/* -------------------------------------------------------------------------- */
/* vcpkg                                                                       */
/* -------------------------------------------------------------------------- */

function vcpkgDependencyVersion(entry: Record<string, unknown>): string {
  const versionDescription =
    readString(entry, 'version>=') || readString(entry, 'version') || readString(entry, 'version-string')
  return cleanVersion(versionDescription)
}

/** Parse `vcpkg.json`. */
export function parseVcpkgManifest(path: string, text: string): ParsedManifest {
  const root = asRecord(parseJson(text))
  if (!root) throw new Error('vcpkg.json must contain a JSON object')
  const manifest = createManifest(path, 'vcpkg', 'vcpkg.json', {
    name: readString(root, 'name') || undefined,
    version:
      cleanVersion(root.version) ||
      cleanVersion(root['version-string']) ||
      cleanVersion(root['version-semver']) ||
      cleanVersion(root['version-date']) ||
      undefined,
  })
  const overrides = new Map<string, string>()
  if (Array.isArray(root.overrides)) {
    for (const rawOverride of root.overrides) {
      const override = asRecord(rawOverride)
      if (!override) continue
      const name = readString(override, 'name')
      const version = vcpkgDependencyVersion(override)
      if (name && version) overrides.set(name.toLowerCase(), version)
    }
  }
  const baseline = readString(root, 'builtin-baseline')
  let warnedBaseline = false
  const dependencies = Array.isArray(root.dependencies) ? root.dependencies : []
  for (const rawDependency of dependencies) {
    let name = ''
    let rawVersion = ''
    if (typeof rawDependency === 'string') {
      name = rawDependency
    } else {
      const dependency = asRecord(rawDependency)
      if (!dependency) continue
      name = readString(dependency, 'name')
      rawVersion = vcpkgDependencyVersion(dependency)
    }
    if (!name) continue
    const version = overrides.get(name.toLowerCase()) ?? (/^\d/.test(rawVersion) ? rawVersion : '')
    if (!version && baseline && !warnedBaseline) {
      warnedBaseline = true
      addWarning(
        manifest,
        'vcpkg baseline versions are not resolvable offline; dependencies without an override are left unresolved',
      )
    }
    manifest.components.push(
      rawComponent({
        type: 'vcpkg',
        name,
        version,
        scope: 'required',
        direct: true,
        dev: false,
        optional: false,
        source: componentSource(path, 'manifest', { raw: rawVersion || undefined }),
        key: name,
        extra: baseline ? { baseline } : undefined,
      }),
    )
  }
  return finalizeManifest(manifest)
}
