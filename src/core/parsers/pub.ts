/**
 * Dart / pub ecosystem parsers: pubspec.lock (resolved packages + dependency
 * kind) and pubspec.yaml (direct declarations, workspaces).
 */

import type { ParsedManifest } from '../internal-types'
import {
  addWarning,
  asRecord,
  cleanVersion,
  componentSource,
  createManifest,
  finalizeManifest,
  licensesFrom,
  parseYamlText,
  rawComponent,
  readRecord,
  readString,
} from './shared'

/** Parse `pubspec.lock`. */
export function parsePubLock(path: string, text: string): ParsedManifest {
  const root = asRecord(parseYamlText(text))
  if (!root) throw new Error('pubspec.lock must be a YAML mapping')
  const manifest = createManifest(path, 'pub', 'pubspec.lock')
  const packages = readRecord(root, 'packages')
  if (!packages) return finalizeManifest(manifest)
  for (const [name, rawPackage] of Object.entries(packages)) {
    const pkg = asRecord(rawPackage)
    if (!pkg) continue
    const source = readString(pkg, 'source')
    const kind = readString(pkg, 'dependency')
    if (source === 'path' || source === 'sdk') continue
    const version = cleanVersion(pkg.version)
    if (!version) {
      addWarning(manifest, `pub package "${name}" has no resolved version`)
      continue
    }
    const directKind = kind.startsWith('direct')
    const dev = kind.includes('dev')
    const description = readRecord(pkg, 'description')
    const homepage =
      source === 'hosted' && description
        ? readString(description, 'url') || readString(description, 'homepage')
        : ''
    manifest.components.push(
      rawComponent({
        type: 'pub',
        name,
        version,
        scope: dev ? 'dev' : 'required',
        direct: directKind,
        dev,
        optional: false,
        licenses: licensesFrom(undefined),
        homepage: homepage || undefined,
        source: componentSource(path, 'lockfile', { path: name }),
        key: name,
      }),
    )
  }
  return finalizeManifest(manifest)
}

/** Parse `pubspec.yaml`. */
export function parsePubspec(path: string, text: string): ParsedManifest {
  const root = asRecord(parseYamlText(text))
  if (!root) throw new Error('pubspec.yaml must be a YAML mapping')
  const manifest = createManifest(path, 'pub', 'pubspec.yaml', {
    name: readString(root, 'name') || undefined,
    version: cleanVersion(root.version) || undefined,
  })
  const sections: Array<[string, boolean]> = [
    ['dependencies', false],
    ['dev_dependencies', true],
  ]
  for (const [section, dev] of sections) {
    const dependencies = readRecord(root, section)
    if (!dependencies) continue
    for (const [name, rawSpec] of Object.entries(dependencies)) {
      const spec = asRecord(rawSpec)
      if (spec && (readString(spec, 'sdk') !== '' || readString(spec, 'path') !== '')) continue
      const raw = typeof rawSpec === 'string' ? rawSpec : spec ? readString(spec, 'version') : ''
      if (name === 'flutter') continue
      manifest.components.push(
        rawComponent({
          type: 'pub',
          name,
          version: '',
          scope: dev ? 'dev' : 'required',
          direct: true,
          dev,
          optional: false,
          source: componentSource(path, 'manifest', { raw: raw || 'any' }),
          key: name,
        }),
      )
    }
  }
  if (root.workspace !== undefined) manifest.monorepoTools = ['pub-workspace']
  return finalizeManifest(manifest)
}
