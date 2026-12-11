/**
 * Apple ecosystem parsers: CocoaPods (`Podfile.lock`) and Swift Package
 * Manager (`Package.resolved`, `Package.swift` regex fallback).
 */

import type { BomHash } from '@/types'
import type { ParsedManifest } from '../internal-types'
import { splitSourceUrl } from '../purl'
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
  parseYamlText,
  rawComponent,
  readRecord,
  readString,
} from './shared'

/* -------------------------------------------------------------------------- */
/* CocoaPods                                                                   */
/* -------------------------------------------------------------------------- */

interface PodSpec {
  name: string
  version: string
  dependencies: string[]
}

function parsePodSpecString(value: string): { name: string; version: string } | null {
  const match = /^(.+?)\s+\(([^)]+)\)\s*$/.exec(value.trim())
  if (!match) {
    const bare = /^(.+?)\s*$/.exec(value.trim())
    return bare?.[1] ? { name: bare[1].trim(), version: '' } : null
  }
  return { name: (match[1] ?? '').trim(), version: cleanVersion(match[2]) }
}

function rootPodName(name: string): string {
  const slash = name.indexOf('/')
  return slash > 0 ? name.slice(0, slash) : name
}

/** Parse `Podfile.lock`. */
export function parsePodfileLock(path: string, text: string): ParsedManifest {
  const root = asRecord(parseYamlText(text))
  if (!root) throw new Error('Podfile.lock must be a YAML mapping')
  const manifest = createManifest(path, 'cocoapods', 'Podfile.lock')
  const specs = new Map<string, PodSpec>()
  const specChecksums = readRecord(root, 'SPEC CHECKSUMS')
  const directNames = new Set<string>()

  const pods = root.PODS
  if (Array.isArray(pods)) {
    for (const rawEntry of pods) {
      if (typeof rawEntry === 'string') {
        const parsed = parsePodSpecString(rawEntry)
        if (!parsed) continue
        const name = rootPodName(parsed.name)
        if (!specs.has(name)) specs.set(name, { name, version: parsed.version, dependencies: [] })
        continue
      }
      const record = asRecord(rawEntry)
      if (!record) continue
      for (const [rawKey, rawDependencies] of Object.entries(record)) {
        const parsed = parsePodSpecString(rawKey)
        if (!parsed) continue
        const name = rootPodName(parsed.name)
        let spec = specs.get(name)
        if (!spec) {
          spec = { name, version: parsed.version, dependencies: [] }
          specs.set(name, spec)
        } else if (!spec.version && parsed.version) {
          spec.version = parsed.version
        }
        if (Array.isArray(rawDependencies)) {
          for (const rawDependency of rawDependencies) {
            const dependency = parsePodSpecString(asString(rawDependency))
            if (dependency) {
              const dependencyName = rootPodName(dependency.name)
              if (!spec.dependencies.includes(dependencyName)) spec.dependencies.push(dependencyName)
            }
          }
        }
      }
    }
  }
  const dependencies = root.DEPENDENCIES
  if (Array.isArray(dependencies)) {
    for (const rawDependency of dependencies) {
      const parsed = parsePodSpecString(asString(rawDependency))
      if (parsed) directNames.add(rootPodName(parsed.name))
    }
  }

  for (const spec of specs.values()) {
    const depKeys: string[] = []
    for (const dependencyName of spec.dependencies) {
      if (!specs.has(dependencyName)) continue
      if (!depKeys.includes(dependencyName)) depKeys.push(dependencyName)
      addEdge(manifest, spec.name, dependencyName)
    }
    const checksum = specChecksums ? readString(specChecksums, spec.name) : ''
    const hash: BomHash | null = hashFromHex(checksum)
    manifest.components.push(
      rawComponent({
        type: 'cocoapods',
        name: spec.name,
        version: spec.version,
        scope: 'required',
        direct: directNames.has(spec.name),
        dev: false,
        optional: false,
        devKnown: false,
        optionalKnown: false,
        scopeKnown: false,
        hashes: hash ? [hash] : [],
        source: componentSource(path, 'lockfile', { path: spec.name }),
        key: spec.name,
        depKeys,
      }),
    )
  }
  return finalizeManifest(manifest)
}

/* -------------------------------------------------------------------------- */
/* Swift Package Manager                                                       */
/* -------------------------------------------------------------------------- */

interface SwiftPin {
  identity: string
  location: string
  version: string
  revision: string
}

/** Parse `Package.resolved` (v1 `object.pins` and v2/v3 `pins` layouts). */
export function parsePackageResolved(path: string, text: string): ParsedManifest {
  const root = asRecord(parseJson(text))
  if (!root) throw new Error('Package.resolved must contain a JSON object')
  const manifest = createManifest(path, 'swift', 'Package.resolved')
  const object = asRecord(root.object)
  const rawPins = Array.isArray(root.pins) ? root.pins : object && Array.isArray(object.pins) ? object.pins : []
  const pins: SwiftPin[] = []
  for (const rawPin of rawPins) {
    const pin = asRecord(rawPin)
    if (!pin) continue
    const state = readRecord(pin, 'state') ?? {}
    const identity =
      readString(pin, 'identity') ||
      readString(pin, 'package') ||
      splitSourceUrl(readString(pin, 'repositoryURL') || readString(pin, 'location')).name
    const location = readString(pin, 'location') || readString(pin, 'repositoryURL')
    const version = cleanVersion(state.version)
    const revision = readString(state, 'revision')
    if (!identity) continue
    pins.push({ identity, location, version, revision })
  }
  for (const pin of pins) {
    const parts = splitSourceUrl(pin.location)
    const namespace = parts.namespace
    const name = pin.identity || parts.name
    if (!name) continue
    addWarning(
      manifest,
      `direct dependency information for Swift packages requires Package.swift (${name} is marked transitive)`,
    )
    manifest.components.push(
      rawComponent({
        type: 'swift',
        namespace,
        name,
        version: pin.version,
        scope: 'required',
        direct: false,
        dev: false,
        optional: false,
        devKnown: false,
        optionalKnown: false,
        scopeKnown: false,
        homepage: pin.location || undefined,
        source: componentSource(path, 'lockfile', {
          path: `${name}@${pin.version || pin.revision}`,
          raw: pin.location || undefined,
        }),
        key: name,
        extra: pin.revision ? { revision: pin.revision } : undefined,
      }),
    )
  }
  return finalizeManifest(manifest)
}

function swiftPackageNameFromUrl(url: string): string {
  const parsed = splitSourceUrl(url)
  return parsed.name
}

/** Parse `Package.swift` (regex fallback for direct dependency declarations). */
export function parsePackageSwift(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'swift', 'Package.swift')
  const seen = new Set<string>()
  const patterns: Array<{ regex: RegExp; kind: 'range' | 'exact' | 'other' }> = [
    { regex: /\.package\s*\(\s*url\s*:\s*"([^"]+)"\s*,\s*from\s*:\s*"([^"]+)"/g, kind: 'range' },
    { regex: /\.package\s*\(\s*url\s*:\s*"([^"]+)"\s*,\s*exact\s*:\s*"([^"]+)"/g, kind: 'exact' },
    {
      regex: /\.package\s*\(\s*url\s*:\s*"([^"]+)"\s*,\s*\.upToNextMajor\s*\(\s*from\s*:\s*"([^"]+)"/g,
      kind: 'range',
    },
    {
      regex: /\.package\s*\(\s*url\s*:\s*"([^"]+)"\s*,\s*\.upToNextMinor\s*\(\s*from\s*:\s*"([^"]+)"/g,
      kind: 'range',
    },
    {
      regex: /\.package\s*\(\s*url\s*:\s*"([^"]+)"\s*,\s*branch\s*:\s*"([^"]+)"/g,
      kind: 'other',
    },
    {
      regex: /\.package\s*\(\s*url\s*:\s*"([^"]+)"\s*,\s*revision\s*:\s*"([^"]+)"/g,
      kind: 'other',
    },
  ]
  for (const { regex, kind } of patterns) {
    for (const match of text.matchAll(regex)) {
      const url = match[1] ?? ''
      const spec = match[2] ?? ''
      const name = swiftPackageNameFromUrl(url)
      if (!name || seen.has(name)) continue
      seen.add(name)
      const parts = splitSourceUrl(url)
      manifest.components.push(
        rawComponent({
          type: 'swift',
          namespace: parts.namespace,
          name,
          version: kind === 'exact' ? cleanVersion(spec) : '',
          scope: 'required',
          direct: true,
          dev: false,
          optional: false,
          homepage: url,
          source: componentSource(path, 'manifest', { raw: spec }),
          key: name,
        }),
      )
    }
  }
  if (text.includes('Package.resolved')) {
    addWarning(manifest, 'Package.swift declares a resolved file reference; results may be incomplete')
  }
  return finalizeManifest(manifest)
}
