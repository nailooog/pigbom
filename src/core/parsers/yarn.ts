/**
 * Yarn lockfile parsers.
 *
 * v1 (`# yarn lockfile v1`) is a bespoke block format; every entry is keyed by
 * one or more `name@range` descriptors and ranges are resolved through a local
 * semver resolver. Yarn Berry (`__metadata:` / YAML) is parsed with the `yaml`
 * package and descriptors use explicit `npm:`/`workspace:` protocols.
 */

import type { ParsedManifest } from '../internal-types'
import { maxSatisfying } from '../semver'
import {
  addEdge,
  addWarning,
  asRecord,
  asString,
  cleanVersion,
  componentSource,
  createManifest,
  finalizeManifest,
  hashesFromIntegrity,
  npmNameParts,
  parseYamlText,
  rawComponent,
  readRecord,
  readString,
} from './shared'

/* -------------------------------------------------------------------------- */
/* Shared descriptor handling                                                  */
/* -------------------------------------------------------------------------- */

interface Descriptor {
  name: string
  range: string
  protocol: string
}

/** Parse a Yarn descriptor such as `@scope/pkg@^1.0.0` or `pkg@npm:^1.0.0`. */
export function parseYarnDescriptor(descriptor: string): Descriptor | null {
  const value = descriptor.trim()
  if (!value) return null
  const at = value.lastIndexOf('@')
  if (at <= 0) return null
  const name = value.slice(0, at).trim()
  let rest = value.slice(at + 1).trim()
  let protocol = ''
  const protocolMatch = /^(npm|workspace|portal|patch|file|link|git|https?|github|gitlab|bitbucket|ssh|exec):(.*)$/.exec(
    rest,
  )
  if (protocolMatch) {
    protocol = protocolMatch[1] ?? ''
    rest = (protocolMatch[2] ?? '').trim()
  }
  if (!name) return null
  return { name, range: rest, protocol }
}

function isLocalProtocol(protocol: string): boolean {
  return (
    protocol === 'workspace' ||
    protocol === 'portal' ||
    protocol === 'patch' ||
    protocol === 'file' ||
    protocol === 'link' ||
    protocol === 'exec'
  )
}

function splitTopLevel(input: string, separator: string): string[] {
  const parts: string[] = []
  let current = ''
  let quote: string | null = null
  for (const char of input) {
    if (quote) {
      if (char === quote) quote = null
      current += char
      continue
    }
    if (char === '"' || char === "'") {
      quote = char
      current += char
      continue
    }
    if (char === separator) {
      parts.push(current)
      current = ''
      continue
    }
    current += char
  }
  parts.push(current)
  return parts
}

function stripQuotes(value: string): string {
  const trimmed = value.trim()
  const quoted =
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")))
  return quoted ? trimmed.slice(1, -1) : trimmed
}

/* -------------------------------------------------------------------------- */
/* Yarn v1                                                                     */
/* -------------------------------------------------------------------------- */

interface YarnV1Entry {
  /** First descriptor, used as the parser-local node key. */
  key: string
  descriptors: Descriptor[]
  version: string
  resolved: string
  integrity: string
  dependencies: Array<{ name: string; range: string; optional: boolean; protocol: string }>
}

/** Parse yarn v1 lockfile text into entries. Exported for tests. */
export function parseYarnV1Entries(text: string): YarnV1Entry[] {
  const entries: YarnV1Entry[] = []
  let current: YarnV1Entry | null = null
  let currentSection: 'dependencies' | 'optionalDependencies' | null = null

  for (const rawLine of text.split(/\r?\n/)) {
    const trimmed = rawLine.trim()
    if (trimmed === '' || trimmed.startsWith('#')) continue
    const indent = rawLine.length - rawLine.trimStart().length
    const line = trimmed

    if (indent === 0) {
      if (!line.endsWith(':')) continue
      const header = line.slice(0, -1)
      const descriptors: Descriptor[] = []
      for (const selector of splitTopLevel(header, ',')) {
        const descriptor = parseYarnDescriptor(stripQuotes(selector))
        if (descriptor) descriptors.push(descriptor)
      }
      current = null
      currentSection = null
      if (descriptors.length === 0) continue
      const firstSelector = splitTopLevel(header, ',')[0] ?? ''
      current = {
        key: stripQuotes(firstSelector),
        descriptors,
        version: '',
        resolved: '',
        integrity: '',
        dependencies: [],
      }
      entries.push(current)
      continue
    }

    if (!current) continue
    if (indent === 2) {
      // `version "1.2.3"` / `integrity sha512-...` / `dependencies:`
      const fieldMatch = /^([A-Za-z]+)(?::\s*|\s+)(.*)$/.exec(line)
      if (!fieldMatch) {
        // `dependencies:` with no value, or a bare field.
        const bare = /^([A-Za-z]+):?$/.exec(line)
        if (bare?.[1] === 'dependencies' || bare?.[1] === 'optionalDependencies') {
          currentSection = bare[1]
        }
        continue
      }
      const field = fieldMatch[1] ?? ''
      const value = fieldMatch[2] ?? ''
      switch (field) {
        case 'version':
          current.version = cleanVersion(stripQuotes(value))
          currentSection = null
          break
        case 'resolved':
          current.resolved = stripQuotes(value)
          currentSection = null
          break
        case 'integrity':
          current.integrity = stripQuotes(value)
          currentSection = null
          break
        case 'dependencies':
        case 'optionalDependencies':
          currentSection = field
          break
        case 'peerDependencies':
        case 'peerDependenciesMeta':
          currentSection = null
          break
        default:
          currentSection = null
          break
      }
      continue
    }

    if (indent >= 4 && currentSection) {
      const match = /^("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|\S+)\s+(.+)$/.exec(line)
      if (!match) continue
      const dependencyName = stripQuotes(match[1] ?? '')
      const rawRange = stripQuotes(match[2] ?? '')
      if (!dependencyName) continue
      const descriptor = parseYarnDescriptor(`${dependencyName}@${rawRange}`)
      current.dependencies.push({
        name: dependencyName,
        range: descriptor?.range ?? rawRange,
        optional: currentSection === 'optionalDependencies',
        protocol: descriptor?.protocol ?? '',
      })
      continue
    }
  }
  return entries
}

interface EntryIndex {
  bySelector: Map<string, YarnV1Entry>
  byName: Map<string, YarnV1Entry[]>
}

function buildV1Index(entries: readonly YarnV1Entry[]): EntryIndex {
  const bySelector = new Map<string, YarnV1Entry>()
  const byName = new Map<string, YarnV1Entry[]>()
  for (const entry of entries) {
    for (const descriptor of entry.descriptors) {
      bySelector.set(`${descriptor.name}@${descriptor.range}`, entry)
      if (descriptor.protocol) bySelector.set(`${descriptor.name}@${descriptor.protocol}:${descriptor.range}`, entry)
    }
    const names = new Set(entry.descriptors.map((descriptor) => descriptor.name))
    for (const name of names) {
      const list = byName.get(name)
      if (list) list.push(entry)
      else byName.set(name, [entry])
    }
  }
  return { bySelector, byName }
}

function resolveV1Index(index: EntryIndex, name: string, range: string): YarnV1Entry | null {
  const direct = index.bySelector.get(`${name}@${range}`)
  if (direct) return direct
  const candidates = index.byName.get(name)
  if (!candidates || candidates.length === 0) return null
  const versions = candidates.map((entry) => entry.version).filter(Boolean)
  const best = maxSatisfying(versions, range)
  if (best) {
    for (const entry of candidates) {
      if (entry.version === best) return entry
    }
  }
  return candidates[0] ?? null
}

function parseYarnV1Lock(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'npm', 'yarn.lock')
  const entries = parseYarnV1Entries(text)
  const index = buildV1Index(entries)
  for (const entry of entries) {
    const descriptor = entry.descriptors[0]
    if (!descriptor) continue
    if (isLocalProtocol(descriptor.protocol)) continue
    if (!entry.version) {
      if (!entry.resolved) addWarning(manifest, `yarn.lock entry "${entry.key}" has no version`)
      continue
    }
    const parts = npmNameParts(descriptor.name)
    if (!parts.name) continue
    const depKeys: string[] = []
    for (const dependency of entry.dependencies) {
      if (isLocalProtocol(dependency.protocol)) continue
      const target = resolveV1Index(index, dependency.name, dependency.range)
      if (!target) continue
      if (!depKeys.includes(target.key)) depKeys.push(target.key)
      addEdge(manifest, entry.key, target.key, dependency.optional ? 'optional' : undefined)
    }
    manifest.components.push(
      rawComponent({
        type: 'npm',
        namespace: parts.namespace,
        name: parts.name,
        version: entry.version,
        scope: 'required',
        direct: false,
        dev: false,
        optional: false,
        devKnown: false,
        optionalKnown: false,
        scopeKnown: false,
        hashes: entry.integrity ? hashesFromIntegrity(entry.integrity) : [],
        integrity: entry.integrity || undefined,
        source: componentSource(path, 'lockfile', { path: entry.key, raw: descriptor.range }),
        key: entry.key,
        depKeys,
        extra: entry.resolved ? { resolved: entry.resolved } : undefined,
      }),
    )
  }
  return finalizeManifest(manifest)
}

/* -------------------------------------------------------------------------- */
/* Yarn Berry                                                                  */
/* -------------------------------------------------------------------------- */

/** True when the lockfile content is the Yarn Berry YAML format. */
export function isYarnBerryLock(text: string): boolean {
  return /^__metadata:/m.test(text.slice(0, 8192))
}

interface BerryEntry {
  key: string
  descriptors: Descriptor[]
  version: string
  resolution: string
  checksum: string
  dependencies: Array<{ name: string; range: string; protocol: string }>
}

function parseYarnBerryEntries(text: string): BerryEntry[] {
  const root = asRecord(parseYamlText(text))
  if (!root) throw new Error('yarn berry lockfile must be a YAML mapping')
  const entries: BerryEntry[] = []
  for (const [rawKey, rawValue] of Object.entries(root)) {
    if (rawKey === '__metadata') continue
    const record = asRecord(rawValue)
    if (!record) continue
    const descriptors: Descriptor[] = []
    for (const selector of rawKey.split(',')) {
      const descriptor = parseYarnDescriptor(selector.trim())
      if (descriptor) descriptors.push(descriptor)
    }
    if (descriptors.length === 0) continue
    const dependencies: BerryEntry['dependencies'] = []
    const dependenciesRecord = readRecord(record, 'dependencies')
    if (dependenciesRecord) {
      for (const [name, rawRange] of Object.entries(dependenciesRecord)) {
        const descriptor = parseYarnDescriptor(`${name}@${asString(rawRange)}`)
        if (!descriptor) continue
        dependencies.push({ name, range: descriptor.range, protocol: descriptor.protocol })
      }
    }
    entries.push({
      key: rawKey,
      descriptors,
      version: cleanVersion(record.version),
      resolution: readString(record, 'resolution'),
      checksum: readString(record, 'checksum'),
      dependencies,
    })
  }
  return entries
}

function parseYarnBerryLock(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'npm', 'yarn.lock (berry)')
  const entries = parseYarnBerryEntries(text)
  const byName = new Map<string, BerryEntry[]>()
  for (const entry of entries) {
    for (const name of new Set(entry.descriptors.map((descriptor) => descriptor.name))) {
      const list = byName.get(name)
      if (list) list.push(entry)
      else byName.set(name, [entry])
    }
  }
  const resolve = (name: string, range: string, protocol: string): BerryEntry | null => {
    if (isLocalProtocol(protocol)) return null
    const candidates = byName.get(name)
    if (!candidates || candidates.length === 0) return null
    if (protocol === '' || protocol === 'npm') {
      const versions = candidates.map((entry) => entry.version).filter(Boolean)
      const best = maxSatisfying(versions, range === '' ? '*' : range)
      if (best) {
        const match = candidates.find((entry) => entry.version === best)
        if (match) return match
      }
    }
    return candidates[0] ?? null
  }
  for (const entry of entries) {
    const descriptor = entry.descriptors[0]
    if (!descriptor) continue
    if (isLocalProtocol(descriptor.protocol)) continue
    if (!entry.version) {
      addWarning(manifest, `yarn berry entry "${entry.key}" has no version`)
      continue
    }
    const parts = npmNameParts(descriptor.name)
    if (!parts.name) continue
    const depKeys: string[] = []
    for (const dependency of entry.dependencies) {
      const target = resolve(dependency.name, dependency.range, dependency.protocol)
      if (!target) continue
      if (!depKeys.includes(target.key)) depKeys.push(target.key)
      addEdge(manifest, entry.key, target.key)
    }
    manifest.components.push(
      rawComponent({
        type: 'npm',
        namespace: parts.namespace,
        name: parts.name,
        version: entry.version,
        scope: 'required',
        direct: false,
        dev: false,
        optional: false,
        devKnown: false,
        optionalKnown: false,
        scopeKnown: false,
        source: componentSource(path, 'lockfile', { path: entry.key, raw: descriptor.range }),
        key: entry.key,
        depKeys,
        extra: entry.checksum ? { checksum: entry.checksum } : undefined,
      }),
    )
  }
  return finalizeManifest(manifest)
}

/* -------------------------------------------------------------------------- */
/* Entry point                                                                 */
/* -------------------------------------------------------------------------- */

/** Parse `yarn.lock` in either v1 or Berry format. */
export function parseYarnLock(path: string, text: string): ParsedManifest {
  if (isYarnBerryLock(text)) return parseYarnBerryLock(path, text)
  return parseYarnV1Lock(path, text)
}
