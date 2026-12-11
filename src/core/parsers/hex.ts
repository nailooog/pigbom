/**
 * Elixir ecosystem parsers: mix.lock (hex/git/path specs) and mix.exs regex
 * fallback for direct dependency declarations.
 */

import type { BomHash } from '@/types'
import type { ParsedManifest } from '../internal-types'
import {
  addEdge,
  addWarning,
  cleanVersion,
  componentSource,
  createManifest,
  finalizeManifest,
  hashFromHex,
  rawComponent,
} from './shared'

interface MixLockEntry {
  name: string
  kind: 'hex' | 'git' | 'path'
  version: string
  checksum: string
  dependencies: string[]
}

/** Extract a balanced `{...}` block starting at `start` (brace counting, string aware). */
function extractBalanced(text: string, start: number): { value: string; end: number } | null {
  if (text[start] !== '{') return null
  let depth = 0
  let inString = false
  let escaped = false
  for (let index = start; index < text.length; index += 1) {
    const char = text[index] ?? ''
    if (inString) {
      if (escaped) escaped = false
      else if (char === '\\') escaped = true
      else if (char === '"') inString = false
      continue
    }
    if (char === '"') {
      inString = true
      continue
    }
    if (char === '{') depth += 1
    else if (char === '}') {
      depth -= 1
      if (depth === 0) return { value: text.slice(start, index + 1), end: index + 1 }
    }
  }
  return null
}

function parseMixEntry(block: string): MixLockEntry | null {
  const header = /^\{\s*:(hex|git|path)\s*,\s*:([a-z0-9_]+)/.exec(block)
  if (!header) return null
  const kind = (header[1] ?? 'hex') as MixLockEntry['kind']
  const name = header[2] ?? ''
  if (!name) return null
  const rest = block.slice(header[0].length)
  const versionMatch = /^\s*,\s*"([^"]*)"/.exec(rest)
  const version = cleanVersion(versionMatch?.[1] ?? '')
  const dependencies: string[] = []
  const dependencyRe = /\{\s*:(?!hex\b|git\b|path\b)([a-z0-9_]+)\s*,\s*"([^"]*)"/g
  for (const match of block.matchAll(dependencyRe)) {
    const dependencyName = match[1] ?? ''
    if (dependencyName && dependencyName !== name && !dependencies.includes(dependencyName)) {
      dependencies.push(dependencyName)
    }
  }
  const quoted = [...block.matchAll(/"([^"]*)"/g)].map((match) => match[1] ?? '')
  const checksum = quoted.length > 0 ? (quoted[quoted.length - 1] ?? '') : ''
  return { name, kind, version, checksum, dependencies }
}

/** Parse `mix.lock`. */
export function parseMixLock(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'hex', 'mix.lock')
  const entries: MixLockEntry[] = []
  const keyRe = /"([A-Za-z0-9_]+)"\s*:\s*(?=\{)/g
  for (const match of text.matchAll(keyRe)) {
    const start = (match.index ?? 0) + match[0].length
    const block = extractBalanced(text, start)
    if (!block) continue
    const entry = parseMixEntry(block.value)
    if (entry && !entries.some((candidate) => candidate.name === entry.name)) entries.push(entry)
  }
  const entryNames = new Set(entries.map((entry) => entry.name))
  for (const entry of entries) {
    if (entry.kind !== 'hex') {
      addWarning(manifest, `skipped "${entry.name}" (${entry.kind} dependency)`)
      continue
    }
    if (!entry.version) {
      addWarning(manifest, `hex package "${entry.name}" has no version`)
      continue
    }
    const depKeys: string[] = []
    for (const dependencyName of entry.dependencies) {
      if (!entryNames.has(dependencyName)) continue
      depKeys.push(dependencyName)
      addEdge(manifest, entry.name, dependencyName)
    }
    const hash: BomHash | null = hashFromHex(entry.checksum)
    manifest.components.push(
      rawComponent({
        type: 'hex',
        name: entry.name,
        version: entry.version,
        scope: 'required',
        direct: false,
        dev: false,
        optional: false,
        devKnown: false,
        optionalKnown: false,
        scopeKnown: false,
        hashes: hash ? [hash] : [],
        source: componentSource(path, 'lockfile', { path: entry.name }),
        key: entry.name,
        depKeys,
      }),
    )
  }
  return finalizeManifest(manifest)
}

/** Parse `mix.exs` (direct dependencies regex fallback). */
export function parseMixExs(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'hex', 'mix.exs')
  const seen = new Set<string>()
  // Capture each `{:dep, ...}` tuple and inspect its options for dev-only groups.
  const tupleRe = /\{\s*:([a-z0-9_]+)\s*,\s*"[^"]*"(?:\s*,[^}]*)?\}/g
  for (const match of text.matchAll(tupleRe)) {
    const name = match[1] ?? ''
    if (!name || seen.has(name)) continue
    const tuple = match[0]
    const devOnly = /only:\s*:(test|dev|docs|lint)/.test(tuple) || /runtime:\s*false/.test(tuple)
    seen.add(name)
    manifest.components.push(
      rawComponent({
        type: 'hex',
        name,
        version: '',
        scope: devOnly ? 'dev' : 'required',
        direct: true,
        dev: devOnly,
        optional: false,
        source: componentSource(path, 'manifest', { raw: tuple.slice(0, 120) }),
        key: name,
      }),
    )
  }
  return finalizeManifest(manifest)
}
