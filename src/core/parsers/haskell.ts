/**
 * Haskell ecosystem parsers: stack.yaml.lock (resolved extra-deps) and
 * cabal.project.freeze (constraint pins).
 */

import type { ParsedManifest } from '../internal-types'
import {
  addWarning,
  asRecord,
  cleanVersion,
  componentSource,
  createManifest,
  finalizeManifest,
  hashFromHex,
  parseYamlText,
  rawComponent,
  readString,
} from './shared'

interface HackageSpec {
  name: string
  version: string
  hash?: string
}

/** Parse `name-1.2.3` / `name-1.2.3@sha256:...` Hackage package identifiers. */
export function parseHackageSpec(value: string): HackageSpec | null {
  let text = value.trim()
  if (!text) return null
  let hash: string | undefined
  const at = text.indexOf('@')
  if (at !== -1) {
    const hashPart = text.slice(at + 1)
    text = text.slice(0, at)
    const hashMatch = /sha256:([0-9a-f]+)/i.exec(hashPart)
    if (hashMatch?.[1]) hash = hashMatch[1]
  }
  // Version starts at the last hyphen followed by a digit.
  const match = /^(.+)-(\d[0-9A-Za-z.]*)$/.exec(text)
  if (!match) return null
  const name = match[1] ?? ''
  const version = cleanVersion(match[2] ?? '')
  if (!name || !version) return null
  return { name, version, hash }
}

function completedSpec(rawPackage: unknown): HackageSpec | null {
  const record = asRecord(rawPackage)
  if (!record) return null
  const completed = asRecord(record.completed)
  if (!completed) return null
  const hackage = completed.hackage
  if (typeof hackage === 'string') return parseHackageSpec(hackage)
  const hackageRecord = asRecord(hackage)
  if (hackageRecord) {
    const version = cleanVersion(hackageRecord.version)
    const pkg = asRecord(hackageRecord.package)
    const name = pkg ? readString(pkg, 'name') : ''
    if (name && version) return { name, version }
  }
  return null
}

/** Parse `stack.yaml.lock`. */
export function parseStackLock(path: string, text: string): ParsedManifest {
  const root = asRecord(parseYamlText(text))
  if (!root) throw new Error('stack.yaml.lock must be a YAML mapping')
  const manifest = createManifest(path, 'hackage', 'stack.yaml.lock')
  const packages = root.packages
  if (!Array.isArray(packages)) {
    addWarning(manifest, 'stack.yaml.lock has no packages section')
    return finalizeManifest(manifest)
  }
  for (const rawPackage of packages) {
    const spec = completedSpec(rawPackage)
    if (!spec) continue
    const hash = spec.hash ? hashFromHex(spec.hash) : null
    manifest.components.push(
      rawComponent({
        type: 'hackage',
        name: spec.name,
        version: spec.version,
        scope: 'required',
        direct: false,
        dev: false,
        optional: false,
        devKnown: false,
        optionalKnown: false,
        scopeKnown: false,
        hashes: hash ? [hash] : [],
        source: componentSource(path, 'lockfile', { path: `${spec.name}-${spec.version}` }),
        key: `${spec.name}-${spec.version}`,
      }),
    )
  }
  return finalizeManifest(manifest)
}

/** Parse `cabal.project.freeze` constraint pins. */
export function parseCabalFreeze(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'hackage', 'cabal.project.freeze')
  let inConstraints = false
  const lines: string[] = []
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith('--')) continue
    if (/^constraints\s*:/.test(line)) {
      inConstraints = true
      lines.push(line.replace(/^constraints\s*:/, ''))
      continue
    }
    if (inConstraints) {
      if (rawLine.startsWith(' ') || rawLine.startsWith('\t')) lines.push(line)
      else inConstraints = false
    }
  }
  for (const rawToken of lines.join(' ').split(',')) {
    const token = rawToken.trim()
    if (!token) continue
    const match = /^(?:any\.)?([A-Za-z0-9-]+)\s*==\s*([0-9][0-9A-Za-z.]*)(\.\*)?$/.exec(token)
    if (!match) continue
    const name = match[1] ?? ''
    const wildcard = match[3] !== undefined
    const version = wildcard ? '' : cleanVersion(match[2])
    if (!name) continue
    manifest.components.push(
      rawComponent({
        type: 'hackage',
        name,
        version,
        scope: 'required',
        direct: true,
        dev: false,
        optional: false,
        source: componentSource(path, 'manifest', { raw: token }),
        key: name,
        extra: wildcard ? { specifier: '==' } : undefined,
      }),
    )
  }
  return finalizeManifest(manifest)
}
