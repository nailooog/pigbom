/**
 * LuaRocks parser (best effort).
 *
 * LuaRocks has no single canonical lockfile format across tooling versions, so
 * this parser accepts the common shapes:
 *  - JSON: `{ "dependencies": { name: version, ... } }` or a plain map
 *  - YAML: a mapping of name -> version/constraint
 *  - line-oriented: `name version`, `name = "1.2.3"` (rockspec-style)
 *
 * Unresolvable constraints stay unresolved (version '') so the UI can show the
 * declared requirement.
 */

import type { BomHash } from '@/types'
import type { ParsedManifest } from '../internal-types'
import {
  addWarning,
  asRecord,
  asString,
  cleanVersion,
  componentSource,
  createManifest,
  finalizeManifest,
  parseJson,
  parseYamlText,
  rawComponent,
  readString,
  hashFromHex,
} from './shared'

const LUA_CONSTRAINT = /^[<>=~]+/

function isVersionLike(value: string): boolean {
  return /^\d+(\.\d+)*([.-][0-9A-Za-z.-]+)?$/.test(value)
}

function addLuarocksComponent(
  manifest: ParsedManifest,
  name: string,
  rawSpec: string,
  hashes: BomHash[] = [],
): void {
  const version = isVersionLike(rawSpec) ? cleanVersion(rawSpec) : ''
  manifest.components.push(
    rawComponent({
      type: 'luarocks',
      name,
      version,
      scope: 'required',
      direct: false,
      dev: false,
      optional: false,
      devKnown: false,
      optionalKnown: false,
      scopeKnown: false,
      hashes,
      source: componentSource(manifest.path, 'lockfile', { raw: rawSpec || undefined }),
      key: name,
      extra: rawSpec && !version ? { specifier: rawSpec } : undefined,
    }),
  )
}

/** Parse `luarocks.lock`. */
export function parseLuarocksLock(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'luarocks', 'luarocks.lock')
  const trimmed = text.trim()
  if (!trimmed) return finalizeManifest(manifest)

  // JSON shape.
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = parseJson(trimmed)
      const entries = new Map<string, string>()
      const visitEntry = (entry: unknown): void => {
        if (typeof entry === 'string') return
        const record = asRecord(entry)
        if (!record) return
        const name = readString(record, 'name')
        const version = readString(record, 'version') || readString(record, 'resolved')
        if (name) entries.set(name, version)
      }
      const rootRecord = asRecord(parsed)
      if (Array.isArray(parsed)) {
        for (const entry of parsed) visitEntry(entry)
      } else if (rootRecord) {
        const dependencies = asRecord(rootRecord.dependencies) ?? rootRecord
        for (const [name, value] of Object.entries(dependencies)) {
          if (typeof value === 'string') entries.set(name, value)
          else {
            const record = asRecord(value)
            if (record) {
              const version = readString(record, 'version') || readString(record, 'resolved')
              if (version) entries.set(name, version)
            } else {
              visitEntry(value)
            }
          }
        }
      }
      for (const [name, version] of entries) addLuarocksComponent(manifest, name, version)
      return finalizeManifest(manifest)
    } catch {
      // Fall through to the line-oriented parser.
    }
  }

  // YAML shape.
  try {
    const yaml = asRecord(parseYamlText(trimmed))
    if (yaml) {
      const dependencies = asRecord(yaml.dependencies) ?? yaml
      for (const [name, value] of Object.entries(dependencies)) {
        const spec = typeof value === 'string' ? value : asString(asRecord(value)?.version)
        if (spec) addLuarocksComponent(manifest, name, spec)
      }
      if (manifest.components.length > 0) return finalizeManifest(manifest)
    }
  } catch {
    // Ignore and continue with the line parser.
  }

  // Line-oriented shape: `name = "1.2.3"`, `name 1.2.3`, `name >= 1.0`.
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith('#') || line.startsWith('--')) continue
    const match = /^([A-Za-z0-9._-]+)\s*(?:=\s*|:\s*|\s+)(.+)$/.exec(line)
    if (!match) continue
    const name = match[1] ?? ''
    let spec = (match[2] ?? '').trim().replace(/^["']|["'],?$/g, '').replace(/,$/, '')
    if (!name || !spec) continue
    if (LUA_CONSTRAINT.test(spec)) {
      spec = spec.replace(LUA_CONSTRAINT, '').trim()
    }
    addLuarocksComponent(manifest, name, spec)
  }
  const hashMatch = /sha256:([0-9a-f]{64})/i.exec(text)
  if (hashMatch?.[1]) {
    const hash = hashFromHex(hashMatch[1])
    const last = manifest.components[manifest.components.length - 1]
    if (hash && last) last.hashes = [hash]
  }
  if (manifest.components.length === 0) {
    addWarning(manifest, 'could not recognize any LuaRocks dependencies in this lockfile')
  }
  return finalizeManifest(manifest)
}
