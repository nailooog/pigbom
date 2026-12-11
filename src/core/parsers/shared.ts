/**
 * Shared helpers for manifest parsers.
 *
 * Every parser is a pure `(path, text) => ParsedManifest` function: no DOM, no
 * workers, no I/O. That keeps them unit-testable in Node and runnable inside
 * the parse worker.
 */

import { parse as parseToml } from 'smol-toml'
import { XMLParser } from 'fast-xml-parser'
import { parse as parseYaml } from 'yaml'
import type { BomHash, BomLicense, ComponentSource, Ecosystem, PackageScope } from '@/types'
import type { ParsedManifest, RawComponent, RawEdge } from '../internal-types'
import { MAX_MANIFEST_ERRORS } from '../constants'
import { registryUrlFor } from '../ecosystems'
import { parseVersion } from '../semver'

/* -------------------------------------------------------------------------- */
/* Decoding                                                                    */
/* -------------------------------------------------------------------------- */

export function parseJson(text: string): unknown {
  return JSON.parse(text) as unknown
}

export function parseYamlText(text: string): unknown {
  return parseYaml(text) as unknown
}

export function parseTomlText(text: string): unknown {
  return parseToml(text) as unknown
}

/**
 * XML parsing is configured to preserve strings (no numeric coercion) and to
 * keep attributes under `@_`. Array-ness is normalized with helpers below so
 * parsers do not have to care whether a section has one or many children.
 */
const xmlParser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: '@_',
  parseTagValue: false,
  parseAttributeValue: false,
  trimValues: true,
  allowBooleanAttributes: true,
  ignoreDeclaration: true,
  ignorePiTags: true,
  processEntities: true,
  isArray: (name, jpath) => {
    if (typeof jpath !== 'string') return false
    return (
      jpath === 'project.dependencies.dependency' ||
      jpath === 'project.dependencyManagement.dependencies.dependency' ||
      jpath === 'project.modules.module' ||
      jpath === 'project.build.plugins.plugin' ||
      jpath === 'project.profiles.profile' ||
      jpath === 'Project.ItemGroup.PackageReference' ||
      jpath === 'Project.ItemGroup.PackageVersion' ||
      jpath === 'Project.ItemGroup.GlobalPackageReference' ||
      jpath === 'packages.package' ||
      (jpath.startsWith('Project.') && name === 'ItemGroup')
    )
  },
})

export function parseXmlText(text: string): unknown {
  return xmlParser.parse(text) as unknown
}

/* -------------------------------------------------------------------------- */
/* Untyped value narrowing                                                     */
/* -------------------------------------------------------------------------- */

export function asRecord(value: unknown): Record<string, unknown> | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return null
  return value as Record<string, unknown>
}

export function asArray(value: unknown): unknown[] {
  if (Array.isArray(value)) return value
  if (value === undefined || value === null) return []
  return [value]
}

export function asRecordArray(value: unknown): Record<string, unknown>[] {
  const out: Record<string, unknown>[] = []
  for (const item of asArray(value)) {
    const record = asRecord(item)
    if (record) out.push(record)
  }
  return out
}

export function asString(value: unknown): string {
  if (typeof value === 'string') return value
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  return ''
}

export function asTrimmedString(value: unknown): string {
  return asString(value).trim()
}

export function readString(record: Record<string, unknown>, key: string): string {
  return asTrimmedString(record[key])
}

export function readRecord(record: Record<string, unknown>, key: string): Record<string, unknown> | null {
  return asRecord(record[key])
}

export function readArray(record: Record<string, unknown>, key: string): unknown[] {
  return asArray(record[key])
}

/** XML text content: fast-xml-parser returns `string` or `{ '#text': ... }`. */
export function xmlText(value: unknown): string {
  if (typeof value === 'string') return value.trim()
  const record = asRecord(value)
  if (!record) return ''
  return asTrimmedString(record['#text'])
}

/** Read an XML child field by name. */
export function xmlChild(record: Record<string, unknown> | null, key: string): unknown {
  if (!record) return undefined
  return record[key]
}

/** Read a trimmed XML child text field by name. */
export function xmlChildText(record: Record<string, unknown> | null, key: string): string {
  const value = xmlChild(record, key)
  if (Array.isArray(value)) return xmlText(value[0])
  return xmlText(value)
}

/** Read (possibly repeated) XML children as records. */
export function xmlChildren(record: Record<string, unknown> | null, key: string): Record<string, unknown>[] {
  return asRecordArray(xmlChild(record, key))
}

/* -------------------------------------------------------------------------- */
/* Manifest and component construction                                         */
/* -------------------------------------------------------------------------- */

export function createManifest(
  path: string,
  ecosystem: Ecosystem,
  format: string,
  options: { name?: string; version?: string; installedTree?: boolean } = {},
): ParsedManifest {
  const manifest: ParsedManifest = {
    path,
    ecosystem,
    format,
    components: [],
    declared: 0,
    resolved: 0,
  }
  if (options.name) manifest.name = options.name
  if (options.version) manifest.version = options.version
  if (options.installedTree) manifest.installedTree = true
  return manifest
}

/** Finalize counts and defaults. Called at the end of every parser. */
export function finalizeManifest(manifest: ParsedManifest): ParsedManifest {
  manifest.declared = manifest.components.length
  manifest.resolved = manifest.components.reduce(
    (count, component) => count + (component.version.length > 0 ? 1 : 0),
    0,
  )
  if (!manifest.warnings) manifest.warnings = []
  return manifest
}

export function addWarning(manifest: ParsedManifest, message: string): void {
  if (!manifest.warnings) manifest.warnings = []
  if (manifest.warnings.length >= MAX_MANIFEST_ERRORS * 5) return
  const normalized = message.trim()
  if (!normalized) return
  manifest.warnings.push(normalized)
}

export interface RawComponentInput {
  type: Ecosystem
  namespace?: string
  name: string
  version?: string
  scope?: PackageScope
  direct?: boolean
  dev?: boolean
  optional?: boolean
  licenses?: BomLicense[]
  hashes?: BomHash[]
  integrity?: string
  source: ComponentSource
  registryUrl?: string
  homepage?: string
  description?: string
  installed?: boolean
  extra?: Record<string, unknown>
  support?: boolean
  key?: string
  depKeys?: string[]
  devKnown?: boolean
  optionalKnown?: boolean
  scopeKnown?: boolean
}

/** Build a raw component with contract defaults filled in. */
export function rawComponent(input: RawComponentInput): RawComponent {
  const name = input.name.trim()
  const version = (input.version ?? '').trim()
  const dev = input.dev ?? false
  const optional = input.optional ?? false
  const component: RawComponent = {
    type: input.type,
    name,
    version,
    scope: input.scope ?? (dev ? 'dev' : optional ? 'optional' : 'required'),
    direct: input.direct ?? false,
    dev,
    optional,
    licenses: input.licenses ?? [],
    source: input.source,
  }
  if (input.namespace) component.namespace = input.namespace
  if (input.hashes && input.hashes.length > 0) component.hashes = input.hashes
  if (input.integrity) component.integrity = input.integrity
  if (input.homepage) component.homepage = input.homepage
  if (input.description) component.description = input.description
  if (input.installed) component.installed = true
  if (input.extra) component.extra = input.extra
  if (input.devKnown === false) component.devKnown = false
  if (input.optionalKnown === false) component.optionalKnown = false
  if (input.scopeKnown === false) component.scopeKnown = false
  if (input.support) component.support = true
  if (input.key) component.key = input.key
  if (input.depKeys && input.depKeys.length > 0) component.depKeys = input.depKeys
  const registryUrl =
    input.registryUrl ?? registryUrlFor(input.type, name, version || undefined, input.namespace)
  if (registryUrl) component.registryUrl = registryUrl
  return component
}

export function componentSource(
  manifest: string,
  resolvedBy: ComponentSource['resolvedBy'],
  details: { path?: string; raw?: string } = {},
): ComponentSource {
  const source: ComponentSource = { manifest, resolvedBy }
  if (details.path) source.path = details.path
  if (details.raw) source.raw = details.raw
  return source
}

export function addEdge(manifest: ParsedManifest, fromKey: string, toKey: string, scope?: PackageScope): void {
  if (!manifest.edges) manifest.edges = []
  const edge: RawEdge = { fromKey, toKey }
  if (scope) edge.scope = scope
  manifest.edges.push(edge)
}

/* -------------------------------------------------------------------------- */
/* Versions, licenses, hashes                                                  */
/* -------------------------------------------------------------------------- */

/** Trim and drop a leading `v` for ecosystems where purls use bare versions. */
export function cleanVersion(value: unknown, stripV = false): string {
  let version = asTrimmedString(value)
  if (version === '' || version === 'undefined' || version === 'null') return ''
  if (stripV) version = version.replace(/^v(?=\d)/i, '')
  return version
}

/** Exact version when the declaration is a bare version, else ''. */
export function exactVersionFromRange(range: string, stripV = false): string {
  const trimmed = range.trim()
  if (trimmed === '' || /[\s|^~<>=*x]/i.test(trimmed.replace(/^[=v]/i, ''))) return ''
  const version = parseVersion(stripV ? trimmed.replace(/^v/i, '') : trimmed)
  if (!version) return ''
  if (!/^\d+(\.\d+){0,2}/.test(trimmed.replace(/^[=v]/i, ''))) return ''
  return cleanVersion(trimmed.replace(/^[=v]/i, ''), stripV)
}

const SPDX_ID_RE = /^[A-Za-z0-9.+-]+$/

/** Turn a license declaration (string / array / SPDX expression) into entries. */
export function licensesFrom(value: unknown): BomLicense[] {
  const licenses: BomLicense[] = []
  const push = (candidate: string): void => {
    const text = candidate.trim()
    if (!text || text === 'UNKNOWN' || text === 'NOASSERTION') return
    if (/[()]|\b(AND|OR|WITH)\b/.test(text)) {
      // SPDX expression: expose it as a free-form license name.
      licenses.push({ name: text })
      return
    }
    if (SPDX_ID_RE.test(text)) licenses.push({ id: text })
    else licenses.push({ name: text })
  }
  const visit = (item: unknown): void => {
    if (typeof item === 'string') {
      push(item)
      return
    }
    if (Array.isArray(item)) {
      for (const entry of item) visit(entry)
      return
    }
    const record = asRecord(item)
    if (!record) return
    const type = readString(record, 'type') || readString(record, 'name') || readString(record, 'license')
    const url = readString(record, 'url')
    if (type) {
      const target = url || /\b(AND|OR|WITH)\b|[()]/.test(type) ? { name: type, url: url || undefined } : SPDX_ID_RE.test(type) ? { id: type } : { name: type }
      licenses.push(target)
    } else if (url) {
      licenses.push({ url })
    }
  }
  visit(value)
  // Dedupe by id/name/url keeping the first occurrence.
  const seen = new Set<string>()
  return licenses.filter((license) => {
    const key = `${license.id ?? ''}\u0000${license.name ?? ''}\u0000${license.url ?? ''}`
    if (seen.has(key)) return false
    seen.add(key)
    return true
  })
}

const INTEGRITY_ALGS: ReadonlyArray<{ prefix: string; alg: BomHash['alg'] }> = [
  { prefix: 'sha512-', alg: 'sha512' },
  // BomHash has no sha384 variant; keep the raw digest as an unknown algorithm
  // so exporters can still surface it as opaque metadata.
  { prefix: 'sha384-', alg: 'unknown' },
  { prefix: 'sha256-', alg: 'sha256' },
  { prefix: 'sha1-', alg: 'sha1' },
  { prefix: 'md5-', alg: 'md5' },
]

/** Convert an SRI integrity string into hashes (strongest first). */
export function hashesFromIntegrity(integrity: string): BomHash[] {
  const hashes: BomHash[] = []
  for (const token of integrity.trim().split(/\s+/)) {
    for (const { prefix, alg } of INTEGRITY_ALGS) {
      if (token.startsWith(prefix)) {
        const content = token.slice(prefix.length).split('?')[0] ?? ''
        if (content) hashes.push({ alg, content })
        break
      }
    }
  }
  return dedupeHashes(hashes)
}

/** Infer the hash algorithm from a hex digest. */
export function algFromHex(hex: string): BomHash['alg'] {
  if (/^[0-9a-f]{40}$/i.test(hex)) return 'sha1'
  if (/^[0-9a-f]{64}$/i.test(hex)) return 'sha256'
  if (/^[0-9a-f]{128}$/i.test(hex)) return 'sha512'
  if (/^[0-9a-f]{32}$/i.test(hex)) return 'md5'
  return 'unknown'
}

export function hashFromHex(hex: string): BomHash | null {
  const content = hex.trim().toLowerCase()
  if (!/^[0-9a-f]+$/.test(content)) return null
  return { alg: algFromHex(content), content }
}

export function dedupeHashes(hashes: readonly BomHash[]): BomHash[] {
  const seen = new Set<string>()
  const out: BomHash[] = []
  for (const hash of hashes) {
    const content = hash.content.trim()
    if (!content) continue
    const key = `${hash.alg}:${content}`
    if (seen.has(key)) continue
    seen.add(key)
    out.push({ alg: hash.alg, content })
  }
  return out
}

/* -------------------------------------------------------------------------- */
/* Scope helpers                                                               */
/* -------------------------------------------------------------------------- */

export function scopeFromBoolean(dev: boolean, optional: boolean): PackageScope {
  if (dev) return 'dev'
  if (optional) return 'optional'
  return 'required'
}

const DEV_SCOPE_HINTS = /(^|[^a-z])(dev|develop|test|tests|testing|lint|style|docs?|bench|example)s?([^a-z]|$)/i

/** Guess whether a requirement is development-only from a section name. */
export function isDevScopeName(name: string): boolean {
  return DEV_SCOPE_HINTS.test(name)
}

/** Strip Python/Node style extras from a package name. */
export function stripExtras(name: string): string {
  return name.replace(/\[[^\]]*\]$/, '').trim()
}

/** Split an npm package name into purl namespace + name (`@scope/name`). */
export function npmNameParts(name: string): { namespace?: string; name: string } {
  const trimmed = name.trim()
  if (trimmed.startsWith('@')) {
    const slash = trimmed.indexOf('/')
    if (slash > 1 && slash < trimmed.length - 1) {
      return { namespace: trimmed.slice(0, slash), name: trimmed.slice(slash + 1) }
    }
  }
  return { name: trimmed }
}

/** Derive the npm package name from an install path (`node_modules/a/node_modules/b`). */
export function npmNameFromInstallPath(key: string): string {
  const marker = 'node_modules/'
  const index = key.lastIndexOf(marker)
  if (index === -1) return key
  return key.slice(index + marker.length)
}

/**
 * Parse RFC 822-style metadata headers ("DCF" format: Python METADATA,
 * Debian control files, R DESCRIPTION). Values may span continuation lines
 * indented by whitespace.
 */
export function parseDcfHeaders(text: string): Record<string, string[]> {
  const headers: Record<string, string[]> = {}
  let current: string | null = null
  for (const rawLine of text.split(/\r?\n/)) {
    if (rawLine === '') continue
    if (rawLine.startsWith(' ') || rawLine.startsWith('\t')) {
      if (current) {
        const values = headers[current]
        if (values && values.length > 0) {
          values[values.length - 1] = `${values[values.length - 1] ?? ''}\n${rawLine.trim()}`
        }
      }
      continue
    }
    const colon = rawLine.indexOf(':')
    if (colon === -1) continue
    const key = rawLine.slice(0, colon).trim().toLowerCase()
    const value = rawLine.slice(colon + 1).trim()
    current = key
    const values = headers[key]
    if (values) values.push(value)
    else headers[key] = [value]
  }
  return headers
}
