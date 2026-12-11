/**
 * Canonical Package URL (purl) generation.
 *
 * https://github.com/package-url/purl-spec
 *
 * Components with a resolved version use the purl as their document ref;
 * unresolved declarations use a deterministic synthetic `urn:pigbom:` ref but
 * still carry the version-less purl so exports stay machine readable.
 */

import type { Ecosystem } from '@/types'
import { UNRESOLVED_REF_PREFIX } from './constants'
import { shortHash } from './path'

/** purl type for an engine ecosystem. `other` maps to the generic type. */
export function purlTypeFor(ecosystem: Ecosystem): string {
  return ecosystem === 'other' ? 'generic' : ecosystem
}

const UNRESERVED = /^[A-Za-z0-9._~-]$/

/** Percent-encode one purl component (RFC 3986 unreserved characters kept). */
export function encodePurlPart(value: string): string {
  let encoded = ''
  for (const char of value) {
    if (UNRESERVED.test(char)) {
      encoded += char
      continue
    }
    const codePoint = char.codePointAt(0) ?? 0
    if (codePoint <= 0x7f) {
      encoded += `%${codePoint.toString(16).toUpperCase().padStart(2, '0')}`
    } else {
      // Non-ASCII characters are encoded as UTF-8 bytes.
      const bytes = new TextEncoder().encode(char)
      for (const byte of bytes) encoded += `%${byte.toString(16).toUpperCase().padStart(2, '0')}`
    }
  }
  return encoded
}

/** Percent-encode a namespace while keeping `/` separators. */
export function encodePurlNamespace(namespace: string): string {
  return namespace
    .split('/')
    .filter((segment) => segment.length > 0)
    .map(encodePurlPart)
    .join('/')
}

export interface PurlParts {
  type: string
  namespace?: string
  name: string
  version?: string
}

/** Build a canonical purl string. Never throws. */
export function buildPurl(parts: PurlParts): string {
  const type = parts.type.trim().toLowerCase()
  const namespace = parts.namespace ? encodePurlNamespace(parts.namespace) : ''
  const name = encodePurlPart(parts.name)
  const version = parts.version ? encodePurlPart(parts.version.trim()) : ''
  let purl = `pkg:${type}`
  if (namespace) purl += `/${namespace}`
  purl += `/${name}`
  if (version) purl += `@${version}`
  return purl
}

/** PEP 503 normalization used by PyPI purls and matching. */
export function normalizePypiName(name: string): string {
  return name
    .trim()
    .toLowerCase()
    .replace(/[-_.]+/g, '-')
    .replace(/^-+|-+$/g, '')
}

/** Ecosystem-specific name normalization used for dedupe identity keys. */
export function normalizeNameForIdentity(ecosystem: Ecosystem, name: string): string {
  switch (ecosystem) {
    case 'pypi':
    case 'conda':
      return normalizePypiName(name)
    case 'npm':
    case 'nuget':
    case 'vcpkg':
    case 'hex':
      return name.trim().toLowerCase()
    default:
      return name.trim()
  }
}

/**
 * Split a Go module path into purl namespace + name at the last slash:
 * `github.com/gorilla/context` -> namespace `github.com/gorilla`, name `context`.
 */
export function splitGolangModulePath(modulePath: string): { namespace?: string; name: string } {
  const value = modulePath.trim().replace(/\/+$/, '')
  const slash = value.lastIndexOf('/')
  if (slash <= 0) return { name: value }
  return { namespace: value.slice(0, slash), name: value.slice(slash + 1) }
}

/**
 * Split a source URL into purl namespace + name for Swift packages, crates and
 * any other URL-driven dependency:
 * `https://github.com/apple/swift-log.git` -> `github.com/apple` + `swift-log`.
 */
export function splitSourceUrl(source: string): { namespace?: string; name: string; host?: string } {
  let value = source.trim()
  value = value.replace(/^git\+/, '').replace(/^git@([^:]+):/, 'https://$1/')
  const scpLike = /^(?:ssh|git|https?):\/\/(?:[^@/]+@)?([^/:]+)(?::\d+)?\/(.+)$/i.exec(value)
  if (scpLike) {
    const host = scpLike[1] ?? ''
    const path = scpLike[2] ?? ''
    let segments = path.replace(/\/+$/, '').split('/').filter(Boolean)
    if (segments.length > 0) {
      const last = segments[segments.length - 1] ?? ''
      segments = [...segments.slice(0, -1), last.replace(/\.git$/i, '')]
    }
    const name = segments.pop() ?? ''
    const namespace = [host, ...segments].filter(Boolean).join('/')
    return { name, namespace: namespace || undefined, host }
  }
  let host: string | undefined
  try {
    const url = new URL(value.includes('://') ? value : `https://${value}`)
    host = url.hostname
    const segments = url.pathname.replace(/\/+$/, '').split('/').filter(Boolean)
    const last = segments.pop() ?? ''
    const name = last.replace(/\.git$/i, '')
    return { name, namespace: [host, ...segments].filter(Boolean).join('/') || undefined, host }
  } catch {
    return { name: value }
  }
}

/** Human / SPDX display name of a package (namespace-aware). */
export function fullPackageName(
  ecosystem: Ecosystem,
  namespace: string | undefined,
  name: string,
): string {
  if (!namespace) return name
  if (ecosystem === 'maven') return `${namespace}:${name}`
  return `${namespace}/${name}`
}

/**
 * Deterministic synthetic ref for a component whose version is unknown.
 * Derived from the identity (ecosystem + namespace + normalized name) only, so
 * the same unresolved declaration in several manifests maps to one entry.
 */
export function unresolvedRef(
  ecosystem: Ecosystem,
  namespace: string | undefined,
  name: string,
): string {
  const identity = `${ecosystem}:${namespace ?? ''}/${normalizeNameForIdentity(ecosystem, name)}`
  return `${UNRESOLVED_REF_PREFIX}:${ecosystem}:${shortHash(identity)}`
}

/** Build the purl for a component, normalizing PyPI names. */
export function componentPurl(
  ecosystem: Ecosystem,
  namespace: string | undefined,
  name: string,
  version: string,
): string {
  const purlName = ecosystem === 'pypi' ? normalizePypiName(name) : name
  return buildPurl({
    type: purlTypeFor(ecosystem),
    namespace,
    name: purlName,
    version: version || undefined,
  })
}
