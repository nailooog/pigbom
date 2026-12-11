/**
 * Canonical package-name normalization and FNV-1a 32-bit bucket assignment.
 *
 * This module is the *reference implementation* of the sharding scheme used by
 * the offline vulnerability database:
 *
 *   shardIndex = fnv1a32(normalizePackageName(ecosystem, purlFullName)) % bucketCount
 *
 * `scripts/crawler/lib/bucket.mjs` mirrors this file byte-for-byte in behaviour
 * (Node ESM, no TypeScript build step in CI before the crawler runs).  The
 * `tests/crawler/bucket-parity.test.ts` test imports both implementations and
 * asserts identical normalization, hashes and bucket indexes for a large
 * sample of package names.  **If you change one implementation you must change
 * the other**, otherwise existing published databases will silently stop
 * matching packages.
 *
 * ## purl full names
 *
 * Package URLs encode an optional namespace and a name.  Vulnerability feeds
 * (OSV, GHSA, NVD aliases, ...) spell packages as a single "full name":
 *
 * | ecosystem   | BOM component                    | purl                       | full name                     |
 * | ----------- | -------------------------------- | -------------------------- | ----------------------------- |
 * | npm         | namespace="@scope", name="pkg"   | pkg:npm/%40scope/pkg       | @scope/pkg                    |
 * | maven       | namespace="org.example", name="core" | pkg:maven/org.example/core | org.example:core              |
 * | golang      | namespace="github.com/a/b", name="c" | pkg:golang/github.com/a/b/c | github.com/a/b/c          |
 * | composer    | namespace="vendor", name="pkg"   | pkg:composer/vendor/pkg    | vendor/pkg                    |
 * | pypi        | name="Django"                    | pkg:pypi/django            | django (PEP 503 normalized)   |
 *
 * `packageFullName()` implements those joins so callers that only have a
 * `BomComponent` can derive the same canonical string the database builder
 * saw in its source data.
 */

import type { BomComponent, Ecosystem } from '@/types/bom'

/** Ecosystems for which the client can look up advisories. */
export const SUPPORTED_ECOSYSTEMS: readonly Ecosystem[] = [
  'npm',
  'pypi',
  'golang',
  'cargo',
  'maven',
  'nuget',
  'gem',
  'composer',
  'cocoapods',
  'swift',
  'pub',
  'hex',
  'conan',
  'vcpkg',
  'luarocks',
  'cran',
  'hackage',
  'conda',
  'other',
]

/** All ecosystem ids as a fast lookup set. */
const KNOWN: ReadonlySet<string> = new Set(SUPPORTED_ECOSYSTEMS)

/**
 * Aliases used by upstream vulnerability feeds.  OSV uses e.g. "crates.io",
 * "PyPI", "RubyGems", "Packagist", "Go"; package managers and SBOM tools use
 * other spellings ("rust", "rubygems", "composer", ...).
 */
const ECOSYSTEM_ALIASES: Readonly<Record<string, Ecosystem>> = {
  npm: 'npm',
  node: 'npm',
  nodejs: 'npm',
  pypi: 'pypi',
  python: 'pypi',
  pip: 'pypi',
  golang: 'golang',
  go: 'golang',
  'go modules': 'golang',
  cargo: 'cargo',
  crates: 'cargo',
  'crates.io': 'cargo',
  cratesio: 'cargo',
  rust: 'cargo',
  maven: 'maven',
  mavencentral: 'maven',
  'maven central': 'maven',
  java: 'maven',
  nuget: 'nuget',
  dotnet: 'nuget',
  '.net': 'nuget',
  gem: 'gem',
  gems: 'gem',
  rubygems: 'gem',
  'ruby gems': 'gem',
  ruby: 'gem',
  composer: 'composer',
  packagist: 'composer',
  php: 'composer',
  cocoapods: 'cocoapods',
  cocoapod: 'cocoapods',
  pods: 'cocoapods',
  swift: 'swift',
  swifturl: 'swift',
  swiftpm: 'swift',
  pub: 'pub',
  dart: 'pub',
  hex: 'hex',
  erlang: 'hex',
  elixir: 'hex',
  conan: 'conan',
  conancenter: 'conan',
  vcpkg: 'vcpkg',
  luarocks: 'luarocks',
  cran: 'cran',
  r: 'cran',
  hackage: 'hackage',
  haskell: 'hackage',
  conda: 'conda',
  other: 'other',
}

/** Normalize an arbitrary ecosystem spelling to a Pig BOM ecosystem id. */
export function normalizeEcosystemString(value: string | null | undefined): Ecosystem | undefined {
  if (!value) return undefined
  const key = String(value).trim().toLowerCase()
  if (!key) return undefined
  const direct = ECOSYSTEM_ALIASES[key]
  if (direct) return direct
  if (KNOWN.has(key)) return key as Ecosystem
  return undefined
}

/** Whether an ecosystem can be matched against the offline database. */
export function isKnownEcosystem(value: string | null | undefined): value is Ecosystem {
  if (!value) return false
  return normalizeEcosystemString(value) !== undefined
}

/** Strip control characters / bidi overrides and surrounding whitespace. */
function cleanName(raw: string): string {
  let name = String(raw).trim()
  if (!name) return ''
  // Drop C0/C1 control chars (except spaces), zero-width and bidi overrides.
  name = name.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g, '')
  name = name.replace(/\s+/g, ' ').trim()
  if (name.includes('%')) {
    try {
      name = decodeURIComponent(name)
    } catch {
      /* keep the raw name when the escaping is malformed */
    }
  }
  return name.trim()
}

/**
 * Derive the canonical "full name" for a package from a component-like object.
 *
 * `namespace` is joined according to purl rules: `group:artifact` for Maven and
 * `namespace/name` for everything else.  Falls back to parsing the component's
 * purl when `name` is missing, and finally to the raw purl string.
 */
export function packageFullName(ecosystem: Ecosystem, name: string, namespace?: string | null): string {
  const bare = cleanName(name)
  const ns = namespace ? cleanName(namespace) : ''
  if (!ns) return bare
  if (ecosystem === 'maven') {
    if (!bare) return ns
    if (bare.includes(':')) return bare
    return `${ns}:${bare}`
  }
  if (!bare) return ns
  if (bare.startsWith(`${ns}/`)) return bare
  return `${ns}/${bare}`
}

/**
 * Extract the purl full name (type/normalized namespace/name + subpath free
 * form) from a package URL string, e.g.
 * `pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1` ->
 * `org.apache.logging.log4j:log4j-core`.
 */
export function fullNameFromPurl(purl: string): string | null {
  if (typeof purl !== 'string') return null
  let rest = purl.trim()
  if (!rest.toLowerCase().startsWith('pkg:')) return null
  rest = rest.slice(4)
  // Drop qualifiers / subpath first (they follow '#', then '?')
  const hashIndex = rest.indexOf('#')
  if (hashIndex !== -1) rest = rest.slice(0, hashIndex)
  const queryIndex = rest.indexOf('?')
  if (queryIndex !== -1) rest = rest.slice(0, queryIndex)
  const atIndex = rest.lastIndexOf('@')
  if (atIndex > 0) rest = rest.slice(0, atIndex)
  const slash = rest.indexOf('/')
  if (slash === -1) return null
  const type = rest.slice(0, slash)
  const path = rest.slice(slash + 1)
  const decoded = path
    .split('/')
    .map((segment) => {
      try {
        return decodeURIComponent(segment)
      } catch {
        return segment
      }
    })
    .join('/')
  if (!decoded) return null
  const ecosystem = normalizeEcosystemString(type)
  if (ecosystem === 'maven') {
    const lastSlash = decoded.lastIndexOf('/')
    if (lastSlash !== -1) return `${decoded.slice(0, lastSlash)}:${decoded.slice(lastSlash + 1)}`
    return decoded
  }
  return decoded
}

/** Full package name for a BOM component (namespace + name / group:artifact). */
export function componentFullName(
  component: Pick<BomComponent, 'type' | 'name' | 'namespace'> & { purl?: string },
): string {
  const name = component.name ? String(component.name) : ''
  if (name) {
    const ecosystem = normalizeEcosystemString(component.type) ?? 'other'
    return packageFullName(ecosystem, name, component.namespace)
  }
  if (component.purl) {
    const fromPurl = fullNameFromPurl(component.purl)
    if (fromPurl) return fromPurl
  }
  return ''
}

/**
 * Canonical package name used as the database key.
 *
 * Rules:
 *  - Lowercase everything (all supported registries are case-insensitive for
 *    resolution purposes; CRAN/Hackage are technically case sensitive but this
 *    keeps the scheme deterministic and collision-free in practice).
 *  - PyPI: PEP 503 normalization (`[-_.]+` -> `-`).
 *  - Maven: purl style `group/artifact` becomes `group:artifact`.
 *  - npm: scoped names keep the `@scope/name` form.
 *  - Everything else: lowercase after trimming, purl namespace preserved with
 *    a `/` separator (Go module paths, composer vendor/package, ...).
 */
export function normalizePackageName(ecosystem: Ecosystem, rawName: string): string {
  let name = cleanName(rawName)
  if (!name) return ''
  switch (ecosystem) {
    case 'maven': {
      if (!name.includes(':') && name.includes('/')) {
        const lastSlash = name.lastIndexOf('/')
        name = `${name.slice(0, lastSlash)}:${name.slice(lastSlash + 1)}`
      }
      return name.toLowerCase()
    }
    case 'pypi':
      return name.toLowerCase().replace(/[-_.]+/g, '-')
    default:
      return name.toLowerCase()
  }
}

/** FNV-1a 32-bit hash over the UTF-8 encoding of `input`. */
export function fnv1a32(input: string): number {
  const text = String(input)
  let hash = 0x811c9dc5
  const bytes = new TextEncoder().encode(text)
  for (let i = 0; i < bytes.length; i += 1) {
    hash ^= bytes[i] as number
    hash = Math.imul(hash, 0x01000193) >>> 0
  }
  return hash >>> 0
}

/**
 * Bucket index for a raw package name.
 *
 * `ecosystem` + `fullName` should be the *un-normalized* package full name
 * (e.g. OSV's `"org.apache.logging.log4j:log4j-core"` or a BOM component's
 * namespace/name pair); normalization happens here.
 */
export function bucketFor(ecosystem: Ecosystem, fullName: string, shards: number): number {
  const count = Math.floor(Number(shards))
  if (!Number.isFinite(count) || count <= 0) return 0
  const normalized = normalizePackageName(ecosystem, fullName)
  if (!normalized) return 0
  return bucketForNormalized(normalized, count)
}

/** Bucket index for an already normalized package name. */
export function bucketForNormalized(normalizedName: string, shards: number): number {
  const count = Math.floor(Number(shards))
  if (!Number.isFinite(count) || count <= 0) return 0
  return fnv1a32(normalizedName) % count
}

/** Stable cache/URL key for one shard. */
export function shardCacheKey(ecosystem: Ecosystem | string, bucket: number, generatedAt?: string): string {
  return generatedAt ? `${generatedAt}:${ecosystem}:${bucket}` : `${ecosystem}:${bucket}`
}
