/**
 * Node ESM mirror of `src/vuln/bucket.ts`.
 *
 * The offline database builder and the client MUST agree on canonical package
 * names and bucket indexes; the `tests/crawler/bucket-parity.test.ts` test
 * imports both modules and compares them for a large sample.  Keep the logic in
 * this file and in `src/vuln/bucket.ts` in sync — changing one without the
 * other invalidates every published database.
 */

const SUPPORTED_ECOSYSTEMS = [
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

const KNOWN = new Set(SUPPORTED_ECOSYSTEMS)

const ECOSYSTEM_ALIASES = {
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
export function normalizeEcosystemString(value) {
  if (!value) return undefined
  const key = String(value).trim().toLowerCase()
  if (!key) return undefined
  const direct = ECOSYSTEM_ALIASES[key]
  if (direct) return direct
  if (KNOWN.has(key)) return key
  return undefined
}

/** Whether an ecosystem can be matched against the offline database. */
export function isKnownEcosystem(value) {
  return normalizeEcosystemString(value) !== undefined
}

function cleanName(raw) {
  let name = String(raw).trim()
  if (!name) return ''
  name = name.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g, '')
  name = name.replace(/\s+/g, ' ').trim()
  if (name.includes('%')) {
    try {
      name = decodeURIComponent(name)
    } catch {
      /* keep the raw name when escaping is malformed */
    }
  }
  return name.trim()
}

/** Derive the canonical full name (group:artifact for Maven, ns/name elsewhere). */
export function packageFullName(ecosystem, name, namespace) {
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

/** Extract the purl full name from a package URL string. */
export function fullNameFromPurl(purl) {
  if (typeof purl !== 'string') return null
  let rest = purl.trim()
  if (!rest.toLowerCase().startsWith('pkg:')) return null
  rest = rest.slice(4)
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

/**
 * Canonical package name used as the database key (see the TypeScript module
 * for the full documentation).
 */
export function normalizePackageName(ecosystem, rawName) {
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

const encoder = new TextEncoder()

/** FNV-1a 32-bit hash over the UTF-8 encoding of `input`. */
export function fnv1a32(input) {
  const text = String(input)
  let hash = 0x811c9dc5
  const bytes = encoder.encode(text)
  for (let i = 0; i < bytes.length; i += 1) {
    hash ^= bytes[i]
    hash = Math.imul(hash, 0x01000193) >>> 0
  }
  return hash >>> 0
}

/** Bucket index for a raw package name. */
export function bucketFor(ecosystem, fullName, shards) {
  const count = Math.floor(Number(shards))
  if (!Number.isFinite(count) || count <= 0) return 0
  const normalized = normalizePackageName(ecosystem, fullName)
  if (!normalized) return 0
  return bucketForNormalized(normalized, count)
}

/** Bucket index for an already normalized package name. */
export function bucketForNormalized(normalizedName, shards) {
  const count = Math.floor(Number(shards))
  if (!Number.isFinite(count) || count <= 0) return 0
  return fnv1a32(normalizedName) % count
}

/** Stable cache/URL key for one shard. */
export function shardCacheKey(ecosystem, bucket, generatedAt) {
  return generatedAt ? `${generatedAt}:${ecosystem}:${bucket}` : `${ecosystem}:${bucket}`
}
