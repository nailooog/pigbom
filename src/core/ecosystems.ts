/**
 * Ecosystem registry: display labels, registry homepages and package-page URL
 * builders used to fill `BomComponent.registryUrl`.
 *
 * `EcosystemInfo` (from the frozen types) exposes functions; the plain
 * `REGISTRY_BASE_URLS` record next to it is serializable for contexts that only
 * need metadata (exports, workers, UI).
 */

import type { Ecosystem, EcosystemInfo } from '@/types'
import { normalizePypiName } from './purl'

const npmPackageUrl = (name: string, version?: string, namespace?: string): string => {
  const full = namespace ? `${namespace}/${name}` : name
  return `https://www.npmjs.com/package/${full}${version ? `/v/${encodeURIComponent(version)}` : ''}`
}

const pypiPackageUrl = (name: string, version?: string): string =>
  `https://pypi.org/project/${normalizePypiName(name)}/${version ? `${encodeURIComponent(version)}/` : ''}`

const cargoPackageUrl = (name: string, version?: string): string =>
  `https://crates.io/crates/${name}${version ? `/${encodeURIComponent(version)}` : ''}`

const golangPackageUrl = (name: string, version?: string, namespace?: string): string =>
  `https://pkg.go.dev/${namespace ? `${namespace}/` : ''}${name}${version ? `@${encodeURIComponent(version)}` : ''}`

const mavenPackageUrl = (name: string, version?: string, namespace?: string): string =>
  `https://search.maven.org/artifact/${namespace ? `${namespace}/` : ''}${name}${
    version ? `/${encodeURIComponent(version)}` : ''
  }`

const nugetPackageUrl = (name: string, version?: string): string =>
  `https://www.nuget.org/packages/${name}${version ? `/${encodeURIComponent(version)}` : ''}`

const gemPackageUrl = (name: string, version?: string): string =>
  `https://rubygems.org/gems/${name}${version ? `/versions/${encodeURIComponent(version)}` : ''}`

const composerPackageUrl = (name: string, version?: string, namespace?: string): string =>
  `https://packagist.org/packages/${namespace ? `${namespace}/` : ''}${name}${
    version ? `#${encodeURIComponent(version)}` : ''
  }`

const cocoapodsPackageUrl = (name: string): string => `https://cocoapods.org/pods/${name}`

const swiftPackageUrl = (name: string, version?: string, namespace?: string): string =>
  `https://swiftpackageindex.com/${namespace ? `${namespace}/` : ''}${name}${
    version ? `/documentation` : ''
  }`

const pubPackageUrl = (name: string, version?: string): string =>
  `https://pub.dev/packages/${name}${version ? `/versions/${encodeURIComponent(version)}` : ''}`

const hexPackageUrl = (name: string, version?: string): string =>
  `https://hex.pm/packages/${name}${version ? `/${encodeURIComponent(version)}` : ''}`

const conanPackageUrl = (name: string, version?: string): string =>
  `https://conan.io/center/recipes/${name}${version ? `?version=${encodeURIComponent(version)}` : ''}`

const vcpkgPackageUrl = (name: string): string => `https://vcpkg.io/en/package/${name}`

const luarocksPackageUrl = (name: string): string => `https://luarocks.org/modules/${name}`

const cranPackageUrl = (name: string): string => `https://cran.r-project.org/package=${name}`

const hackagePackageUrl = (name: string, version?: string): string =>
  `https://hackage.haskell.org/package/${name}${version ? `-${encodeURIComponent(version)}` : ''}`

const condaPackageUrl = (name: string): string => `https://anaconda.org/conda-forge/${name}`

/** Deterministic ordering used for document lists and stats maps. */
export const ECOSYSTEM_ORDER: readonly Ecosystem[] = [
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

function ecosystemRank(ecosystem: Ecosystem): number {
  const index = ECOSYSTEM_ORDER.indexOf(ecosystem)
  return index === -1 ? ECOSYSTEM_ORDER.length : index
}

/** Sort ecosystems into the canonical display order. */
export function sortEcosystems(ecosystems: Iterable<Ecosystem>): Ecosystem[] {
  return [...new Set(ecosystems)].sort((a, b) => ecosystemRank(a) - ecosystemRank(b))
}

/** Serializable registry base URLs (empty string when the ecosystem is URL-less). */
export const REGISTRY_BASE_URLS: Record<Ecosystem, string> = {
  npm: 'https://registry.npmjs.org/',
  pypi: 'https://pypi.org/simple/',
  golang: 'https://proxy.golang.org/',
  cargo: 'https://crates.io/api/v1/crates/',
  maven: 'https://repo1.maven.org/maven2/',
  nuget: 'https://api.nuget.org/v3/index.json',
  gem: 'https://rubygems.org/api/v1/gems/',
  composer: 'https://repo.packagist.org/packages.json',
  cocoapods: 'https://cdn.cocoapods.org/all_pods_versions_',
  swift: 'https://swiftpackageindex.com/',
  pub: 'https://pub.dev/api/packages/',
  hex: 'https://hex.pm/api/packages/',
  conan: 'https://center2.conan.io/',
  vcpkg: 'https://vcpkg.io/',
  luarocks: 'https://luarocks.org/',
  cran: 'https://cran.r-project.org/',
  hackage: 'https://hackage.haskell.org/',
  conda: 'https://conda.anaconda.org/conda-forge/',
  other: '',
}

/** Registry display metadata for every supported ecosystem. */
export const ECOSYSTEM_INFO: Record<Ecosystem, EcosystemInfo> = {
  npm: { id: 'npm', label: 'npm', homepage: 'https://www.npmjs.com/', packageUrl: npmPackageUrl },
  pypi: { id: 'pypi', label: 'PyPI', homepage: 'https://pypi.org/', packageUrl: pypiPackageUrl },
  golang: {
    id: 'golang',
    label: 'Go modules',
    homepage: 'https://pkg.go.dev/',
    packageUrl: golangPackageUrl,
  },
  cargo: { id: 'cargo', label: 'crates.io', homepage: 'https://crates.io/', packageUrl: cargoPackageUrl },
  maven: {
    id: 'maven',
    label: 'Maven Central',
    homepage: 'https://search.maven.org/',
    packageUrl: mavenPackageUrl,
  },
  nuget: { id: 'nuget', label: 'NuGet', homepage: 'https://www.nuget.org/', packageUrl: nugetPackageUrl },
  gem: {
    id: 'gem',
    label: 'RubyGems',
    homepage: 'https://rubygems.org/',
    packageUrl: gemPackageUrl,
  },
  composer: {
    id: 'composer',
    label: 'Packagist',
    homepage: 'https://packagist.org/',
    packageUrl: composerPackageUrl,
  },
  cocoapods: {
    id: 'cocoapods',
    label: 'CocoaPods',
    homepage: 'https://cocoapods.org/',
    packageUrl: cocoapodsPackageUrl,
  },
  swift: {
    id: 'swift',
    label: 'Swift Package Index',
    homepage: 'https://swiftpackageindex.com/',
    packageUrl: swiftPackageUrl,
  },
  pub: { id: 'pub', label: 'pub.dev', homepage: 'https://pub.dev/', packageUrl: pubPackageUrl },
  hex: { id: 'hex', label: 'Hex', homepage: 'https://hex.pm/', packageUrl: hexPackageUrl },
  conan: { id: 'conan', label: 'Conan Center', homepage: 'https://conan.io/', packageUrl: conanPackageUrl },
  vcpkg: { id: 'vcpkg', label: 'vcpkg', homepage: 'https://vcpkg.io/', packageUrl: vcpkgPackageUrl },
  luarocks: {
    id: 'luarocks',
    label: 'LuaRocks',
    homepage: 'https://luarocks.org/',
    packageUrl: luarocksPackageUrl,
  },
  cran: { id: 'cran', label: 'CRAN', homepage: 'https://cran.r-project.org/', packageUrl: cranPackageUrl },
  hackage: {
    id: 'hackage',
    label: 'Hackage',
    homepage: 'https://hackage.haskell.org/',
    packageUrl: hackagePackageUrl,
  },
  conda: {
    id: 'conda',
    label: 'conda-forge',
    homepage: 'https://conda.anaconda.org/conda-forge/',
    packageUrl: condaPackageUrl,
  },
  other: { id: 'other', label: 'Other' },
}

/** Registry page URL for a component, or `undefined` when unavailable. */
export function registryUrlFor(
  ecosystem: Ecosystem,
  name: string,
  version?: string,
  namespace?: string,
): string | undefined {
  if (!name) return undefined
  const info = ECOSYSTEM_INFO[ecosystem]
  if (!info?.packageUrl) return undefined
  try {
    return info.packageUrl(name, version || undefined, namespace)
  } catch {
    return undefined
  }
}

/** Human label for an ecosystem id. */
export function ecosystemLabel(ecosystem: Ecosystem): string {
  return ECOSYSTEM_INFO[ecosystem]?.label ?? ecosystem
}

/** Narrow an arbitrary string to a known ecosystem id. */
export function isEcosystem(value: string): value is Ecosystem {
  return Object.prototype.hasOwnProperty.call(ECOSYSTEM_INFO, value)
}
