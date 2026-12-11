import type { BomComponent, Ecosystem, EcosystemInfo } from '@/types'

/**
 * Display metadata for package ecosystems. Labels are registry brands/names and
 * are not translated; everything around them is.
 */
export const ECOSYSTEM_ORDER: readonly Ecosystem[] = [
  'npm',
  'pypi',
  'maven',
  'golang',
  'cargo',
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

/** Ecosystems featured in the home page support row. */
export const HOME_ECOSYSTEMS: readonly Ecosystem[] = [
  'npm',
  'pypi',
  'maven',
  'golang',
  'cargo',
  'nuget',
  'gem',
  'composer',
  'cocoapods',
  'swift',
  'pub',
  'hex',
]

export const ECOSYSTEM_INFO: Record<Ecosystem, EcosystemInfo> = {
  npm: {
    id: 'npm',
    label: 'npm',
    homepage: 'https://www.npmjs.com',
    packageUrl: (name, version, namespace) =>
      `https://www.npmjs.com/package/${namespace ? `${namespace}/${name}` : name}${version ? `/v/${version}` : ''}`,
  },
  pypi: {
    id: 'pypi',
    label: 'PyPI',
    homepage: 'https://pypi.org',
    packageUrl: (name, version) => `https://pypi.org/project/${name}${version ? `/${version}` : ''}/`,
  },
  maven: {
    id: 'maven',
    label: 'Maven',
    homepage: 'https://search.maven.org',
    packageUrl: (name, version, namespace) =>
      namespace && version
        ? `https://search.maven.org/artifact/${namespace}/${name}/${version}/jar`
        : `https://search.maven.org/search?q=${encodeURIComponent(name)}`,
  },
  golang: {
    id: 'golang',
    label: 'Go',
    homepage: 'https://pkg.go.dev',
    packageUrl: (name, _version, namespace) => `https://pkg.go.dev/${namespace ? `${namespace}/${name}` : name}`,
  },
  cargo: {
    id: 'cargo',
    label: 'Cargo',
    homepage: 'https://crates.io',
    packageUrl: (name, version) => `https://crates.io/crates/${name}${version ? `/${version}` : ''}`,
  },
  nuget: {
    id: 'nuget',
    label: 'NuGet',
    homepage: 'https://www.nuget.org',
    packageUrl: (name, version) =>
      `https://www.nuget.org/packages/${name}${version ? `/${version}` : ''}`,
  },
  gem: {
    id: 'gem',
    label: 'RubyGems',
    homepage: 'https://rubygems.org',
    packageUrl: (name, version) => `https://rubygems.org/gems/${name}${version ? `/versions/${version}` : ''}`,
  },
  composer: {
    id: 'composer',
    label: 'Composer',
    homepage: 'https://packagist.org',
    packageUrl: (name, _version, namespace) =>
      `https://packagist.org/packages/${namespace ? `${namespace}/${name}` : name}`,
  },
  cocoapods: {
    id: 'cocoapods',
    label: 'CocoaPods',
    homepage: 'https://cocoapods.org',
    packageUrl: (name) => `https://cocoapods.org/pods/${name}`,
  },
  swift: {
    id: 'swift',
    label: 'Swift',
    homepage: 'https://swiftpackageindex.com',
    packageUrl: (name, _version, namespace) =>
      `https://swiftpackageindex.com/${namespace ? `${namespace}/${name}` : name}`,
  },
  pub: {
    id: 'pub',
    label: 'Pub',
    homepage: 'https://pub.dev',
    packageUrl: (name) => `https://pub.dev/packages/${name}`,
  },
  hex: {
    id: 'hex',
    label: 'Hex',
    homepage: 'https://hex.pm',
    packageUrl: (name) => `https://hex.pm/packages/${name}`,
  },
  conan: {
    id: 'conan',
    label: 'Conan',
    homepage: 'https://conan.io',
    packageUrl: (name) => `https://conan.io/center/recipes/${name}`,
  },
  vcpkg: {
    id: 'vcpkg',
    label: 'vcpkg',
    homepage: 'https://vcpkg.io',
    packageUrl: (name) => `https://vcpkg.io/en/package/${name}`,
  },
  luarocks: {
    id: 'luarocks',
    label: 'LuaRocks',
    homepage: 'https://luarocks.org',
    packageUrl: (name) => `https://luarocks.org/modules/${name}`,
  },
  cran: {
    id: 'cran',
    label: 'CRAN',
    homepage: 'https://cran.r-project.org',
    packageUrl: (name) => `https://cran.r-project.org/package=${name}`,
  },
  hackage: {
    id: 'hackage',
    label: 'Hackage',
    homepage: 'https://hackage.haskell.org',
    packageUrl: (name) => `https://hackage.haskell.org/package/${name}`,
  },
  conda: {
    id: 'conda',
    label: 'Conda',
    homepage: 'https://anaconda.org',
    packageUrl: (name) => `https://anaconda.org/search?q=${encodeURIComponent(name)}`,
  },
  other: {
    id: 'other',
    label: 'Other',
  },
}

export function ecosystemLabel(ecosystem: Ecosystem): string {
  return ECOSYSTEM_INFO[ecosystem]?.label ?? ecosystem
}

/** Full display name, including the ecosystem-specific namespace separator. */
export function componentDisplayName(component: Pick<BomComponent, 'type' | 'namespace' | 'name'>): string {
  const { namespace, name } = component
  if (!namespace) return name
  if (component.type === 'maven') return `${namespace}:${name}`
  if (component.type === 'npm' || component.type === 'composer' || component.type === 'golang') {
    return `${namespace}/${name}`
  }
  return `${namespace}/${name}`
}

/** Best registry page URL: engine-provided first, then derived from the purl parts. */
export function componentRegistryUrl(component: BomComponent): string | undefined {
  if (component.registryUrl) return component.registryUrl
  const info = ECOSYSTEM_INFO[component.type]
  if (!info?.packageUrl) return undefined
  try {
    return info.packageUrl(component.name, component.version || undefined, component.namespace)
  } catch {
    return undefined
  }
}

/** Human-readable license labels for a component, e.g. ["MIT", "Apache-2.0"]. */
export function componentLicenseLabels(component: BomComponent): string[] {
  const labels: string[] = []
  for (const license of component.licenses) {
    const label = license.id ?? license.name
    if (label && !labels.includes(label)) labels.push(label)
  }
  return labels
}
