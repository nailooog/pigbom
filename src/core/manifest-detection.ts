/**
 * Manifest / support-file detection by path.
 *
 * Discovery is deliberately path-only: the intake layer must know *before*
 * materializing an entry whether it will be parsed, and the worker must know
 * which parser to run after decoding. Content sniffing only happens for the
 * handful of formats whose basename is ambiguous (yarn v1 vs berry).
 */

import type { CandidateCategory } from './internal-types'
import { basename, hasIgnoredSegment } from './path'

export interface DetectedCandidate {
  /** Logic format id, dispatched to a parser in `src/core/parsers`. */
  format: string
  category: CandidateCategory
}

/** File names whose presence alone signals a monorepo workspace. */
export const MONOREPO_MARKER_BASENAMES: ReadonlyMap<string, string> = new Map([
  ['pnpm-workspace.yaml', 'pnpm-workspace'],
  ['pnpm-workspace.yml', 'pnpm-workspace'],
  ['lerna.json', 'lerna'],
  ['nx.json', 'nx'],
  ['turbo.json', 'turborepo'],
  ['rush.json', 'rush'],
  ['go.work', 'go-workspace'],
  ['deno.json', 'deno-workspace'],
  ['moon.yml', 'moon'],
])

const PYTHON_LOCKFILES = new Set(['poetry.lock', 'Pipfile.lock', 'uv.lock'])
const NPM_LOCKFILES = new Set([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
])
const COMPOSER_LOCKFILES = new Set(['composer.lock'])

/** Basenames of files whose presence determines whether installed-tree fallbacks are needed. */
export function lockfileKindFor(path: string): 'npm' | 'pypi' | 'composer' | 'go' | null {
  const name = basename(path)
  if (NPM_LOCKFILES.has(name)) return 'npm'
  if (PYTHON_LOCKFILES.has(name)) return 'pypi'
  if (COMPOSER_LOCKFILES.has(name)) return 'composer'
  if (name === 'go.mod' || name === 'vendor/modules.txt') return 'go'
  return null
}

/** Monorepo indicator for a marker file path, or `null`. */
export function monorepoMarkerFor(path: string): string | null {
  return MONOREPO_MARKER_BASENAMES.get(basename(path)) ?? null
}

const PROJECT_FILE_SUFFIXES: ReadonlyArray<[string, string]> = [
  ['.csproj', 'nuget-project'],
  ['.fsproj', 'nuget-project'],
  ['.vbproj', 'nuget-project'],
]

const EXACT_MANIFESTS: ReadonlyMap<string, DetectedCandidate> = new Map([
  ['package.json', { format: 'npm-package', category: 'manifest' }],
  ['package-lock.json', { format: 'npm-lock', category: 'manifest' }],
  ['npm-shrinkwrap.json', { format: 'npm-lock', category: 'manifest' }],
  ['yarn.lock', { format: 'yarn-lock', category: 'manifest' }],
  ['pnpm-lock.yaml', { format: 'pnpm-lock', category: 'manifest' }],
  ['pyproject.toml', { format: 'pyproject', category: 'manifest' }],
  ['setup.cfg', { format: 'setup-cfg', category: 'manifest' }],
  ['setup.py', { format: 'setup-py', category: 'manifest' }],
  ['poetry.lock', { format: 'poetry-lock', category: 'manifest' }],
  ['Pipfile.lock', { format: 'pipfile-lock', category: 'manifest' }],
  ['Pipfile', { format: 'pipfile', category: 'manifest' }],
  ['uv.lock', { format: 'uv-lock', category: 'manifest' }],
  ['go.mod', { format: 'go-mod', category: 'manifest' }],
  ['go.sum', { format: 'go-sum', category: 'manifest' }],
  ['Cargo.toml', { format: 'cargo-toml', category: 'manifest' }],
  ['Cargo.lock', { format: 'cargo-lock', category: 'manifest' }],
  ['pom.xml', { format: 'maven-pom', category: 'manifest' }],
  ['gradle.lockfile', { format: 'gradle-lock', category: 'manifest' }],
  ['build.gradle', { format: 'gradle-build', category: 'manifest' }],
  ['build.gradle.kts', { format: 'gradle-build', category: 'manifest' }],
  ['packages.config', { format: 'nuget-packages-config', category: 'manifest' }],
  ['packages.lock.json', { format: 'nuget-lock', category: 'manifest' }],
  ['Gemfile', { format: 'gemfile', category: 'manifest' }],
  ['Gemfile.lock', { format: 'gem-lock', category: 'manifest' }],
  ['composer.json', { format: 'composer-json', category: 'manifest' }],
  ['composer.lock', { format: 'composer-lock', category: 'manifest' }],
  ['Podfile.lock', { format: 'podfile-lock', category: 'manifest' }],
  ['Package.resolved', { format: 'swift-resolved', category: 'manifest' }],
  ['Package.swift', { format: 'swift-package', category: 'manifest' }],
  ['pubspec.yaml', { format: 'pubspec', category: 'manifest' }],
  ['pubspec.lock', { format: 'pub-lock', category: 'manifest' }],
  ['mix.lock', { format: 'mix-lock', category: 'manifest' }],
  ['mix.exs', { format: 'mix-exs', category: 'manifest' }],
  ['conan.lock', { format: 'conan-lock', category: 'manifest' }],
  ['conanfile.txt', { format: 'conanfile', category: 'manifest' }],
  ['conanfile.py', { format: 'conanfile-py', category: 'manifest' }],
  ['vcpkg.json', { format: 'vcpkg-manifest', category: 'manifest' }],
  ['renv.lock', { format: 'renv-lock', category: 'manifest' }],
  ['DESCRIPTION', { format: 'cran-description', category: 'manifest' }],
  ['stack.yaml.lock', { format: 'stack-lock', category: 'manifest' }],
  ['cabal.project.freeze', { format: 'cabal-freeze', category: 'manifest' }],
  ['environment.yml', { format: 'conda-env', category: 'manifest' }],
  ['environment.yaml', { format: 'conda-env', category: 'manifest' }],
  ['conda-lock.yml', { format: 'conda-lock', category: 'manifest' }],
  ['conda-lock.yaml', { format: 'conda-lock', category: 'manifest' }],
  ['luarocks.lock', { format: 'luarocks-lock', category: 'manifest' }],
  ['Directory.Packages.props', { format: 'nuget-central', category: 'support' }],
])

function isRequirementsFile(path: string): boolean {
  const name = basename(path)
  if (!name.toLowerCase().endsWith('.txt')) return false
  if (/^requirements.*\.txt$/i.test(name)) return true
  // `requirements/base.txt`, `requirements/prod.txt`, ... are common include
  // layouts; treat every text file under a `requirements` directory as one.
  const segments = path.split('/')
  for (let index = 0; index < segments.length - 1; index += 1) {
    const segment = segments[index] ?? ''
    if (/^(requirements|reqs)$/i.test(segment)) return true
  }
  return false
}

/**
 * Classify a path. Returns `null` for files we do not need to materialize.
 * Installed-tree candidates are returned with category `installed`; the scan
 * pipeline drops them when an authoritative lockfile for that ecosystem exists.
 */
export function detectCandidatePath(path: string): DetectedCandidate | null {
  if (path.length === 0) return null
  const name = basename(path)

  // Installed package trees: only specific, tiny metadata files are mined.
  const segments = path.split('/')
  if (segments.includes('node_modules')) {
    return name === 'package.json' ? { format: 'npm-installed', category: 'installed' } : null
  }
  if (name === 'METADATA' && segments.some((segment) => segment.endsWith('.dist-info'))) {
    return { format: 'pypi-dist-info', category: 'installed' }
  }
  if (name === 'PKG-INFO' && segments.some((segment) => segment.endsWith('.egg-info'))) {
    return { format: 'pypi-dist-info', category: 'installed' }
  }
  if (path.endsWith('vendor/composer/installed.json')) {
    return { format: 'composer-installed', category: 'installed' }
  }
  if (path.endsWith('vendor/modules.txt')) {
    return { format: 'go-vendor-modules', category: 'installed' }
  }

  const exact = EXACT_MANIFESTS.get(name)
  if (exact) {
    // Build scripts inside vendored dependencies are not project manifests.
    if (hasIgnoredSegment(path)) return null
    return exact
  }

  if (name === 'libs.versions.toml') {
    // Gradle version catalog: only the canonical `gradle/` location matters.
    if (hasIgnoredSegment(path)) return null
    return { format: 'gradle-catalog', category: 'support' }
  }

  for (const [suffix, format] of PROJECT_FILE_SUFFIXES) {
    if (name.endsWith(suffix)) {
      if (hasIgnoredSegment(path)) return null
      return { format, category: 'manifest' }
    }
  }

  if (isRequirementsFile(path)) {
    if (hasIgnoredSegment(path)) return null
    return { format: 'pypi-requirements', category: 'manifest' }
  }

  return null
}

/** True when the path itself is an archive extension we know about (weak hint). */
export function extensionSuggestsArchive(name: string): boolean {
  const lower = name.toLowerCase()
  return (
    lower.endsWith('.zip') ||
    lower.endsWith('.tar') ||
    lower.endsWith('.tar.gz') ||
    lower.endsWith('.tgz') ||
    lower.endsWith('.tar.bz2') ||
    lower.endsWith('.tbz') ||
    lower.endsWith('.tbz2') ||
    lower.endsWith('.tar.xz') ||
    lower.endsWith('.txz') ||
    lower.endsWith('.gz') ||
    lower.endsWith('.bz2') ||
    lower.endsWith('.xz') ||
    lower.endsWith('.zst') ||
    lower.endsWith('.7z') ||
    lower.endsWith('.rar')
  )
}
