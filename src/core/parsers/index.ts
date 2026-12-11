/**
 * Parser registry: maps detected manifest format ids to pure parser functions.
 *
 * Every parser has the signature `(path, text) => ParsedManifest` and runs
 * without DOM/worker globals, which lets the same code execute in the parse
 * worker and in Node-based tests.
 */

import type { ParsedManifest } from '../internal-types'
import { parsePackageResolved, parsePackageSwift, parsePodfileLock } from './apple'
import { parseCargoLock, parseCargoToml } from './cargo'
import { parseComposerInstalled, parseComposerJson, parseComposerLock } from './composer'
import { parseCondaLock, parseCondaEnvironment } from './conda'
import { parseConanfilePy, parseConanfileTxt, parseConanLock } from './conan'
import { parseCranDescription, parseRenvLock } from './cran'
import { parseGemfile, parseGemfileLock } from './gem'
import { parseGoMod, parseGoSum, parseGoVendorModules } from './go'
import { parseCabalFreeze, parseStackLock } from './haskell'
import { parseMixExs, parseMixLock } from './hex'
import { parseLuarocksLock } from './luarocks'
import {
  parseGradleBuild,
  parseGradleCatalog,
  parseGradleLock,
  parsePom,
} from './maven'
import { parseInstalledNpmPackage, parseNpmPackageJson, parseNpmPackageLock } from './npm'
import {
  parseCentralPackageVersions,
  parseNugetLock,
  parsePackagesConfig,
  parseProjectFile,
} from './nuget'
import { parsePnpmLock } from './pnpm'
import { parsePubLock, parsePubspec } from './pub'
import {
  parseInstalledPythonMetadata,
  parsePipfile,
  parsePipfileLock,
  parsePoetryLock,
  parsePyproject,
  parseRequirements,
  parseSetupCfg,
  parseSetupPy,
  parseUvLock,
} from './pypi'
import { parseVcpkgManifest } from './vcpkg'
import { parseYarnLock } from './yarn'

export type ManifestParser = (path: string, text: string) => ParsedManifest

const PARSERS: Record<string, ManifestParser> = {
  // JavaScript / TypeScript
  'npm-package': parseNpmPackageJson,
  'npm-lock': parseNpmPackageLock,
  'npm-installed': parseInstalledNpmPackage,
  'yarn-lock': parseYarnLock,
  'pnpm-lock': parsePnpmLock,
  // Python
  'pypi-requirements': parseRequirements,
  'pypi-dist-info': parseInstalledPythonMetadata,
  pyproject: parsePyproject,
  'setup-cfg': parseSetupCfg,
  'setup-py': parseSetupPy,
  'poetry-lock': parsePoetryLock,
  'pipfile-lock': parsePipfileLock,
  pipfile: parsePipfile,
  'uv-lock': parseUvLock,
  // Go
  'go-mod': parseGoMod,
  'go-sum': parseGoSum,
  'go-vendor-modules': parseGoVendorModules,
  // Rust
  'cargo-lock': parseCargoLock,
  'cargo-toml': parseCargoToml,
  // JVM
  'maven-pom': parsePom,
  'gradle-lock': parseGradleLock,
  'gradle-build': parseGradleBuild,
  'gradle-catalog': parseGradleCatalog,
  // .NET
  'nuget-lock': parseNugetLock,
  'nuget-packages-config': parsePackagesConfig,
  'nuget-project': parseProjectFile,
  'nuget-central': parseCentralPackageVersions,
  // Ruby
  'gem-lock': parseGemfileLock,
  gemfile: parseGemfile,
  // PHP
  'composer-lock': parseComposerLock,
  'composer-json': parseComposerJson,
  'composer-installed': parseComposerInstalled,
  // Apple
  'podfile-lock': parsePodfileLock,
  'swift-resolved': parsePackageResolved,
  'swift-package': parsePackageSwift,
  // Dart
  'pub-lock': parsePubLock,
  pubspec: parsePubspec,
  // Elixir
  'mix-lock': parseMixLock,
  'mix-exs': parseMixExs,
  // C/C++
  'conan-lock': parseConanLock,
  conanfile: parseConanfileTxt,
  'conanfile-py': parseConanfilePy,
  'vcpkg-manifest': parseVcpkgManifest,
  // R
  'renv-lock': parseRenvLock,
  'cran-description': parseCranDescription,
  // Haskell
  'stack-lock': parseStackLock,
  'cabal-freeze': parseCabalFreeze,
  // Conda
  'conda-env': parseCondaEnvironment,
  'conda-lock': parseCondaLock,
  // Lua
  'luarocks-lock': parseLuarocksLock,
}

export function getManifestParser(format: string): ManifestParser | undefined {
  return PARSERS[format]
}

export function supportedManifestFormats(): string[] {
  return Object.keys(PARSERS).sort()
}
