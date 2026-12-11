/**
 * Per-ecosystem version comparison and OSV range evaluation.
 *
 * This module is deliberately dependency-free and total (never throws) because
 * it runs on attacker-controlled advisory data in the browser.
 *
 * Supported orderings:
 *
 * | ecosystem                         | ordering                                                    |
 * | --------------------------------- | ----------------------------------------------------------- |
 * | npm, cargo, golang, swift, pub, hex | Semantic Versioning 2.0 (Go pseudo-versions are prereleases) |
 * | pypi                              | PEP 440                                                     |
 * | maven                             | Maven ComparableVersion (epochs, qualifiers)                |
 * | gem, cocoapods                    | RubyGems Gem::Version                                       |
 * | nuget                             | NuGetVersion (4 part, SemVer2 prereleases)                  |
 * | composer                          | Composer semver + stability suffixes                        |
 * | conan                             | semver-ish, lenient                                         |
 * | cran, hackage                     | dotted numeric                                              |
 * | luarocks                          | upstream version + rockspec revision                        |
 * | vcpkg, conda, other               | natural / best effort                                       |
 */

export { compareVersions, versionsEqual, compareVersionsForRangeType, comparatorFor, minVersion } from './compare'
export type { VersionComparator } from './compare'
export { versionInRange, versionInAffected, versionAffected, collectFixCandidates, nearestSafeFix } from './ranges'
export type { VersionAffectedResult } from './ranges'

export { parseSemver, compareSemverVersions, compareParsedSemver, semverEqual, parseGoPseudoVersion } from './semver'
export type { ParsedSemver } from './semver'
export { parsePep440, comparePep440Versions } from './pep440'
export type { ParsedPep440 } from './pep440'
export { parseMavenVersion, compareMavenVersions, compareParsedMaven } from './maven'
export type { ParsedMavenVersion } from './maven'
export { gemSegments, canonicalGemSegments, compareGemVersions } from './gem'
export { parseNuGet, compareNuGetVersions, compareParsedNuGet } from './nuget'
export type { ParsedNuGet } from './nuget'
export { parseComposer, compareComposerVersions } from './composer'
export { compareDottedNumericVersions, parseDottedNumeric } from './numeric'
export {
  compareConanVersions,
  compareLuarocksVersions,
  compareVcpkgVersions,
  compareCondaVersions,
  compareLooseVersions,
} from './loose'
export { compareGenericVersions, tokenizeGeneric } from './generic'
