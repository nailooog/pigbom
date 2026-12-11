/**
 * Repository paths, crawler constants and canonical feed metadata.
 */

import path from 'node:path'
import { fileURLToPath } from 'node:url'

/** Repository root (scripts/crawler/lib -> scripts/crawler -> scripts -> root). */
export const REPO_ROOT = path.resolve(fileURLToPath(new URL('../../../', import.meta.url)))

export const PUBLIC_DIR = path.join(REPO_ROOT, 'public')
export const DEFAULT_VULN_DATA_DIR = path.join(PUBLIC_DIR, 'data', 'vuln')
export const CRAWL_CACHE_DIR = path.join(REPO_ROOT, '.crawl-cache')
export const DEFAULT_CRAWL_OUTPUT_DIR = path.join(REPO_ROOT, '.crawl-output')

export const USER_AGENT = 'PigBOM-Crawler/1.1 (+https://github.com/nailooog/pigbom)'
export const SCHEMA_VERSION = 1
export const DB_MIN_CLIENT_VERSION = '1.0.0'

/** Recommended number of shard buckets per ecosystem. */
export const DEFAULT_BUCKET_COUNTS = {
  npm: 128,
  pypi: 64,
  golang: 64,
  maven: 64,
  cargo: 32,
  nuget: 32,
  gem: 16,
  composer: 16,
  pub: 8,
  hex: 8,
  swift: 8,
  cocoapods: 8,
  conan: 8,
  cran: 8,
  hackage: 8,
  luarocks: 8,
  vcpkg: 8,
  conda: 8,
  other: 4,
}

/** Canonical metadata for every ingestion feed (used in meta.json.sources). */
export const SOURCE_INFO = {
  osv: {
    id: 'osv',
    name: 'OSV.dev',
    url: 'https://osv.dev',
    license: 'Per-advisory: CC-BY-4.0 (GHSA) / CC-BY-4.0 (PyPA) / public domain (RustSec, RubySec); OSV.dev code Apache-2.0',
  },
  ghsa: {
    id: 'ghsa',
    name: 'GitHub Advisory Database',
    url: 'https://github.com/github/advisory-database',
    license: 'CC-BY-4.0',
  },
  nvd: {
    id: 'nvd',
    name: 'NVD CVE API 2.0',
    url: 'https://nvd.nist.gov/developers/vulnerabilities',
    license: 'Public domain (NIST)',
  },
  cve: {
    id: 'cve',
    name: 'CVE Program',
    url: 'https://www.cve.org',
    license: 'Public domain',
  },
  rustsec: {
    id: 'rustsec',
    name: 'RustSec Advisory Database',
    url: 'https://github.com/rustsec/advisory-db',
    license: 'CC0-1.0',
  },
  govulndb: {
    id: 'govulndb',
    name: 'Go Vulnerability Database',
    url: 'https://vuln.go.dev',
    license: 'CC-BY-4.0',
  },
  pypa: {
    id: 'pypa',
    name: 'PyPA Advisory Database',
    url: 'https://github.com/pypa/advisory-database',
    license: 'CC-BY-4.0 (https://github.com/pypa/advisory-database/blob/main/LICENSE)',
  },
  rubysec: {
    id: 'rubysec',
    name: 'RubySec Advisory Database',
    url: 'https://github.com/rubysec/ruby-advisory-db',
    license: 'Public domain dedication with an OSVDB carve-out (some advisories embed OSVDB-copyrighted data; see LICENSE.txt)',
  },
  php: {
    id: 'php',
    name: 'FriendsOfPHP Security Advisories',
    url: 'https://github.com/FriendsOfPHP/security-advisories',
    license: 'Unlicense (public domain dedication)',
  },
  npm: {
    id: 'npm',
    name: 'npm advisories',
    url: 'https://www.npmjs.com/advisories',
    license: 'CC-BY-4.0',
  },
  other: {
    id: 'other',
    name: 'Other sources',
    url: 'https://osv.dev',
    license: 'Varies per advisory',
  },
}

/** Stable merge/priority order for feeds (earlier wins when data conflicts). */
export const SOURCE_PRIORITY = ['osv', 'ghsa', 'rustsec', 'govulndb', 'pypa', 'rubysec', 'php', 'cve', 'nvd', 'npm', 'other']

/** Upper bounds that keep individual records and the total DB small. */
export const LIMITS = {
  maxDetailsLength: 800,
  maxSummaryLength: 300,
  maxReferences: 4,
  maxAliases: 10,
  maxCwes: 15,
  maxRangesPerPackage: 64,
  maxVersionsPerPackage: 200,
  maxRecordBytes: 6000,
  maxDatabaseBytes: 80 * 1024 * 1024,
  maxSeedDatabaseBytes: 8 * 1024 * 1024,
}
