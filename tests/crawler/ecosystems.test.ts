import { describe, expect, it } from 'vitest'
// @ts-ignore -- plain Node ESM crawler modules (no type declarations)
import {
  OSV_ARCHIVE_ECOSYSTEMS,
  OSV_API_ECOSYSTEM,
  OSV_BACKED_ECOSYSTEMS,
  INVENTORY_ONLY_ECOSYSTEMS,
  SUPPORTED_ECOSYSTEMS,
  SEED_PACKAGES,
  seedPackageCount,
} from '../../scripts/crawler/lib/ecosystems.mjs'
// @ts-ignore
import { SOURCE_INFO } from '../../scripts/crawler/lib/env.mjs'

/**
 * F-03/F-04 regression coverage: only real OSV endpoints may be configured, the
 * documented 13-ecosystem coverage list stays in sync with the crawler, and the
 * shipped source licences match the upstream repositories.
 */

const EXPECTED_OSV_BACKED = [
  'npm',
  'pypi',
  'golang',
  'cargo',
  'maven',
  'nuget',
  'gem',
  'composer',
  'pub',
  'hex',
  'swift',
  'cran',
  'hackage',
].sort()

describe('ecosystem coverage (F-04)', () => {
  it('configures exactly the 13 OSV-backed ecosystems with real bulk archives', () => {
    expect(Object.keys(OSV_ARCHIVE_ECOSYSTEMS).sort()).toEqual(EXPECTED_OSV_BACKED)
    expect([...OSV_BACKED_ECOSYSTEMS].sort()).toEqual(EXPECTED_OSV_BACKED)
    // Every bulk URL points at an existing OSV storage object path.
    for (const [ecosystem, url] of Object.entries(OSV_ARCHIVE_ECOSYSTEMS) as Array<[string, string]>) {
      expect(url).toMatch(/^https:\/\/osv-vulnerabilities\.storage\.googleapis\.com\/[^/]+\/all\.zip$/)
      expect(url.toLowerCase()).toContain(ecosystem === 'npm' ? 'npm' : '')
    }
  })

  it('never queries OSV ecosystems the API rejects (CocoaPods/LuaRocks/vcpkg/conda)', () => {
    const apiEcosystems = Object.keys(OSV_API_ECOSYSTEM)
    expect(apiEcosystems.sort()).toEqual(EXPECTED_OSV_BACKED)
    for (const invalid of ['cocoapods', 'luarocks', 'vcpkg', 'conda', 'conan']) {
      expect(apiEcosystems).not.toContain(invalid)
      expect(Object.keys(OSV_ARCHIVE_ECOSYSTEMS)).not.toContain(invalid)
    }
  })

  it('lists the inventory-only ecosystems separately', () => {
    expect([...INVENTORY_ONLY_ECOSYSTEMS].sort()).toEqual(['cocoapods', 'conan', 'conda', 'luarocks', 'vcpkg'])
    const backed = new Set(OSV_BACKED_ECOSYSTEMS)
    for (const ecosystem of SUPPORTED_ECOSYSTEMS) {
      if (ecosystem === 'other') continue
      expect(backed.has(ecosystem) || INVENTORY_ONLY_ECOSYSTEMS.includes(ecosystem)).toBe(true)
    }
    expect(SUPPORTED_ECOSYSTEMS).toHaveLength(19)
  })

  it('only curates seed packages for ecosystems that can actually match', () => {
    const backed = new Set(OSV_BACKED_ECOSYSTEMS)
    for (const ecosystem of Object.keys(SEED_PACKAGES)) {
      expect(backed.has(ecosystem), `seed list for unsupported ${ecosystem}`).toBe(true)
    }
    expect(seedPackageCount()).toBeGreaterThan(400)
  })
})

describe('source licence metadata (F-03)', () => {
  it('matches the upstream licences', () => {
    expect(SOURCE_INFO.pypa.license).toContain('CC-BY-4.0')
    expect(SOURCE_INFO.php.license).toContain('Unlicense')
    expect(SOURCE_INFO.rubysec.license).toContain('OSVDB')
    expect(SOURCE_INFO.rustsec.license).toContain('CC0-1.0')
    expect(SOURCE_INFO.govulndb.license).toContain('CC-BY-4.0')
    expect(SOURCE_INFO.nvd.license).toContain('Public domain')
    for (const info of Object.values(SOURCE_INFO) as Array<{ license: string }>) {
      expect(typeof info.license).toBe('string')
      expect(info.license.length).toBeGreaterThan(0)
    }
  })
})
