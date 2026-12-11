import { describe, expect, it } from 'vitest'
import type { VulnDbMeta, VulnRecord, VulnShard } from '@/types/vuln'
import {
  normalizeRecord,
  normalizeEnrichmentRecord,
  mergeRecords,
  sanitizeText,
  recordEcosystems,
  isMatchableRecord,
  severityRank,
  SEVERITY_ORDER,
} from '../../scripts/crawler/lib/normalize.mjs'
import {
  rangesFromPatchedRequirements,
  rangesFromAffectedConstraints,
  parseConstraint,
  compareVersionLike,
} from '../../scripts/crawler/lib/requirements.mjs'
import { cvssV3Score, cvssV2Score, scoreFromVector, normalizeCvss } from '../../scripts/crawler/lib/cvss.mjs'
import { validateMeta, validateRecord, validateShard, validateBuildManifest } from '../../scripts/crawler/lib/schema.mjs'

const OSV_LODASH = {
  id: 'GHSA-29mw-wpgm-hmr9',
  summary: 'Regular Expression Denial of Service (ReDoS) in lodash',
  details: '<p>All versions of package <b>lodash</b> prior to 4.17.21 are vulnerable.</p>',
  aliases: ['CVE-2020-28500'],
  modified: '2025-09-29T21:12:31.102523Z',
  published: '2022-01-06T20:30:46Z',
  database_specific: { severity: 'MODERATE', cwe_ids: ['CWE-1333', 'CWE-400'], github_reviewed: true },
  severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L' }],
  affected: [
    {
      package: { name: 'lodash', ecosystem: 'npm', purl: 'pkg:npm/lodash' },
      ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
    },
  ],
  references: [
    { type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2020-28500' },
    { type: 'WEB', url: 'https://github.com/lodash/lodash/pull/5065' },
    { type: 'WEB', url: 'https://github.com/lodash/lodash/pull/5065' },
  ],
}

describe('sanitizeText', () => {
  it('strips HTML, decodes entities and caps length', () => {
    expect(sanitizeText('<p>Hello <b>world</b></p>')).toBe('Hello world')
    expect(sanitizeText('a &amp; b &lt;c&gt; &#65;')).toBe('a & b <c> A')
    expect(sanitizeText('line1<br/>line2')).toBe('line1\nline2')
    expect(sanitizeText('\u0000bad\u202econtrol\u200b')).toBe('badcontrol')
    expect(sanitizeText('x'.repeat(5000))!.length).toBeLessThanOrEqual(4000)
    expect(sanitizeText('   ')).toBeUndefined()
    expect(sanitizeText(null)).toBeUndefined()
  })
})

describe('normalizeRecord', () => {
  it('maps an OSV record into the frozen VulnRecord shape', () => {
    const record = normalizeRecord(OSV_LODASH, 'osv') as VulnRecord
    expect(record).not.toBeNull()
    expect(record.id).toBe('GHSA-29mw-wpgm-hmr9')
    expect(record.aliases).toEqual(['CVE-2020-28500'])
    expect(record.summary).toContain('Regular Expression Denial')
    expect(record.details).toBe('All versions of package lodash prior to 4.17.21 are vulnerable.')
    expect(record.severity).toBe('medium')
    expect(record.cwes).toEqual(['CWE-1333', 'CWE-400'])
    expect(record.published).toMatch(/^2022-01-06T/)
    expect(record.affected).toHaveLength(1)
    expect(record.affected[0]!).toMatchObject({
      package: { ecosystem: 'npm', name: 'lodash' },
      ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
    })
    expect(record.references).toHaveLength(2)
    expect(record.sources).toEqual(['osv'])
    expect(record.withdrawn).toBeUndefined()
    expect(validateRecord(record)).toEqual([])
  })

  it('drops withdrawn advisories', () => {
    expect(normalizeRecord({ ...OSV_LODASH, withdrawn: '2023-01-01T00:00:00Z' }, 'osv')).toBeNull()
  })

  it('drops unsupported ecosystems and GIT-only ranges', () => {
    const unsupported = {
      ...OSV_LODASH,
      affected: [{ package: { name: 'foo', ecosystem: 'Alpine' }, versions: ['1.0.0'] }],
    }
    expect(normalizeRecord(unsupported, 'osv')).toBeNull()
    const gitOnly = {
      ...OSV_LODASH,
      affected: [
        {
          package: { name: 'lodash', ecosystem: 'npm' },
          ranges: [{ type: 'GIT', events: [{ introduced: 'abc123' }, { fixed: 'def456' }] }],
        },
      ],
    }
    expect(normalizeRecord(gitOnly, 'osv')).toBeNull()
  })

  it('keeps explicit version lists and PR-normalizes package names', () => {
    const raw = {
      ...OSV_LODASH,
      id: 'PYSEC-2020-1',
      affected: [
        {
          package: { name: 'Django', ecosystem: 'PyPI' },
          versions: ['3.2.0', '3.2.1'],
        },
      ],
    }
    const record = normalizeRecord(raw, 'pypa') as VulnRecord
    expect(record.affected[0]!.package).toMatchObject({ ecosystem: 'pypi', name: 'Django' })
    expect(record.affected[0]!.versions).toEqual(['3.2.0', '3.2.1'])
    expect(record.sources).toEqual(['pypa'])
  })

  it('caps references and database_specific payloads', () => {
    const raw = {
      ...OSV_LODASH,
      references: Array.from({ length: 40 }, (_, index) => ({ type: 'WEB', url: `https://example.test/${index}` })),
      database_specific: { ...OSV_LODASH.database_specific, huge: 'x'.repeat(5000) },
    }
    const record = normalizeRecord(raw, 'osv') as VulnRecord
    expect(record.references.length).toBeLessThanOrEqual(15)
    expect(JSON.stringify(record.database_specific ?? {}).length).toBeLessThan(2000)
  })
})

describe('normalizeEnrichmentRecord (NVD)', () => {
  it('never carries affected entries', () => {
    const enrichment = normalizeEnrichmentRecord(
      {
        id: 'CVE-2021-44228',
        summary: 'Apache Log4j2 RCE',
        details: 'JNDI features do not protect against attacker controlled LDAP...',
        cvss: { score: 10, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', version: '3.1' },
        cwes: ['CWE-502'],
        references: [{ type: 'WEB', url: 'https://logging.apache.org/log4j/2.x/security.html' }],
        published: '2021-12-10T00:00:00.000',
        modified: '2021-12-14T00:00:00.000',
      },
      'nvd',
    ) as VulnRecord
    expect(enrichment.affected).toEqual([])
    expect((enrichment as unknown as { enrichment?: boolean }).enrichment).toBe(true)
    expect(enrichment.severity).toBe('critical')
    expect(enrichment.cvss?.score).toBe(10)
    expect(isMatchableRecord(enrichment)).toBe(false)
  })
})

describe('mergeRecords (alias-graph dedup)', () => {
  const osvRecord = normalizeRecord(OSV_LODASH, 'osv') as VulnRecord
  const rustsecRecord = normalizeRecord(
    {
      id: 'RUSTSEC-2020-0071',
      aliases: ['CVE-2020-26235', 'GHSA-wcg3-cvx6-7396'],
      summary: 'Segfault in time',
      details: 'time crate segfault',
      affected: [
        {
          package: { name: 'time', ecosystem: 'crates.io' },
          ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '0.2.23' }] }],
        },
      ],
      references: [{ type: 'ADVISORY', url: 'https://rustsec.org/advisories/RUSTSEC-2020-0071.html' }],
      published: '2020-11-18T00:00:00Z',
      severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' }],
    },
    'rustsec',
  ) as VulnRecord
  const nvdEnrichment = normalizeEnrichmentRecord(
    {
      id: 'CVE-2020-28500',
      summary: 'NVD description',
      cvss: { score: 9.1, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', version: '3.1' },
      cwes: ['CWE-1333'],
      references: [{ type: 'WEB', url: 'https://nvd.nist.gov/vuln/detail/CVE-2020-28500' }],
      published: '2021-02-15T11:15:00.000',
      modified: '2021-03-01T00:00:00.000',
    },
    'nvd',
  ) as VulnRecord

  it('merges duplicates across feeds into one canonical advisory', () => {
    const merged = mergeRecords([osvRecord, nvdEnrichment]) as VulnRecord[]
    expect(merged).toHaveLength(1)
    const record = merged[0]!
    // Package-aware GHSA id wins over the raw CVE.
    expect(record.id).toBe('GHSA-29mw-wpgm-hmr9')
    expect(record.aliases).toContain('CVE-2020-28500')
    expect(record.sources).toEqual(expect.arrayContaining(['osv', 'nvd']))
    // NVD evidence upgrades the severity.
    expect(record.severity).toBe('critical')
    expect(record.cvss?.score).toBe(9.1)
    // ... but OSV package data is preserved.
    expect(record.affected[0]!.package).toMatchObject({ ecosystem: 'npm', name: 'lodash' })
    expect(record.references.length).toBeGreaterThan(1)
  })

  it('merges alias-connected records and keeps both package ranges', () => {
    const merged = mergeRecords([osvRecord, rustsecRecord]) as VulnRecord[]
    const rustsecMerged = merged.find((record) => record.affected.some((entry) => entry.package.name === 'time'))
    expect(rustsecMerged).toBeDefined()
    const ecosystems = recordEcosystems(rustsecMerged!)
    expect(ecosystems).toContain('cargo')
  })

  it('drops enrichment-only groups (never invents package matches)', () => {
    const merged = mergeRecords([nvdEnrichment]) as VulnRecord[]
    expect(merged).toEqual([])
  })

  it('merges same-package affected entries instead of dropping branch ranges (F-01)', () => {
    const log4shell = normalizeRecord(
      {
        id: 'GHSA-jfh8-c2jp-5v3q',
        aliases: ['CVE-2021-44228'],
        affected: [
          {
            package: { ecosystem: 'Maven', name: 'org.apache.logging.log4j:log4j-core' },
            ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '2.0-beta9' }, { fixed: '2.3.1' }] }],
          },
          {
            package: { ecosystem: 'Maven', name: 'org.apache.logging.log4j:log4j-core' },
            ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '2.4' }, { fixed: '2.12.2' }] }],
          },
          {
            package: { ecosystem: 'Maven', name: 'org.apache.logging.log4j:log4j-core' },
            ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '2.13.0' }, { fixed: '2.15.0' }] }],
          },
        ],
      },
      'osv',
    ) as VulnRecord
    expect(log4shell.affected).toHaveLength(1)
    const entry = log4shell.affected[0]!
    expect(entry.package).toMatchObject({ ecosystem: 'maven', name: 'org.apache.logging.log4j:log4j-core' })
    expect(entry.ranges).toHaveLength(3)
    expect(entry.ranges!.map((range) => range.events)).toEqual(
      expect.arrayContaining([
        [{ introduced: '2.0-beta9' }, { fixed: '2.3.1' }],
        [{ introduced: '2.4' }, { fixed: '2.12.2' }],
        [{ introduced: '2.13.0' }, { fixed: '2.15.0' }],
      ]),
    )
  })

  it('survives every affected[] entry of multi-package OSV advisories', () => {
    const raw = {
      id: 'GHSA-56pc-6jqp-xqj8',
      affected: [
        {
          package: { ecosystem: 'npm', name: 'electron' },
          ranges: [{ type: 'SEMVER', events: [{ introduced: '8.0.0-beta.0' }, { fixed: '8.5.2' }] }],
        },
        {
          package: { ecosystem: 'npm', name: 'electron' },
          ranges: [{ type: 'SEMVER', events: [{ introduced: '9.0.0-beta.0' }, { fixed: '9.3.1' }] }],
        },
        {
          package: { ecosystem: 'npm', name: 'electron' },
          ranges: [{ type: 'SEMVER', events: [{ introduced: '10.0.0-beta.0' }, { fixed: '10.1.2' }] }],
        },
        {
          package: { ecosystem: 'npm', name: 'electron' },
          ranges: [{ type: 'SEMVER', events: [{ introduced: '11.0.0-beta.0' }, { fixed: '11.0.0-beta.6' }] }],
        },
        {
          package: { ecosystem: 'npm', name: 'some-other-package' },
          ranges: [{ type: 'SEMVER', events: [{ introduced: '1.0.0' }, { fixed: '1.1.0' }] }],
        },
      ],
    }
    const record = normalizeRecord(raw, 'osv') as VulnRecord
    expect(record.affected).toHaveLength(2)
    const electron = record.affected.find((entry) => entry.package.name === 'electron')!
    expect(electron.ranges).toHaveLength(4)
    // No branch range from the original document may be lost.
    expect(JSON.stringify(electron.ranges)).toContain('8.5.2')
    expect(JSON.stringify(electron.ranges)).toContain('9.3.1')
    expect(JSON.stringify(electron.ranges)).toContain('10.1.2')
    expect(JSON.stringify(electron.ranges)).toContain('11.0.0-beta.6')
  })

  it('deduplicates exactly identical ranges and keeps package entries separate', () => {
    const range = { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.0.0' }] }
    const record = normalizeRecord(
      {
        id: 'GHSA-merge-test',
        affected: [
          { package: { ecosystem: 'npm', name: 'lodash' }, ranges: [range] },
          { package: { ecosystem: 'npm', name: 'lodash' }, ranges: [range] },
          { package: { ecosystem: 'npm', name: 'lodash' }, ranges: [range] },
        ],
      },
      'osv',
    ) as VulnRecord
    expect(record.affected).toHaveLength(1)
    expect(record.affected[0]!.ranges).toHaveLength(1)
  })

  it('keeps OSV ranges authoritative and never widens them with broader native-feed ranges (F11)', () => {
    const osv = normalizeRecord(
      {
        id: 'GHSA-qv4q-mr5r-qprj',
        aliases: ['CVE-2022-23476'],
        affected: [
          {
            package: { ecosystem: 'RubyGems', name: 'nokogiri' },
            ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1.13.8' }, { fixed: '1.13.10' }] }],
          },
        ],
        references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-qv4q-mr5r-qprj' }],
      },
      'osv',
    ) as VulnRecord
    const rubysec = normalizeRecord(
      {
        id: 'GHSA-qv4q-mr5r-qprj',
        aliases: ['CVE-2022-23476'],
        affected: [
          {
            package: { ecosystem: 'RubyGems', name: 'nokogiri' },
            ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.13.10' }] }],
          },
        ],
        references: [{ type: 'WEB', url: 'https://github.com/sparklemotion/nokogiri/security' }],
      },
      'rubysec',
    ) as VulnRecord
    const merged = mergeRecords([osv, rubysec]) as VulnRecord[]
    expect(merged).toHaveLength(1)
    const record = merged[0]!
    // OSV's narrow range survives; RubySec's broad 0->1.13.10 range is dropped.
    expect(record.affected[0]!.ranges).toEqual([
      { type: 'ECOSYSTEM', events: [{ introduced: '1.13.8' }, { fixed: '1.13.10' }] },
    ])
    // Provenance is not lost: both feeds/sources, aliases and references remain.
    expect(record.sources).toEqual(expect.arrayContaining(['osv', 'rubysec']))
    expect(record.aliases).toContain('CVE-2022-23476')
    expect(record.references.map((reference) => reference.url)).toEqual(
      expect.arrayContaining(['https://github.com/sparklemotion/nokogiri/security']),
    )
  })

  it('falls back to native-feed ranges when OSV carries no ranges (RubySec-only advisory)', () => {
    const rubysecOnly = normalizeRecord(
      {
        id: 'GHSA-g9g8-vgvw-g3vf',
        affected: [
          {
            package: { ecosystem: 'RubyGems', name: 'nokogiri' },
            ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.19.4' }] }],
          },
        ],
      },
      'rubysec',
    ) as VulnRecord
    const merged = mergeRecords([rubysecOnly]) as VulnRecord[]
    expect(merged).toHaveLength(1)
    expect(merged[0]!.sources).toEqual(['rubysec'])
    expect(merged[0]!.affected[0]!.ranges).toEqual([
      { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.19.4' }] },
    ])
  })

  it('uses native-feed ranges only when they are the sole range source (cargo)', () => {
    const osv = normalizeRecord(
      {
        id: 'RUSTSEC-2020-0071',
        aliases: ['CVE-2020-26235'],
        affected: [
          {
            package: { ecosystem: 'crates.io', name: 'time' },
            ranges: [{ type: 'SEMVER', events: [{ introduced: '0.1.0' }, { fixed: '0.2.23' }] }],
          },
        ],
      },
      'osv',
    ) as VulnRecord
    const rustsecOnly = normalizeRecord(
      {
        id: 'RUSTSEC-2021-0001',
        affected: [
          {
            package: { ecosystem: 'crates.io', name: 'smallvec' },
            ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.6.1' }] }],
          },
        ],
      },
      'rustsec',
    ) as VulnRecord
    const merged = mergeRecords([osv, rustsecOnly]) as VulnRecord[]
    const time = merged.find((record) => record.affected.some((entry) => entry.package.name === 'time'))!
    // OSV introduced-aware range wins over a hypothetical broad RustSec range.
    expect(time.affected[0]!.ranges).toEqual([
      { type: 'SEMVER', events: [{ introduced: '0.1.0' }, { fixed: '0.2.23' }] },
    ])
    const smallvec = merged.find((record) => record.affected.some((entry) => entry.package.name === 'smallvec'))!
    expect(smallvec.sources).toEqual(['rustsec'])
    expect(smallvec.affected[0]!.ranges).toEqual([
      { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.6.1' }] },
    ])
  })

  it('sorts canonical records by id deterministically', () => {
    const merged = mergeRecords([rustsecRecord, osvRecord]) as VulnRecord[]
    const ids = merged.map((record) => record.id)
    expect(ids).toEqual([...ids].sort())
  })

  it('caps record size', () => {
    const huge = normalizeRecord(
      {
        id: 'GHSA-huge-test',
        summary: 's'.repeat(1000),
        details: 'd'.repeat(100_000),
        affected: [
          {
            package: { name: 'lodash', ecosystem: 'npm' },
            ranges: [
              {
                type: 'SEMVER',
                events: Array.from({ length: 100 }, (_, index) => ({ introduced: `1.0.${index}` })),
              },
            ],
          },
        ],
      },
      'osv',
    ) as VulnRecord
    expect(Buffer.byteLength(JSON.stringify(huge))).toBeLessThanOrEqual(10_000)
    expect(huge.details!.length).toBeLessThan(4001)
  })
})

describe('requirement conversion', () => {
  it('parses comparators', () => {
    expect(parseConstraint('>= 0.2.23')).toMatchObject({ lower: { op: '>=', version: '0.2.23' } })
    expect(parseConstraint('>=2.0,<2.0.5')).toMatchObject({
      lower: { version: '2.0' },
      upper: { op: '<', version: '2.0.5' },
    })
    expect(parseConstraint('<1.5.7')).toMatchObject({ upper: { op: '<', version: '1.5.7' } })
    expect(parseConstraint('dev-master')).toBeNull()
  })

  it('turns RustSec patched requirements into affected ranges', () => {
    expect(rangesFromPatchedRequirements(['>= 0.2.23'], 'SEMVER')).toEqual([
      { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '0.2.23' }] },
    ])
    expect(rangesFromPatchedRequirements(['>= 1.0.0, < 1.5.0'], 'SEMVER')[0].events[1]).toEqual({ fixed: '1.0.0' })
    expect(rangesFromPatchedRequirements(['> 1.2.3'], 'SEMVER')[0].events[1]).toEqual({ last_affected: '1.2.3' })
  })

  it('turns affected constraints (FriendsOfPHP) into ranges', () => {
    expect(rangesFromAffectedConstraints(['<1.5.7'], 'ECOSYSTEM')).toEqual([
      { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.5.7' }] },
    ])
    expect(rangesFromAffectedConstraints(['>=2.0,<2.0.5'], 'ECOSYSTEM')).toEqual([
      { type: 'ECOSYSTEM', events: [{ introduced: '2.0' }, { fixed: '2.0.5' }] },
    ])
    expect(rangesFromAffectedConstraints(['<=1.2.3'], 'ECOSYSTEM')[0].events[1]).toEqual({ last_affected: '1.2.3' })
  })

  it('keeps the strongest bound of composite constraints (F-02)', () => {
    // RubySec: "~> 2.2.6, >= 2.2.6.3" means the fix landed in 2.2.6.3, not 2.2.6.
    const ruby = rangesFromPatchedRequirements(['~> 2.2.6, >= 2.2.6.3'], 'ECOSYSTEM')
    // Branch-scoped: affected 2.2.6 .. 2.2.6.2 (the branch below the fix).
    expect(ruby).toEqual([{ type: 'ECOSYSTEM', events: [{ introduced: '2.2.6' }, { fixed: '2.2.6.3' }] }])
    const rack = rangesFromPatchedRequirements(
      ['~> 2.0.9, >= 2.0.9.1', '~> 2.1.4, >= 2.1.4.1', '>= 2.2.3.1'],
      'ECOSYSTEM',
    )
    // "~> A, >= B" scopes the affected window to the A release branch; a plain
    // ">= B" entry covers everything below B.
    expect(rack).toEqual([
      { type: 'ECOSYSTEM', events: [{ introduced: '2.0.9' }, { fixed: '2.0.9.1' }] },
      { type: 'ECOSYSTEM', events: [{ introduced: '2.1.4' }, { fixed: '2.1.4.1' }] },
      { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.2.3.1' }] },
    ])
    // Affected constraints: strongest lower + strongest upper bound.
    expect(rangesFromAffectedConstraints(['>=1.0, <2.0, <1.8'], 'ECOSYSTEM')).toEqual([
      { type: 'ECOSYSTEM', events: [{ introduced: '1.0' }, { fixed: '1.8' }] },
    ])
    expect(parseConstraint('~> 2.2.6, >= 2.2.6.3')).toMatchObject({ lower: { version: '2.2.6.3' } })
    expect(compareVersionLike('2.2.6', '2.2.6.3')).toBeLessThan(0)
    expect(compareVersionLike('2.0.9.1', '2.0.9')).toBeGreaterThan(0)
  })
})

describe('CVSS scoring', () => {
  it('computes CVSS v3.1 base scores', () => {
    // Log4Shell: 10.0
    expect(cvssV3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H')).toBe(10)
    // lodash ReDoS: 6.5 (AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L)
    expect(cvssV3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L')).toBe(5.3)
    expect(cvssV3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N')).toBe(6.1)
    expect(cvssV3Score('garbage')).toBeNull()
  })

  it('computes CVSS v2 base scores and normalizes vectors', () => {
    expect(cvssV2Score('AV:N/AC:L/Au:N/C:C/I:C/A:C')).toBe(10)
    expect(scoreFromVector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toMatchObject({ score: 9.8 })
    expect(normalizeCvss('CVSS:4.0/AV:N')).toMatchObject({ vector: 'CVSS:4.0/AV:N' })
  })
})

describe('schema validation', () => {
  function makeValidRecord(): VulnRecord {
    return {
      id: 'GHSA-1234-5678-90ab',
      aliases: ['CVE-2020-1234'],
      summary: 'test',
      severity: 'high',
      affected: [
        {
          package: { ecosystem: 'npm', name: 'lodash' },
          ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
        },
      ],
      references: [],
      sources: ['osv'],
    }
  }

  it('accepts valid documents', () => {
    const record = makeValidRecord()
    const shard: VulnShard = {
      schema: 1,
      ecosystem: 'npm',
      bucket: 3,
      generatedAt: '2026-01-01T00:00:00.000Z',
      packages: { lodash: [record] },
    }
    const meta: VulnDbMeta = {
      schema: 1,
      generatedAt: '2026-01-01T00:00:00.000Z',
      sources: [
        {
          id: 'osv',
          name: 'OSV.dev',
          url: 'https://osv.dev',
          updatedAt: '2026-01-01T00:00:00.000Z',
          records: 1,
          license: 'CC0-1.0',
        },
      ],
      ecosystems: { npm: { buckets: 8, records: 1, packages: 1 } },
      totalRecords: 1,
      minClientVersion: '1.0.0',
    }
    expect(validateRecord(record)).toEqual([])
    expect(validateShard(shard, { ecosystem: 'npm', bucket: 3 })).toEqual([])
    expect(validateMeta(meta)).toEqual([])
    expect(
      validateBuildManifest({
        schemaVersion: 1,
        generatedAt: '2026-01-01T00:00:00.000Z',
        seed: false,
        totalRecords: 1,
        shardCount: 8,
        ecosystems: {},
      }),
    ).toEqual([])
  })

  it('rejects invalid documents', () => {
    const record = makeValidRecord()
    expect(validateRecord({ ...record, severity: 'catastrophic' }).length).toBeGreaterThan(0)
    expect(validateRecord({ ...record, affected: [] }).length).toBeGreaterThan(0)
    expect(
      validateRecord({
        ...record,
        affected: [{ package: { ecosystem: 'npm', name: 'x' }, ranges: [{ type: 'GIT', events: [] }] }],
      }).length,
    ).toBeGreaterThan(0)
    expect(validateMeta({ schema: 2 }).length).toBeGreaterThan(0)
    const shard: VulnShard = {
      schema: 1,
      ecosystem: 'npm',
      bucket: 1,
      generatedAt: '2026-01-01T00:00:00.000Z',
      packages: { Lodash: [record] },
    }
    expect(validateShard(shard, { ecosystem: 'npm', bucket: 2 }).length).toBeGreaterThan(0)
  })

  it('defines a stable severity order', () => {
    expect(SEVERITY_ORDER).toEqual(['critical', 'high', 'medium', 'low', 'info', 'unknown'])
    expect(severityRank('critical')).toBe(0)
    expect(severityRank('unknown')).toBe(5)
  })
})
