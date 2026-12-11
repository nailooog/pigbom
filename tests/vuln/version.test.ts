import { describe, expect, it } from 'vitest'
import {
  compareVersions,
  compareVersionsForRangeType,
  versionAffected,
  versionInAffected,
  versionInRange,
  versionsEqual,
  collectFixCandidates,
  nearestSafeFix,
  compareSemverVersions,
  comparePep440Versions,
  compareMavenVersions,
  compareGemVersions,
  compareNuGetVersions,
  compareComposerVersions,
  compareGenericVersions,
} from '@/core/version'
import type { VulnAffected, VulnRange } from '@/types/vuln'

function expectOrdered(less: string, greater: string): void {
  expect(compareVersions('npm', less, greater), `${less} < ${greater}`).toBeLessThan(0)
  expect(compareVersions('npm', greater, less), `${greater} > ${less}`).toBeGreaterThan(0)
}

function expectEqual(a: string, b: string): void {
  expect(compareVersions('npm', a, b), `${a} == ${b}`).toBe(0)
}

describe('semver comparator (npm, cargo, golang, swift, pub, hex)', () => {
  it('orders release versions', () => {
    expect(compareSemverVersions('1.0.0', '1.0.1')).toBeLessThan(0)
    expect(compareSemverVersions('1.9.0', '1.10.0')).toBeLessThan(0)
    expect(compareSemverVersions('2.0.0', '10.0.0')).toBeLessThan(0)
    expect(compareSemverVersions('1.0.0', 'v1.0.0')).toBe(0)
    expect(compareSemverVersions('1.0.0+build.1', '1.0.0+build.2')).toBe(0)
    expect(compareSemverVersions('1.2', '1.2.0')).toBe(0)
    expect(compareSemverVersions('1.2.3', '1.2')).toBeGreaterThan(0)
  })

  it('orders prereleases per SemVer 2.0.0 precedence', () => {
    const ordered = [
      '1.0.0-alpha',
      '1.0.0-alpha.1',
      '1.0.0-alpha.beta',
      '1.0.0-beta',
      '1.0.0-beta.2',
      '1.0.0-beta.11',
      '1.0.0-rc.1',
      '1.0.0',
    ]
    for (let i = 0; i < ordered.length - 1; i += 1) {
      expect(compareSemverVersions(ordered[i] as string, ordered[i + 1] as string)).toBeLessThan(0)
    }
    expect(compareSemverVersions('1.0.0-rc.1', '1.0.0-rc.2')).toBeLessThan(0)
    expect(compareSemverVersions('1.0.0-1', '1.0.0-alpha')).toBeLessThan(0) // numeric < alphanumeric
    expect(compareSemverVersions('1.0.0-alpha', '1.0.0-alpha.1')).toBeLessThan(0)
  })

  it('handles Go pseudo-versions (v0.0.0-<timestamp>-<hash>)', () => {
    const older = 'v0.0.0-20210101000000-aaaaaaaaaaaa'
    const newer = 'v0.0.0-20210226172049-e18ecbb05110'
    expect(compareSemverVersions(older, newer)).toBeLessThan(0)
    // Pre-release pseudo versions sort before the first real release.
    expect(compareSemverVersions(newer, 'v0.1.0')).toBeLessThan(0)
    expect(compareSemverVersions('v1.2.3-0.20200101000000-abcdef123456', 'v1.2.3')).toBeLessThan(0)
    expect(compareSemverVersions('v2.0.0+incompatible', 'v2.0.0')).toBe(0)
    // Full dispatch through compareVersions for the golang ecosystem.
    expect(compareVersions('golang', older, newer)).toBeLessThan(0)
  })

  it('never throws on odd input', () => {
    expect(() => compareSemverVersions('not-a-version', '1.0.0')).not.toThrow()
    expect(() => compareSemverVersions('', '')).not.toThrow()
    expect(compareSemverVersions('1.0.0', '1.0.0')).toBe(0)
    expect(typeof compareSemverVersions('snapshot', 'nightly')).toBe('number')
  })
})

describe('PEP 440 comparator (pypi)', () => {
  it('orders the canonical PEP 440 ladder', () => {
    const ordered = [
      '1.0.dev1',
      '1.0a1',
      '1.0b1',
      '1.0rc1',
      '1.0',
      '1.0.post1.dev1',
      '1.0.post1',
      '1.0.1',
    ]
    for (let i = 0; i < ordered.length - 1; i += 1) {
      expect(comparePep440Versions(ordered[i] as string, ordered[i + 1] as string), `${ordered[i]} < ${ordered[i + 1]}`).toBeLessThan(0)
    }
  })

  it('handles epochs, post/dev spellings, local versions and separators', () => {
    expect(comparePep440Versions('1!0.1', '2.0')).toBeGreaterThan(0)
    expect(comparePep440Versions('1.0.0-1', '1.0.0.post1')).toBe(0)
    expect(comparePep440Versions('1.0.0a1', '1.0.0alpha1')).toBe(0)
    expect(comparePep440Versions('1.0.0rc1', '1.0.0c1')).toBe(0)
    expect(comparePep440Versions('1.0', '1.0.0')).toBe(0)
    // Local version labels are ignored for range matching.
    expect(comparePep440Versions('1.0+ubuntu.1', '1.0')).toBe(0)
    expect(comparePep440Versions('1.0.dev0', '1.0a0.dev0')).toBeLessThan(0)
    expect(comparePep440Versions('v1.2.3', '1.2.3')).toBe(0)
    expect(comparePep440Versions('2022.1.1', '2022.10.0')).toBeLessThan(0)
  })

  it('never throws on legacy pypi versions', () => {
    expect(() => comparePep440Versions('1.0-whatever', '2.0')).not.toThrow()
    expect(() => comparePep440Versions('', '1.0')).not.toThrow()
    expect(comparePep440Versions('1.0.0', '1.0.0')).toBe(0)
  })
})

describe('Maven comparator', () => {
  it('orders qualifiers per the Maven version order specification', () => {
    const ordered = [
      '1.0-alpha-1',
      '1.0-alpha-2',
      '1.0-alpha-15',
      '1.0-beta-1',
      '1.0-milestone-1',
      '1.0-rc-1',
      '1.0-SNAPSHOT',
      '1.0',
      '1.0-sp',
      '1.0-sp1',
      '1.0.1',
    ]
    for (let i = 0; i < ordered.length - 1; i += 1) {
      expect(compareMavenVersions(ordered[i] as string, ordered[i + 1] as string), `${ordered[i]} < ${ordered[i + 1]}`).toBeLessThan(0)
    }
  })

  it('handles epochs, aliases, shorthands and separators', () => {
    expect(compareMavenVersions('1:0.1', '2.0')).toBeGreaterThan(0)
    expect(compareMavenVersions('1.0a1', '1.0-alpha-1')).toBe(0)
    expect(compareMavenVersions('1.0.0.RELEASE', '1.0')).toBe(0)
    expect(compareMavenVersions('1.0-cr1', '1.0-rc1')).toBe(0)
    expect(compareMavenVersions('1.0.0', '1.0')).toBe(0)
    expect(compareMavenVersions('1.0-1', '1.0.1')).toBeLessThan(0)
    expect(compareMavenVersions('2.0', '10.0')).toBeLessThan(0)
    expect(compareMavenVersions('1.0-SNAPSHOT', '1.0-RC1')).toBeGreaterThan(0) // snapshot > rc
    expect(compareMavenVersions('1.0.0.Final', '1.0.0')).toBe(0)
    expect(compareMavenVersions('1.0-unknownqualifier', '1.0-sp')).toBeGreaterThan(0)
  })

  it('never throws', () => {
    expect(() => compareMavenVersions('', '')).not.toThrow()
    expect(() => compareMavenVersions('...', '-')).not.toThrow()
    expect(compareMavenVersions('1.0', '1.0')).toBe(0)
  })
})

describe('RubyGems / CocoaPods comparator', () => {
  it('orders prereleases before releases', () => {
    expect(compareGemVersions('1.0.0.pre', '1.0.0')).toBeLessThan(0)
    expect(compareGemVersions('1.0.0.rc1', '1.0.0')).toBeLessThan(0)
    expect(compareGemVersions('1.0.0.beta', '1.0.0')).toBeLessThan(0)
    expect(compareGemVersions('1.0.0.beta.2', '1.0.0.beta.10')).toBeLessThan(0)
    expect(compareGemVersions('1.0.0.a', '1.0.0.b')).toBeLessThan(0)
  })

  it('treats trailing zero segments as equal and compares numerically', () => {
    expect(compareGemVersions('1.0', '1.0.0')).toBe(0)
    expect(compareGemVersions('1.0.0.1', '1.0.0')).toBeGreaterThan(0)
    expect(compareGemVersions('2.0', '1.9.9')).toBeGreaterThan(0)
    expect(compareGemVersions('1.10.0', '1.9.0')).toBeGreaterThan(0)
    expect(compareGemVersions('', '')).toBe(0)
  })

  it('is used for both gem and cocoapods', () => {
    expect(compareVersions('gem', '1.0.0.pre', '1.0.0')).toBeLessThan(0)
    expect(compareVersions('cocoapods', '1.0.0.pre', '1.0.0')).toBeLessThan(0)
  })
})

describe('NuGet comparator', () => {
  it('orders SemVer2 prereleases', () => {
    const ordered = [
      '1.0.0-alpha',
      '1.0.0-alpha.1',
      '1.0.0-alpha.beta',
      '1.0.0-beta',
      '1.0.0-beta.2',
      '1.0.0-beta.11',
      '1.0.0-rc.1',
      '1.0.0',
    ]
    for (let i = 0; i < ordered.length - 1; i += 1) {
      expect(compareNuGetVersions(ordered[i] as string, ordered[i + 1] as string)).toBeLessThan(0)
    }
  })

  it('handles 4-part versions, case and build metadata', () => {
    expect(compareNuGetVersions('1.0.0.0', '1.0.0')).toBe(0)
    expect(compareNuGetVersions('1.0.0.1', '1.0.0')).toBeGreaterThan(0)
    expect(compareNuGetVersions('1.0.0-ALPHA', '1.0.0-alpha')).toBe(0)
    expect(compareNuGetVersions('1.0.0+metadata', '1.0.0')).toBe(0)
    expect(compareNuGetVersions('13.0.3', '12.0.3')).toBeGreaterThan(0)
  })
})

describe('Composer comparator', () => {
  it('orders stabilites and 4-part versions', () => {
    const ordered = [
      'dev-master',
      '1.0.0-alpha1',
      '1.0.0-beta1',
      '1.0.0-RC1',
      '1.0.0',
      '1.0.0-p1',
      '1.0.1',
    ]
    for (let i = 0; i < ordered.length - 1; i += 1) {
      expect(compareComposerVersions(ordered[i] as string, ordered[i + 1] as string), `${ordered[i]} < ${ordered[i + 1]}`).toBeLessThan(0)
    }
    expect(compareComposerVersions('1.0.0.0', '1.0.0')).toBe(0)
    expect(compareComposerVersions('7.4.0', '7.10.0')).toBeLessThan(0)
  })
})

describe('generic fallback comparator', () => {
  it('sorts prerelease-ish suffixes before the release', () => {
    expect(compareGenericVersions('1.0.0-rc1', '1.0.0')).toBeLessThan(0)
    expect(compareGenericVersions('1.0.0', '1.0.0.1')).toBeLessThan(0)
    expect(compareGenericVersions('1.0.0', '1.0.0.0')).toBe(0)
    expect(compareGenericVersions('1.0.0-beta2', '1.0.0-beta10')).toBeLessThan(0)
    expect(() => compareGenericVersions(undefined as unknown as string, null as unknown as string)).not.toThrow()
  })
})

describe('ecosystem dispatch', () => {
  it('routes pypi to PEP 440 and npm to semver', () => {
    // "1.0.0.post1" > "1.0.0" for PEP 440 but the generic/semver reading of the
    // same strings would treat "post1" as a prerelease.
    expect(compareVersions('pypi', '1.0.0', '1.0.0.post1')).toBeLessThan(0)
    expect(compareVersions('npm', '1.0.0-rc.1', '1.0.0')).toBeLessThan(0)
    expect(compareVersions('maven', '1.0-SNAPSHOT', '1.0')).toBeLessThan(0)
    expect(compareVersions('nuget', '1.0.0-alpha', '1.0.0')).toBeLessThan(0)
    expect(compareVersions('gem', '1.0.0.pre', '1.0.0')).toBeLessThan(0)
    expect(compareVersions('composer', '1.0.0-RC1', '1.0.0')).toBeLessThan(0)
    expect(compareVersions('cran', '1.2-3', '1.2.4')).toBeLessThan(0)
    expect(compareVersions('hackage', '1.4.7.0', '1.4.10.0')).toBeLessThan(0)
    expect(compareVersions('luarocks', '1.0-1', '1.0-2')).toBeLessThan(0)
    expect(compareVersions('vcpkg', '2024.01.01', '2024.02.01')).toBeLessThan(0)
    expect(compareVersions('conan', '1.2.3', '1.2.10')).toBeLessThan(0)
    expect(compareVersions('other', '1.0.0-rc1', '1.0.0')).toBeLessThan(0)
  })

  it('unknown ecosystems and bad values fall back instead of throwing', () => {
    expect(compareVersions('made-up-ecosystem', '1.0.0', '1.0.0')).toBe(0)
    expect(compareVersions(undefined, '2.0', '10.0')).toBeLessThan(0)
    expect(versionsEqual('npm', '1.0.0', '1.0.0')).toBe(true)
    expect(compareVersionsForRangeType('SEMVER', 'pypi', '1.0.0-rc.1', '1.0.0')).toBeLessThan(0)
    expect(compareVersionsForRangeType('ECOSYSTEM', 'pypi', '1.0.0.post1', '1.0.0')).toBeGreaterThan(0)
  })
})

describe('OSV range evaluation', () => {
  const npmRange: VulnRange = { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }

  it('matches introduced/fixed ranges and reports the fix', () => {
    const affected = versionInRange('npm', '4.17.15', npmRange)
    expect(affected.affected).toBe(true)
    expect(affected.fixedVersion).toBe('4.17.21')
    expect(versionInRange('npm', '4.17.21', npmRange).affected).toBe(false)
    expect(versionInRange('npm', '4.17.0', npmRange).affected).toBe(true)
  })

  it('supports multiple ranges in one advisory', () => {
    const range: VulnRange = {
      type: 'SEMVER',
      events: [
        { introduced: '1.0.0' },
        { fixed: '1.5.0' },
        { introduced: '2.0.0' },
        { fixed: '2.1.0' },
      ],
    }
    expect(versionInRange('npm', '1.2.0', range)).toEqual({ affected: true, fixedVersion: '1.5.0' })
    expect(versionInRange('npm', '1.6.0', range).affected).toBe(false)
    expect(versionInRange('npm', '2.0.5', range)).toEqual({ affected: true, fixedVersion: '2.1.0' })
    expect(versionInRange('npm', '2.1.0', range).affected).toBe(false)
  })

  it('supports last_affected (inclusive, no fix)', () => {
    const range: VulnRange = { type: 'SEMVER', events: [{ introduced: '0' }, { last_affected: '1.2.3' }] }
    const result = versionInRange('npm', '1.2.3', range)
    expect(result.affected).toBe(true)
    expect(result.fixedVersion).toBeUndefined()
    expect(versionInRange('npm', '1.2.4', range).affected).toBe(false)
  })

  it('evaluates ECOSYSTEM ranges with the ecosystem comparator', () => {
    const mavenRange: VulnRange = { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.15.0' }] }
    expect(versionInRange('maven', '2.14.1', mavenRange).affected).toBe(true)
    expect(versionInRange('maven', '2.15.0', mavenRange).affected).toBe(false)
    expect(versionInRange('maven', '2.0-SNAPSHOT', mavenRange).affected).toBe(true)

    const pypiRange: VulnRange = { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.0.0' }] }
    expect(versionInRange('pypi', '1.9.9', pypiRange).affected).toBe(true)
    expect(versionInRange('pypi', '2.0.0rc1', pypiRange).affected).toBe(true)
    expect(versionInRange('pypi', '2.0.0', pypiRange).affected).toBe(false)

    const gemRange: VulnRange = { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.2.3' }] }
    expect(versionInRange('gem', '2.2.2', gemRange).affected).toBe(true)
    expect(versionInRange('gem', '2.2.3', gemRange).affected).toBe(false)
  })

  it('supports explicit version lists (exact equality only)', () => {
    const affected: VulnAffected = {
      package: { ecosystem: 'npm', name: 'left-pad' },
      versions: ['1.2.3', '1.2.5'],
    }
    expect(versionInAffected('npm', '1.2.3', affected).affected).toBe(true)
    expect(versionInAffected('npm', '1.2.4', affected).affected).toBe(false)
    expect(versionInAffected('npm', '1.2.30', affected).affected).toBe(false)
    // Exact string equality works even for unparseable versions.
    const odd: VulnAffected = { package: { ecosystem: 'npm', name: 'x' }, versions: ['not-semver'] }
    expect(versionInAffected('npm', 'not-semver', odd).affected).toBe(true)
  })

  it('ignores GIT ranges (not matchable offline)', () => {
    const gitRange: VulnRange = { type: 'GIT', events: [{ introduced: 'abc123' }, { fixed: 'def456' }] }
    expect(versionInRange('npm', '1.0.0', gitRange)).toEqual({ affected: false, reason: 'git-range' })
  })

  it('is total on malformed input', () => {
    expect(versionInRange('npm', '', npmRange).affected).toBe(false)
    expect(versionInRange('npm', '1.0.0', null).affected).toBe(false)
    expect(versionInRange('npm', '1.0.0', { type: 'SEMVER', events: [] }).affected).toBe(false)
    expect(versionInRange('npm', '1.0.0', { type: 'SEMVER', events: [null as never, { introduced: '0' }] }).affected).toBe(true)
    expect(() => versionInRange('npm', 'weird-version', npmRange)).not.toThrow()
    expect(() => versionAffected('pypi', 'garbage', undefined)).not.toThrow()
  })

  it('versionAffected accepts a range or an affected entry', () => {
    expect(versionAffected('npm', '4.17.15', npmRange)).toEqual({ affected: true, fixedVersion: '4.17.21' })
    const entry: VulnAffected = {
      package: { ecosystem: 'pypi', name: 'django' },
      ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '3.2.0' }, { fixed: '3.2.6' }] }],
    }
    expect(versionAffected('pypi', '3.2.3', entry)).toEqual({ affected: true, fixedVersion: '3.2.6' })
    expect(versionAffected('pypi', '3.2.6', entry).affected).toBe(false)
  })

  it('picks the nearest fix that is not itself affected by overlapping ranges', () => {
    const entries: VulnAffected[] = [
      {
        package: { ecosystem: 'cargo', name: 'time' },
        ranges: [
          { type: 'SEMVER', events: [{ introduced: '0.1.0' }, { fixed: '0.2.23' }] },
          { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '0.2.0' }] },
        ],
      },
    ]
    // 0.2.0 is the next fixed event but is still inside the other range
    // (introduced 0.1.0 -> fixed 0.2.23), so it is not a safe upgrade target.
    expect(collectFixCandidates('cargo', '0.1.44', entries)).toEqual(['0.2.0', '0.2.23'])
    expect(nearestSafeFix('cargo', '0.1.44', entries)).toBe('0.2.23')
    // A plain single range still reports its first fix.
    expect(
      nearestSafeFix('npm', '4.17.15', [
        { package: { ecosystem: 'npm', name: 'lodash' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }] },
      ]),
    ).toBe('4.17.21')
    // R-01 regression: a broad range plus an unrelated newer branch range.  The
    // union-safe nearest fix (7.15.2) must be reported, not the next major (8.0.1).
    const mixed: VulnAffected[] = [
      {
        package: { ecosystem: 'composer', name: 'guzzlehttp/guzzle' },
        ranges: [
          { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '7.15.2' }] },
          { type: 'ECOSYSTEM', events: [{ introduced: '8.0.0' }, { fixed: '8.0.1' }] },
        ],
      },
    ]
    expect(nearestSafeFix('composer', '7.4.0', mixed)).toBe('7.15.2')

    // A candidate reported as the fix must never be affected by another range of
    // the same advisory (docker GHSA-v2cv style false-safe).
    const overlappingFixEvents: VulnAffected[] = [
      {
        package: { ecosystem: 'golang', name: 'github.com/docker/docker' },
        ranges: [
          { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '19.03.1' }] },
          { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '20.10.0' }] },
        ],
      },
    ]
    expect(nearestSafeFix('golang', '19.03.0', overlappingFixEvents)).toBe('20.10.0')

    // Branch-scoped ranges are evaluated together with all other ranges.
    const rackLike: VulnAffected[] = [
      {
        package: { ecosystem: 'gem', name: 'rack' },
        ranges: [
          { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.0.9.1' }] },
          { type: 'ECOSYSTEM', events: [{ introduced: '2.1' }, { fixed: '2.1.4.1' }] },
          { type: 'ECOSYSTEM', events: [{ introduced: '2.2' }, { fixed: '2.2.3.1' }] },
        ],
      },
    ]
    expect(nearestSafeFix('gem', '2.2.2', rackLike)).toBe('2.2.3.1')

    // No fixed events (open range) -> no remediation target rather than a bogus one.
    expect(
      nearestSafeFix('npm', '1.0.0', [
        { package: { ecosystem: 'npm', name: 'x' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] },
      ]),
    ).toBeUndefined()
  })

  it('matches Go pseudo-version ranges', () => {
    const range: VulnRange = {
      type: 'ECOSYSTEM',
      events: [{ introduced: '0' }, { fixed: 'v0.0.0-20210226172049-e18ecbb05110' }],
    }
    const vulnerable = versionInRange('golang', 'v0.0.0-20210101000000-aaaaaaaaaaaa', range)
    expect(vulnerable.affected).toBe(true)
    expect(vulnerable.fixedVersion).toBe('v0.0.0-20210226172049-e18ecbb05110')
    expect(versionInRange('golang', 'v0.0.0-20210226172049-e18ecbb05110', range).affected).toBe(false)
  })
})
