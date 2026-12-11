import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { BomComponent } from '@/types'
import type { Ecosystem } from '@/types/bom'
import type {
  Severity,
  VulnAffected,
  VulnDbMeta,
  VulnRange,
  VulnRecord,
  VulnShard,
} from '@/types/vuln'
import {
  bucketFor,
  loadVulnMeta,
  queryVulnerabilities,
  resolveDataUrl,
  WARN_DB_OFFLINE_CACHED,
  WARN_DB_TOO_NEW,
  WARN_DB_UNAVAILABLE,
  WARN_SHARDS_MISSING,
  WARN_SHARDS_UNAVAILABLE,
  CLIENT_VERSION,
} from '@/vuln'
import { __resetVulnCaches } from '@/vuln/cache'

const BASE = 'https://vuln.test/data/vuln/'

/* -------------------------------------------------------------------------- */
/* Fixtures                                                                   */
/* -------------------------------------------------------------------------- */

interface DatabaseOptions {
  failAll?: boolean
  failShardUrls?: string[]
  delayMs?: number
  malformedShardUrls?: string[]
}

function jsonResponse(data: unknown): Response {
  return new Response(JSON.stringify(data), { status: 200, headers: { 'content-type': 'application/json' } })
}

function shardUrl(ecosystem: string, bucket: number): string {
  return `${BASE}${ecosystem}/${bucket}.json`
}

function installDatabase(
  meta: VulnDbMeta,
  shards: VulnShard[],
  options: DatabaseOptions = {},
): { calls: string[]; maxConcurrent: () => number } {
  const calls: string[] = []
  let active = 0
  let maxConcurrent = 0
  const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : String(input)
    calls.push(url)
    active += 1
    maxConcurrent = Math.max(maxConcurrent, active)
    try {
      if (options.delayMs) await new Promise((resolve) => setTimeout(resolve, options.delayMs))
      if (options.failAll) throw new TypeError('network down')
      if (options.failShardUrls?.includes(url)) throw new TypeError('shard network error')
      if (url === `${BASE}meta.json`) return jsonResponse(meta)
      if (options.malformedShardUrls?.includes(url)) return new Response('{not-json', { status: 200 })
      const shard = shards.find((candidate) => url === shardUrl(candidate.ecosystem, candidate.bucket))
      if (shard) return jsonResponse(shard)
      return new Response('not found', { status: 404 })
    } finally {
      active -= 1
    }
  })
  vi.stubGlobal('fetch', fetchMock)
  return { calls, maxConcurrent: () => maxConcurrent }
}

function makeMeta(
  ecosystems: Partial<Record<Ecosystem, number>>,
  generatedAt = '2026-01-01T00:00:00.000Z',
): VulnDbMeta {
  const ecosystemMeta: VulnDbMeta['ecosystems'] = {}
  for (const [ecosystem, buckets] of Object.entries(ecosystems)) {
    ecosystemMeta[ecosystem as Ecosystem] = { buckets: buckets as number, records: 1, packages: 1 }
  }
  return {
    schema: 1,
    generatedAt,
    sources: [
      {
        id: 'osv',
        name: 'OSV.dev',
        url: 'https://osv.dev',
        updatedAt: generatedAt,
        records: 3,
        license: 'CC0-1.0',
      },
    ],
    ecosystems: ecosystemMeta,
    totalRecords: Object.keys(ecosystems).length,
    minClientVersion: '1.0.0',
  }
}

function makeAffected(
  ecosystem: Ecosystem,
  name: string,
  ranges: VulnRange[],
  extra: Partial<VulnAffected> = {},
): VulnAffected {
  return { package: { ecosystem, name }, ranges, ...extra }
}

function makeRecord(
  id: string,
  affected: VulnAffected[],
  options: {
    aliases?: string[]
    severity?: Severity
    cvss?: VulnRecord['cvss']
    withdrawn?: string
    summary?: string
    databaseSpecific?: Record<string, unknown>
  } = {},
): VulnRecord {
  return {
    id,
    aliases: options.aliases ?? [],
    ...(options.summary ? { summary: options.summary } : {}),
    severity: options.severity ?? 'high',
    ...(options.cvss ? { cvss: options.cvss } : {}),
    ...(options.withdrawn ? { withdrawn: options.withdrawn } : {}),
    affected,
    references: [{ type: 'ADVISORY', url: `https://example.test/${id}` }],
    sources: ['osv'],
    ...(options.databaseSpecific ? { database_specific: options.databaseSpecific } : {}),
  }
}

function makeShards(
  meta: VulnDbMeta,
  ecosystem: Ecosystem,
  entries: Array<{ name: string; records: VulnRecord[] }>,
): VulnShard[] {
  const buckets = meta.ecosystems[ecosystem]?.buckets ?? 1
  const byBucket = new Map<number, Record<string, VulnRecord[]>>()
  for (const { name, records } of entries) {
    const bucket = bucketFor(ecosystem, name, buckets)
    let packages = byBucket.get(bucket)
    if (!packages) {
      packages = {}
      byBucket.set(bucket, packages)
    }
    packages[name] = packages[name] ? [...(packages[name] as VulnRecord[]), ...records] : records
  }
  return [...byBucket.entries()].map(([bucket, packages]) => ({
    schema: 1,
    ecosystem,
    bucket,
    generatedAt: meta.generatedAt,
    packages,
  }))
}

function makeShard(meta: VulnDbMeta, ecosystem: Ecosystem, packages: Record<string, VulnRecord[]>): VulnShard {
  const entries = Object.entries(packages).map(([name, records]) => ({ name, records }))
  const shards = makeShards(meta, ecosystem, entries)
  if (shards.length !== 1) throw new Error(`test fixture packages for ${ecosystem} span multiple buckets`)
  return shards[0] as VulnShard
}

function makeComponent(overrides: Partial<BomComponent> = {}): BomComponent {
  return {
    ref: 'pkg:npm/lodash@4.17.15',
    purl: 'pkg:npm/lodash@4.17.15',
    type: 'npm',
    name: 'lodash',
    version: '4.17.15',
    scope: 'required',
    direct: true,
    dev: false,
    optional: false,
    licenses: [],
    source: { manifest: 'package-lock.json', resolvedBy: 'lockfile' },
    ...overrides,
  }
}

const lodashRange: VulnRange = { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }

function lodashFixture(): { meta: VulnDbMeta; shards: VulnShard[]; record: VulnRecord } {
  const meta = makeMeta({ npm: 8, maven: 4 })
  const record = makeRecord('GHSA-test-lodash', [
    makeAffected('npm', 'lodash', [lodashRange], { severity: 'HIGH' }),
  ])
  const mavenRecord = makeRecord('GHSA-test-spring', [
    makeAffected('maven', 'org.springframework:spring-core', [
      { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '5.2.20.RELEASE' }] },
    ], { severity: 'CRITICAL' }),
  ])
  const shards = [
    makeShard(meta, 'npm', { lodash: [record] }),
    makeShard(meta, 'maven', { 'org.springframework:spring-core': [mavenRecord] }),
  ]
  return { meta, shards, record }
}

beforeEach(() => {
  __resetVulnCaches()
})

afterEach(() => {
  vi.unstubAllGlobals()
  __resetVulnCaches()
})

/* -------------------------------------------------------------------------- */
/* URL + meta                                                                 */
/* -------------------------------------------------------------------------- */

describe('resolveDataUrl', () => {
  it('normalizes the base URL', () => {
    expect(resolveDataUrl('https://example.test/vuln')).toBe('https://example.test/vuln/')
    expect(resolveDataUrl('https://example.test/vuln/')).toBe('https://example.test/vuln/')
    expect(resolveDataUrl('/data/vuln')).toBe('/data/vuln/')
  })
})

describe('loadVulnMeta', () => {
  it('loads meta.json from the database', async () => {
    const { meta } = lodashFixture()
    installDatabase(meta, [])
    await expect(loadVulnMeta(BASE)).resolves.toMatchObject({ generatedAt: meta.generatedAt })
  })

  it('returns null when the database is not reachable and nothing is cached', async () => {
    installDatabase(makeMeta({ npm: 2 }), [], { failAll: true })
    await expect(loadVulnMeta(BASE)).resolves.toBeNull()
  })
})

/* -------------------------------------------------------------------------- */
/* Query behavior                                                             */
/* -------------------------------------------------------------------------- */

describe('queryVulnerabilities - short circuits', () => {
  it('does not touch the network when there are no components', async () => {
    const { calls } = installDatabase(makeMeta({ npm: 2 }), [])
    const result = await queryVulnerabilities([])
    expect(result.matches).toEqual([])
    expect(result.meta).toBeNull()
    expect(result.stats.requestedShards).toBe(0)
    expect(result.stats.fetchedShards).toBe(0)
    expect(calls).toHaveLength(0)
  })

  it('skips components without a resolved version or known ecosystem', async () => {
    const { calls } = installDatabase(makeMeta({ npm: 2 }), [])
    const result = await queryVulnerabilities([
      makeComponent({ version: '' }),
      makeComponent({ type: 'other', ref: 'ref-other' }),
      makeComponent({ type: 'mystery' as never, ref: 'ref-mystery' }),
    ])
    expect(result.matches).toEqual([])
    expect(result.stats.requestedShards).toBe(0)
    expect(calls).toHaveLength(0)
  })
})

describe('queryVulnerabilities - matching', () => {
  it('matches affected versions with the right fixed version and stats', async () => {
    const { meta, shards } = lodashFixture()
    installDatabase(meta, shards)
    const result = await queryVulnerabilities([makeComponent()], { dataUrl: BASE })
    expect(result.meta).toMatchObject({ generatedAt: meta.generatedAt })
    expect(result.warnings).toEqual([])
    expect(result.matches).toHaveLength(1)
    const match = result.matches[0]!
    expect(match).toMatchObject({
      ref: 'pkg:npm/lodash@4.17.15',
      componentName: 'lodash',
      componentVersion: '4.17.15',
      ecosystem: 'npm',
      direct: true,
      matchedVersion: '4.17.15',
      fixedVersion: '4.17.21',
      severity: 'high',
    })
    expect(match.vuln.id).toBe('GHSA-test-lodash')
    expect(result.stats).toMatchObject({
      requestedShards: 1,
      fetchedShards: 1,
      cacheHits: 0,
      matchedPackages: 1,
      matchedVulnerabilities: 1,
    })
    expect(result.stats.durationMs).toBeGreaterThanOrEqual(0)
  })

  it('matches fixed versions correctly (not vulnerable)', async () => {
    const { meta, shards } = lodashFixture()
    installDatabase(meta, shards)
    const result = await queryVulnerabilities([makeComponent({ version: '4.17.21' })], { dataUrl: BASE })
    expect(result.matches).toEqual([])
    expect(result.stats.matchedVulnerabilities).toBe(0)
  })

  it('matches multiple ecosystems and deduplicates by (ref, advisory id)', async () => {
    const { meta, shards } = lodashFixture()
    // A cross-ecosystem advisory: two affected entries for the same npm package
    // must still produce exactly one match for one BOM component.
    const crossRecord = makeRecord('GHSA-cross-ecosystem', [
      makeAffected('npm', 'lodash', [lodashRange]),
      makeAffected('npm', 'lodash', [{ type: 'SEMVER', events: [{ introduced: '3.0.0' }, { fixed: '4.17.21' }] }]),
    ])
    const npmShards = makeShards(meta, 'npm', [{ name: 'lodash', records: [crossRecord] }])
    const npmBucket = npmShards[0]!.bucket
    installDatabase(meta, [...npmShards, ...shards.filter((shard) => shard.ecosystem !== 'npm')])
    const result = await queryVulnerabilities(
      [
        makeComponent(),
        makeComponent({
          ref: 'pkg:maven/org.springframework/spring-core@5.2.0.RELEASE',
          purl: 'pkg:maven/org.springframework/spring-core@5.2.0.RELEASE',
          type: 'maven',
          namespace: 'org.springframework',
          name: 'spring-core',
          version: '5.2.0.RELEASE',
        }),
      ],
      { dataUrl: BASE },
    )
    expect(result.matches.filter((match) => match.vuln.id === 'GHSA-cross-ecosystem')).toHaveLength(1)
    expect(result.stats.requestedShards).toBe(2)
    expect(result.stats.matchedPackages).toBe(2)
    expect(result.matches.some((match) => match.vuln.id === 'GHSA-test-spring')).toBe(true)
    expect(result.matches[0]!.severity).toBe('critical')
    // Ensure the URL used matches the shard computed by the bucket function.
    expect(npmBucket).toBe(bucketFor('npm', 'lodash', 8))
  })

  it('ignores withdrawn advisories', async () => {
    const meta = makeMeta({ npm: 4 })
    const withdrawn = makeRecord('GHSA-withdrawn', [makeAffected('npm', 'lodash', [lodashRange])], {
      withdrawn: '2026-01-01T00:00:00.000Z',
    })
    const active = makeRecord('GHSA-active', [makeAffected('npm', 'lodash', [lodashRange])])
    installDatabase(meta, [makeShard(meta, 'npm', { lodash: [withdrawn, active] })])
    const result = await queryVulnerabilities([makeComponent()], { dataUrl: BASE })
    expect(result.matches.map((match) => match.vuln.id)).toEqual(['GHSA-active'])
  })

  it('matches explicit version lists and accepts GIT-only ranges as unmatched', async () => {
    const meta = makeMeta({ npm: 4 })
    const explicit = makeRecord('GHSA-explicit', [
      makeAffected('npm', 'lodash', [], { versions: ['4.17.15'] }),
    ])
    const gitOnly = makeRecord('GHSA-git', [
      makeAffected('npm', 'lodash', [{ type: 'GIT', events: [{ introduced: 'abc' }, { fixed: 'def' }] }]),
    ])
    installDatabase(meta, [makeShard(meta, 'npm', { lodash: [explicit, gitOnly] })])
    const result = await queryVulnerabilities([makeComponent()], { dataUrl: BASE })
    expect(result.matches.map((match) => match.vuln.id)).toEqual(['GHSA-explicit'])
  })

  it('normalizes severity from CVSS score and GHSA labels, and sorts severe-first', async () => {
    const meta = makeMeta({ npm: 4, pypi: 4 })
    const criticalByScore = makeRecord('GHSA-score', [makeAffected('npm', 'lodash', [lodashRange])], {
      severity: 'unknown',
      cvss: { score: 9.8, version: '3.1' },
    })
    const moderateLabel = makeRecord('GHSA-medium', [makeAffected('npm', 'lodash', [lodashRange])], {
      severity: 'unknown',
      databaseSpecific: { severity: 'MODERATE' },
    })
    const lowEcosystem: VulnRecord = {
      ...makeRecord('GHSA-low', [makeAffected('npm', 'lodash', [lodashRange])], { severity: 'unknown' }),
      affected: [makeAffected('npm', 'lodash', [lodashRange], { severity: 'LOW' })],
    }
    installDatabase(meta, [
      makeShard(meta, 'npm', { lodash: [moderateLabel, criticalByScore, lowEcosystem] }),
    ])
    const result = await queryVulnerabilities([makeComponent()], { dataUrl: BASE })
    expect(result.matches.map((match) => match.vuln.id)).toEqual(['GHSA-score', 'GHSA-medium', 'GHSA-low'])
    expect(result.matches.map((match) => match.severity)).toEqual(['critical', 'medium', 'low'])
  })

  it('reports a safe fixed version for overlapping ranges', async () => {
    const meta = makeMeta({ npm: 4 })
    const record = makeRecord('GHSA-overlap', [
      makeAffected('npm', 'lodash', [
        { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.10.0' }] },
        { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] },
      ]),
    ])
    installDatabase(meta, [makeShard(meta, 'npm', { lodash: [record] })])
    const result = await queryVulnerabilities([makeComponent()], { dataUrl: BASE })
    // 4.10.0 is a `fixed` event but the component is still affected by the
    // second range, so the safe remediation target is 4.17.21.
    expect(result.matches[0]!.fixedVersion).toBe('4.17.21')
  })

  it('sorts by severity then package name', async () => {
    const meta = makeMeta({ npm: 8 })
    const highA = makeRecord('GHSA-high-a', [makeAffected('npm', 'aaa', [lodashRange])], { severity: 'high' })
    const criticalB = makeRecord('GHSA-crit-b', [makeAffected('npm', 'bbb', [lodashRange])], { severity: 'critical' })
    const highC = makeRecord('GHSA-high-c', [makeAffected('npm', 'ccc', [lodashRange])], { severity: 'high' })
    installDatabase(meta, [
      ...makeShards(meta, 'npm', [
        { name: 'aaa', records: [highA] },
        { name: 'bbb', records: [criticalB] },
        { name: 'ccc', records: [highC] },
      ]),
    ])
    const result = await queryVulnerabilities(
      [
        makeComponent({ ref: 'pkg:npm/ccc@1.0.0', name: 'ccc', version: '1.0.0' }),
        makeComponent({ ref: 'pkg:npm/aaa@1.0.0', name: 'aaa', version: '1.0.0' }),
        makeComponent({ ref: 'pkg:npm/bbb@1.0.0', name: 'bbb', version: '1.0.0' }),
      ],
      { dataUrl: BASE, onPartial: () => {} },
    )
    expect(result.matches.map((match) => match.componentName)).toEqual(['bbb', 'aaa', 'ccc'])
  })

  it('ignores malformed records instead of crashing', async () => {
    const meta = makeMeta({ npm: 4 })
    const good = makeRecord('GHSA-good', [makeAffected('npm', 'lodash', [lodashRange])])
    const shard = makeShard(meta, 'npm', {
      lodash: [null as never, { id: 'broken' } as never, good],
    })
    installDatabase(meta, [shard])
    const result = await queryVulnerabilities([makeComponent()], { dataUrl: BASE })
    expect(result.matches).toHaveLength(1)
    expect(result.matches[0]!.vuln.id).toBe('GHSA-good')
  })
})

/* -------------------------------------------------------------------------- */
/* Caching, offline and failure handling                                      */
/* -------------------------------------------------------------------------- */

describe('queryVulnerabilities - caching & offline', () => {
  it('serves shards from the in-memory cache on repeat queries', async () => {
    const { meta, shards } = lodashFixture()
    const { calls } = installDatabase(meta, shards)
    const first = await queryVulnerabilities([makeComponent()], { dataUrl: BASE })
    expect(first.stats.fetchedShards).toBe(1)
    const callsAfterFirst = calls.length
    const second = await queryVulnerabilities([makeComponent()], { dataUrl: BASE })
    expect(second.matches).toHaveLength(1)
    expect(second.stats.fetchedShards).toBe(0)
    expect(second.stats.cacheHits).toBe(1)
    // Only meta.json is re-fetched; the shard comes from memory.
    expect(calls.length).toBe(callsAfterFirst + 1)
    expect(calls[calls.length - 1]).toBe(`${BASE}meta.json`)
  })

  it('falls back to cached data when the network goes away', async () => {
    const { meta, shards } = lodashFixture()
    installDatabase(meta, shards)
    await queryVulnerabilities([makeComponent()], { dataUrl: BASE })

    installDatabase(meta, shards, { failAll: true })
    const result = await queryVulnerabilities([makeComponent()], { dataUrl: BASE })
    expect(result.matches).toHaveLength(1)
    expect(result.warnings.some((warning) => warning.startsWith(WARN_DB_OFFLINE_CACHED))).toBe(true)
    expect(result.meta).not.toBeNull()
    expect(result.stats.fetchedShards).toBe(0)
    expect(result.stats.cacheHits).toBe(1)
  })

  it('returns an empty result with a retry-friendly warning when nothing is cached', async () => {
    installDatabase(makeMeta({ npm: 4 }), [], { failAll: true })
    const result = await queryVulnerabilities([makeComponent()], { dataUrl: BASE })
    expect(result.matches).toEqual([])
    expect(result.meta).toBeNull()
    expect(result.warnings.some((warning) => warning.startsWith(WARN_DB_UNAVAILABLE))).toBe(true)
    expect(result.stats.requestedShards).toBe(0)
  })

  it('warns about missing (404) shards and keeps partial results', async () => {
    const meta = makeMeta({ npm: 8, maven: 4 })
    const record = makeRecord('GHSA-test-lodash', [makeAffected('npm', 'lodash', [lodashRange])])
    // Only the npm shard exists; the maven shard 404s.
    installDatabase(meta, [makeShard(meta, 'npm', { lodash: [record] })])
    const result = await queryVulnerabilities(
      [
        makeComponent(),
        makeComponent({
          ref: 'pkg:maven/org.springframework/spring-core@5.2.0.RELEASE',
          type: 'maven',
          namespace: 'org.springframework',
          name: 'spring-core',
          version: '5.2.0.RELEASE',
        }),
      ],
      { dataUrl: BASE },
    )
    expect(result.matches).toHaveLength(1)
    expect(result.warnings.some((warning) => warning.startsWith(WARN_SHARDS_MISSING))).toBe(true)
    expect(result.stats.fetchedShards).toBe(1)
    expect(result.stats.requestedShards).toBe(2)
  })

  it('warns about failed shard downloads (network errors)', async () => {
    const { meta } = lodashFixture()
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input)
        if (url.endsWith('/meta.json')) return jsonResponse(meta)
        throw new TypeError('shard network error')
      }),
    )
    const result = await queryVulnerabilities([makeComponent()], { dataUrl: BASE })
    expect(result.matches).toEqual([])
    expect(result.warnings.some((warning) => warning.startsWith(WARN_SHARDS_UNAVAILABLE))).toBe(true)
    expect(result.stats.requestedShards).toBe(1)
  })

  it('ignores malformed shard JSON', async () => {
    const { meta, shards } = lodashFixture()
    installDatabase(meta, shards, { malformedShardUrls: [shardUrl('npm', bucketFor('npm', 'lodash', 8))] })
    const result = await queryVulnerabilities([makeComponent()], { dataUrl: BASE })
    expect(result.matches).toEqual([])
    expect(result.warnings.some((warning) => warning.startsWith(WARN_SHARDS_UNAVAILABLE))).toBe(true)
    // A malformed payload is a failed shard, not a successful fetch.
    expect(result.stats.fetchedShards).toBe(0)
  })

  it('refuses a database that requires a newer client (minClientVersion)', async () => {
    const meta = makeMeta({ npm: 4 })
    meta.minClientVersion = '99.0.0'
    installDatabase(meta, [])
    const result = await queryVulnerabilities([makeComponent()], { dataUrl: BASE })
    expect(result.matches).toEqual([])
    expect(result.meta).not.toBeNull()
    expect(result.stats.requestedShards).toBe(0)
    expect(result.warnings.some((warning) => warning.startsWith(WARN_DB_TOO_NEW))).toBe(true)
    await expect(loadVulnMeta(BASE)).resolves.toBeNull()

    const compatible = makeMeta({ npm: 4 })
    compatible.minClientVersion = CLIENT_VERSION
    installDatabase(compatible, [])
    await expect(loadVulnMeta(BASE)).resolves.not.toBeNull()
  })

  it('rejects shards whose generatedAt does not match meta.json', async () => {
    const { meta, shards } = lodashFixture()
    const stale = shards.map((shard) => ({ ...shard, generatedAt: '2020-01-01T00:00:00.000Z' }))
    installDatabase(meta, stale)
    const result = await queryVulnerabilities([makeComponent()], { dataUrl: BASE })
    expect(result.matches).toEqual([])
    expect(result.warnings.some((warning) => warning.startsWith(WARN_SHARDS_UNAVAILABLE))).toBe(true)
    expect(result.stats.fetchedShards).toBe(1)
  })

  it('refetches shards when the database generation changes', async () => {
    const first = lodashFixture()
    installDatabase(first.meta, first.shards)
    await queryVulnerabilities([makeComponent()], { dataUrl: BASE })

    const secondMeta = makeMeta({ npm: 8, maven: 4 }, '2026-02-02T00:00:00.000Z')
    const secondShard = makeShard(secondMeta, 'npm', {
      lodash: [makeRecord('GHSA-new-generation', [makeAffected('npm', 'lodash', [lodashRange])])],
    })
    installDatabase(secondMeta, [secondShard])
    const result = await queryVulnerabilities([makeComponent()], { dataUrl: BASE })
    expect(result.matches[0]!.vuln.id).toBe('GHSA-new-generation')
    expect(result.stats.fetchedShards).toBe(1)
    expect(result.stats.cacheHits).toBe(0)
  })
})

/* -------------------------------------------------------------------------- */
/* Progress / partial results / concurrency                                   */
/* -------------------------------------------------------------------------- */

describe('queryVulnerabilities - progress', () => {
  it('emits progress phases in order and partial results after each shard', async () => {
    const meta = makeMeta({ npm: 16, pypi: 16, maven: 8 })
    const packagesByEcosystem: Array<[Ecosystem, string[]]> = [
      ['npm', ['alpha', 'beta', 'gamma']],
      ['pypi', ['alpha-pkg', 'beta-pkg']],
      ['maven', ['org.test:alpha']],
    ]
    const records: VulnShard[] = []
    for (const [ecosystem, names] of packagesByEcosystem) {
      records.push(
        ...makeShards(
          meta,
          ecosystem,
          names.map((name) => ({
            name,
            records: [makeRecord(`GHSA-${ecosystem}-${name}`, [makeAffected(ecosystem, name, [lodashRange])])],
          })),
        ),
      )
    }
    installDatabase(meta, records)

    const components = packagesByEcosystem.flatMap(([ecosystem, names]) =>
      names.map((name) =>
        makeComponent({
          type: ecosystem,
          name,
          namespace: ecosystem === 'maven' ? 'org.test' : undefined,
          ref: `pkg:${ecosystem}/${name}@1.0.0`,
          purl: `pkg:${ecosystem}/${name}@1.0.0`,
          version: '1.0.0',
        } as Partial<BomComponent>),
      ),
    )
    const phases: string[] = []
    const partialCounts: number[] = []
    const result = await queryVulnerabilities(components, {
      dataUrl: BASE,
      concurrency: 2,
      onProgress: (progress) => phases.push(progress.phase),
      onPartial: (matches) => partialCounts.push(matches.length),
    })
    expect(phases[0]).toBe('loading-meta')
    expect(phases).toContain('fetching')
    expect(phases[phases.length - 1]).toBe('done')
    expect(partialCounts.length).toBe(result.stats.requestedShards)
    expect(partialCounts[partialCounts.length - 1]).toBe(result.matches.length)
    expect(result.stats.matchedVulnerabilities).toBe(6)
    expect(result.stats.matchedPackages).toBe(6)
  })

  it('respects the concurrency limit', async () => {
    const meta = makeMeta({ npm: 32 })
    const components: BomComponent[] = []
    const entries: Array<{ name: string; records: VulnRecord[] }> = []
    for (let index = 0; index < 10; index += 1) {
      const name = `pkg-${index}`
      components.push(
        makeComponent({ ref: `pkg:npm/${name}@1.0.0`, purl: `pkg:npm/${name}@1.0.0`, name, version: '1.0.0' }),
      )
      entries.push({
        name,
        records: [makeRecord(`GHSA-${name}`, [makeAffected('npm', name, [lodashRange])])],
      })
    }
    const shards = makeShards(meta, 'npm', entries)
    const { maxConcurrent } = installDatabase(meta, shards, { delayMs: 15 })
    await queryVulnerabilities(components, { dataUrl: BASE, concurrency: 2 })
    expect(maxConcurrent()).toBeLessThanOrEqual(2)
    expect(maxConcurrent()).toBeGreaterThan(1)
  })

  it('can be aborted', async () => {
    const { meta, shards } = lodashFixture()
    installDatabase(meta, shards, { delayMs: 40 })
    const controller = new AbortController()
    controller.abort()
    await expect(
      queryVulnerabilities([makeComponent()], { dataUrl: BASE, signal: controller.signal }),
    ).rejects.toMatchObject({ name: 'AbortError' })
  })
})
