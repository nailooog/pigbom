import { describe, expect, it } from 'vitest'
import { mkdtemp, mkdir, readFile, readdir, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import type { VulnDbMeta, VulnRecord, VulnShard } from '@/types/vuln'
// @ts-ignore -- plain Node ESM crawler modules (no type declarations)
import { buildDatabase } from '../../scripts/data/build.mjs'
// @ts-ignore
import { verifyDatabase } from '../../scripts/crawler/verify.mjs'
// @ts-ignore
import { bucketFor } from '../../scripts/crawler/lib/bucket.mjs'
// @ts-ignore
import { validateMeta, validateShard } from '../../scripts/crawler/lib/schema.mjs'

const silentLog = { debug() {}, info() {}, warn() {}, error() {} }

function makeRecord(id: string, ecosystem: string, name: string, fixedVersion: string): VulnRecord {
  return {
    id,
    aliases: [`CVE-2020-${id.length}111`],
    summary: `${id} affects ${name}`,
    severity: id.startsWith('GHSA-crit') ? 'critical' : 'high',
    affected: [
      {
        package: { ecosystem, name },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: fixedVersion }] }],
      },
    ],
    references: [{ type: 'ADVISORY', url: `https://example.test/${id}` }],
    sources: ['osv'],
  } as VulnRecord
}

async function makeFixture(): Promise<{ inputDir: string; outDir: string; records: VulnRecord[] }> {
  const root = await mkdtemp(path.join(tmpdir(), 'pigbom-build-'))
  const inputDir = path.join(root, 'crawl')
  const outDir = path.join(root, 'db')
  await mkdir(inputDir, { recursive: true })
  const records = [
    makeRecord('GHSA-1111-1111-1111', 'npm', 'lodash', '4.17.21'),
    makeRecord('GHSA-2222-2222-2222', 'npm', 'minimist', '1.2.6'),
    makeRecord('GHSA-crit-3333-3333', 'pypi', 'django', '3.2.6'),
    makeRecord('GHSA-4444-4444-4444', 'maven', 'org.apache.logging.log4j:log4j-core', '2.15.0'),
  ]
  await writeFile(path.join(inputDir, 'merged.ndjson'), records.map((record) => JSON.stringify(record)).join('\n'))
  await writeFile(
    path.join(inputDir, 'sources.json'),
    JSON.stringify({
      schemaVersion: 1,
      generatedAt: '2026-01-01T00:00:00.000Z',
      seed: false,
      sources: [
        {
          id: 'osv',
          name: 'OSV.dev',
          url: 'https://osv.dev',
          updatedAt: '2026-01-01T00:00:00.000Z',
          records: 4,
          license: 'CC0-1.0',
        },
      ],
    }),
  )
  return { inputDir, outDir, records }
}

const BUCKET_COUNTS = { npm: 4, pypi: 2, maven: 2 }

async function readShardFile(outDir: string, ecosystem: string, bucket: number): Promise<{ text: string; shard: VulnShard }> {
  const text = await readFile(path.join(outDir, ecosystem, `${bucket}.json`), 'utf8')
  return { text, shard: JSON.parse(text) as VulnShard }
}

describe('buildDatabase', () => {
  it('writes sharded data, meta.json and build.json', async () => {
    const { inputDir, outDir, records } = await makeFixture()
    const result = await buildDatabase({
      inputDir,
      outDir,
      generatedAt: '2026-01-01T00:00:00.000Z',
      bucketCounts: BUCKET_COUNTS,
      log: silentLog,
    })
    expect(result.summary.totalRecords).toBe(records.length)
    expect(result.summary.shardCount).toBe(4 + 2 + 2)
    expect(result.summary.nonEmptyShards).toBeGreaterThanOrEqual(3)

    const meta = JSON.parse(await readFile(path.join(outDir, 'meta.json'), 'utf8')) as VulnDbMeta
    expect(validateMeta(meta)).toEqual([])
    expect(meta.generatedAt).toBe('2026-01-01T00:00:00.000Z')
    expect(meta.schema).toBe(1)
    expect(meta.totalRecords).toBe(records.length)
    expect(meta.ecosystems.npm).toMatchObject({ buckets: 4, records: 2, packages: 2 })
    expect(meta.ecosystems.pypi).toMatchObject({ buckets: 2, records: 1, packages: 1 })
    expect(meta.sources[0]).toMatchObject({ id: 'osv', records: 4, name: 'OSV.dev' })
    expect(meta.minClientVersion).toBeDefined()

    const manifest = JSON.parse(await readFile(path.join(outDir, 'build.json'), 'utf8'))
    expect(manifest).toMatchObject({ schemaVersion: 1, seed: false, totalRecords: records.length })
    expect(manifest.checksum.algorithm).toBe('sha256')
    expect(manifest.checksum.value).toMatch(/^[0-9a-f]{64}$/)
    expect(manifest.bytes.total).toBeGreaterThan(0)

    // Every bucket file exists and strict-parses into VulnShard.
    for (const [ecosystem, info] of Object.entries(meta.ecosystems)) {
      const files = await readdir(path.join(outDir, ecosystem))
      expect(files.sort()).toEqual(
        Array.from({ length: (info as { buckets: number }).buckets }, (_, index) => `${index}.json`).sort(),
      )
      for (let bucket = 0; bucket < (info as { buckets: number }).buckets; bucket += 1) {
        const { shard } = await readShardFile(outDir, ecosystem, bucket)
        expect(validateShard(shard, { ecosystem, bucket })).toEqual([])
        for (const packageName of Object.keys(shard.packages)) {
          expect(bucketFor(ecosystem, packageName, (info as { buckets: number }).buckets)).toBe(bucket)
        }
      }
    }

    // The lodash advisory must land in the bucket the client computes.
    const lodashBucket = bucketFor('npm', 'lodash', 4)
    const { shard } = await readShardFile(outDir, 'npm', lodashBucket)
    expect(shard.packages.lodash!.map((record) => record.id)).toContain('GHSA-1111-1111-1111')
  })

  it('is deterministic for identical input and generatedAt', async () => {
    const { inputDir, outDir, records } = await makeFixture()
    const secondOut = `${outDir}-2`
    await buildDatabase({ inputDir, outDir, generatedAt: '2026-01-01T00:00:00.000Z', bucketCounts: BUCKET_COUNTS, log: silentLog })
    await buildDatabase({ inputDir, outDir: secondOut, generatedAt: '2026-01-01T00:00:00.000Z', bucketCounts: BUCKET_COUNTS, log: silentLog })
    expect(records.length).toBeGreaterThan(0)
    for (const file of ['meta.json', 'build.json']) {
      expect(await readFile(path.join(outDir, file), 'utf8')).toBe(await readFile(path.join(secondOut, file), 'utf8'))
    }
    for (const ecosystem of Object.keys(BUCKET_COUNTS)) {
      const files = await readdir(path.join(outDir, ecosystem))
      for (const file of files) {
        expect(await readFile(path.join(outDir, ecosystem, file), 'utf8')).toBe(
          await readFile(path.join(secondOut, ecosystem, file), 'utf8'),
        )
      }
    }
  })

  it('scopes advisory records to the package bucket and verifier catches mis-filed entries', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'pigbom-scope-'))
    const inputDir = path.join(root, 'crawl')
    const outDir = path.join(root, 'db')
    await mkdir(inputDir, { recursive: true })
    const shared: VulnRecord = {
      id: 'GHSA-shared-advisory',
      aliases: [],
      summary: 'affects two packages',
      severity: 'high',
      affected: [
        {
          package: { ecosystem: 'npm', name: 'lodash' },
          ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
        },
        {
          package: { ecosystem: 'npm', name: 'minimist' },
          ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.2.6' }] }],
        },
      ],
      references: [],
      sources: ['osv'],
    }
    await writeFile(path.join(inputDir, 'merged.ndjson'), `${JSON.stringify(shared)}\n`)
    await writeFile(
      path.join(inputDir, 'sources.json'),
      JSON.stringify({
        schemaVersion: 1,
        generatedAt: '2026-01-01T00:00:00.000Z',
        seed: false,
        sources: [
          { id: 'osv', name: 'OSV.dev', url: 'https://osv.dev', updatedAt: '2026-01-01T00:00:00.000Z', records: 1 },
        ],
      }),
    )
    await buildDatabase({
      inputDir,
      outDir,
      generatedAt: '2026-01-01T00:00:00.000Z',
      bucketCounts: { npm: 4 },
      log: silentLog,
    })
    // Each package bucket stores a copy scoped to that package only.
    for (const [name, expected] of [
      ['lodash', '4.17.21'],
      ['minimist', '1.2.6'],
    ] as Array<[string, string]>) {
      const bucket = bucketFor('npm', name, 4)
      const { shard } = await readShardFile(outDir, 'npm', bucket)
      const record = shard.packages[name]!.find((candidate) => candidate.id === 'GHSA-shared-advisory')!
      expect(record.affected).toHaveLength(1)
      expect(record.affected[0]!.ranges![0]!.events[1]).toEqual({ fixed: expected })
    }
    expect((await verifyDatabase({ dbDir: outDir, log: silentLog })).ok).toBe(true)

    // Mis-file the record: store the lodash entry under "minimist" and check the
    // verifier flags it (previously a blind spot).
    const lodashBucket = bucketFor('npm', 'lodash', 4)
    const minimistBucket = bucketFor('npm', 'minimist', 4)
    if (lodashBucket !== minimistBucket) {
      const lodashShard = await readShardFile(outDir, 'npm', lodashBucket)
      const minimistShard = await readShardFile(outDir, 'npm', minimistBucket)
      minimistShard.shard.packages.minimist = lodashShard.shard.packages.lodash!.map((record) => ({
        ...record,
        affected: record.affected.map((entry) => ({ ...entry, package: { ...entry.package, name: 'lodash' } })),
      }))
      delete lodashShard.shard.packages.lodash
      await writeFile(path.join(outDir, 'npm', `${lodashBucket}.json`), JSON.stringify(lodashShard.shard))
      await writeFile(path.join(outDir, 'npm', `${minimistBucket}.json`), JSON.stringify(minimistShard.shard))
      const broken = await verifyDatabase({ dbDir: outDir, log: silentLog })
      expect(broken.ok).toBe(false)
      expect(broken.errors.some((error: string) => error.includes('no affected entry normalizes to it'))).toBe(true)
    }
  })

  it('marks seed builds and rejects an empty crawl output', async () => {
    const { inputDir, outDir } = await makeFixture()
    const built = await buildDatabase({
      inputDir,
      outDir,
      generatedAt: '2026-01-01T00:00:00.000Z',
      bucketCounts: BUCKET_COUNTS,
      seed: true,
      log: silentLog,
    })
    expect(built.manifest.seed).toBe(true)

    const emptyRoot = await mkdtemp(path.join(tmpdir(), 'pigbom-build-empty-'))
    await writeFile(path.join(emptyRoot, 'merged.ndjson'), '')
    await expect(
      buildDatabase({ inputDir: emptyRoot, outDir: path.join(emptyRoot, 'db'), log: silentLog }),
    ).rejects.toThrow(/no merged records|no matchable records/)
  })

  it('passes verifyDatabase for the built database and fails when corrupted', async () => {
    const { inputDir, outDir } = await makeFixture()
    await buildDatabase({
      inputDir,
      outDir,
      generatedAt: '2026-01-01T00:00:00.000Z',
      bucketCounts: BUCKET_COUNTS,
      log: silentLog,
    })
    const verification = await verifyDatabase({ dbDir: outDir, log: silentLog })
    expect(verification.ok).toBe(true)
    expect(verification.errors).toEqual([])

    // Corrupt one shard by moving a package into the wrong bucket.
    const lodashBucket = bucketFor('npm', 'lodash', 4)
    const otherBucket = (lodashBucket + 1) % 4
    const source = await readShardFile(outDir, 'npm', lodashBucket)
    const target = await readShardFile(outDir, 'npm', otherBucket)
    target.shard.packages.lodash = source.shard.packages.lodash as VulnRecord[]
    delete source.shard.packages.lodash
    await writeFile(path.join(outDir, 'npm', `${lodashBucket}.json`), JSON.stringify(source.shard))
    await writeFile(path.join(outDir, 'npm', `${otherBucket}.json`), JSON.stringify(target.shard))
    const broken = await verifyDatabase({ dbDir: outDir, log: silentLog })
    expect(broken.ok).toBe(false)
    expect(broken.errors.some((error: string) => error.includes('belongs in bucket'))).toBe(true)
  })
})
