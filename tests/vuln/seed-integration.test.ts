import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { readFile, stat } from 'node:fs/promises'
import path from 'node:path'
import type { BomComponent } from '@/types'
import type { Ecosystem } from '@/types/bom'
import type { VulnDbMeta } from '@/types/vuln'
import {
  bucketFor,
  compareVersions,
  queryVulnerabilities,
  WARN_DB_OFFLINE_CACHED,
  DEFAULT_CONCURRENCY,
} from '@/vuln'
import { versionInAffected } from '@/core/version'
import { __resetVulnCaches } from '@/vuln/cache'
import type { VulnAffected } from '@/types/vuln'

/**
 * Integration test against the **real, committed seed database** in
 * `public/data/vuln/`: loads the actual shards from disk (via a mocked fetch),
 * matches the `public/samples/demo-project.zip` component list and asserts real
 * advisory matches across all ecosystems.
 */

const SEED_DIR = path.join(process.cwd(), 'public', 'data', 'vuln')
const BASE = 'https://seed.local/data/vuln/'

/** Components of the demo project (same versions as the generated lockfiles). */
const DEMO_COMPONENTS: Array<{ ecosystem: Ecosystem; name: string; version: string }> = [
  { ecosystem: 'npm', name: 'lodash', version: '4.17.15' },
  { ecosystem: 'npm', name: 'axios', version: '0.21.0' },
  { ecosystem: 'npm', name: 'express', version: '4.17.1' },
  { ecosystem: 'npm', name: 'minimist', version: '1.2.0' },
  { ecosystem: 'npm', name: 'ws', version: '7.4.0' },
  { ecosystem: 'npm', name: 'ejs', version: '3.1.5' },
  { ecosystem: 'npm', name: 'jsonwebtoken', version: '8.5.1' },
  { ecosystem: 'npm', name: 'moment', version: '2.29.1' },
  { ecosystem: 'pypi', name: 'Django', version: '3.2.0' },
  { ecosystem: 'pypi', name: 'requests', version: '2.25.0' },
  { ecosystem: 'pypi', name: 'PyYAML', version: '5.3' },
  { ecosystem: 'pypi', name: 'Pillow', version: '8.1.1' },
  { ecosystem: 'pypi', name: 'Jinja2', version: '2.11.2' },
  { ecosystem: 'pypi', name: 'urllib3', version: '1.26.2' },
  { ecosystem: 'pypi', name: 'cryptography', version: '3.3.1' },
  { ecosystem: 'golang', name: 'github.com/gin-gonic/gin', version: 'v1.6.3' },
  { ecosystem: 'golang', name: 'github.com/gorilla/websocket', version: 'v1.4.2' },
  { ecosystem: 'golang', name: 'golang.org/x/net', version: 'v0.0.0-20210226172049-e18ecbb05110' },
  { ecosystem: 'cargo', name: 'hyper', version: '0.13.0' },
  { ecosystem: 'cargo', name: 'time', version: '0.1.44' },
  { ecosystem: 'cargo', name: 'bytes', version: '0.5.6' },
  { ecosystem: 'cargo', name: 'tokio', version: '0.2.25' },
  { ecosystem: 'cargo', name: 'libc', version: '0.2.97' },
  { ecosystem: 'maven', name: 'org.apache.logging.log4j:log4j-core', version: '2.14.1' },
  { ecosystem: 'maven', name: 'com.fasterxml.jackson.core:jackson-databind', version: '2.9.10' },
  { ecosystem: 'maven', name: 'org.apache.commons:commons-text', version: '1.9' },
  { ecosystem: 'maven', name: 'org.springframework:spring-core', version: '5.2.0.RELEASE' },
  { ecosystem: 'gem', name: 'rails', version: '6.0.3' },
  { ecosystem: 'gem', name: 'actionpack', version: '6.0.3' },
  { ecosystem: 'gem', name: 'actionview', version: '6.0.3' },
  { ecosystem: 'gem', name: 'activesupport', version: '6.0.3' },
  { ecosystem: 'gem', name: 'rack', version: '2.2.2' },
  { ecosystem: 'gem', name: 'nokogiri', version: '1.10.10' },
  { ecosystem: 'gem', name: 'concurrent-ruby', version: '1.1.7' },
  { ecosystem: 'composer', name: 'guzzlehttp/guzzle', version: '7.4.0' },
  { ecosystem: 'composer', name: 'guzzlehttp/promises', version: '1.5.0' },
  { ecosystem: 'composer', name: 'symfony/http-foundation', version: '5.3.0' },
  { ecosystem: 'composer', name: 'phpunit/phpunit', version: '9.5.0' },
  { ecosystem: 'nuget', name: 'Newtonsoft.Json', version: '12.0.3' },
  { ecosystem: 'nuget', name: 'System.Text.Json', version: '8.0.0' },
]

function purlFor(ecosystem: Ecosystem, name: string, version: string): string {
  if (ecosystem === 'maven') {
    const [group, artifact] = name.split(':')
    return `pkg:maven/${group}/${artifact}@${version}`
  }
  return `pkg:${ecosystem}/${name}@${version}`
}

function makeComponent(ecosystem: Ecosystem, name: string, version: string): BomComponent {
  const [namespace, bareName] =
    ecosystem === 'maven'
      ? name.split(':')
      : name.includes('/') && ecosystem !== 'npm'
        ? [name.slice(0, name.lastIndexOf('/')), name.slice(name.lastIndexOf('/') + 1)]
        : [undefined, name]
  return {
    ref: purlFor(ecosystem, name, version),
    purl: purlFor(ecosystem, name, version),
    type: ecosystem,
    ...(namespace ? { namespace } : {}),
    name: bareName as string,
    version,
    scope: 'required',
    direct: true,
    dev: false,
    optional: false,
    licenses: [],
    source: { manifest: 'demo', resolvedBy: 'lockfile' },
  }
}

function diskBackedFetch(): { calls: string[] } {
  const calls: string[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : String(input)
      calls.push(url)
      if (!url.startsWith(BASE)) return new Response('forbidden', { status: 403 })
      const relative = url.slice(BASE.length)
      try {
        const text = await readFile(path.join(SEED_DIR, relative), 'utf8')
        return new Response(text, { status: 200, headers: { 'content-type': 'application/json' } })
      } catch {
        return new Response('not found', { status: 404 })
      }
    }),
  )
  return { calls }
}

beforeEach(() => {
  __resetVulnCaches()
})

afterEach(() => {
  vi.unstubAllGlobals()
  __resetVulnCaches()
})

describe('committed seed database', () => {
  it('exists, matches the frozen schema and respects the size budget', async () => {
    const metaRaw = await readFile(path.join(SEED_DIR, 'meta.json'), 'utf8')
    const meta = JSON.parse(metaRaw) as VulnDbMeta
    expect(meta.schema).toBe(1)
    expect(Number.isFinite(Date.parse(meta.generatedAt))).toBe(true)
    expect(meta.totalRecords).toBeGreaterThan(1000)
    expect(meta.sources.length).toBeGreaterThanOrEqual(4)
    expect(Object.keys(meta.ecosystems)).toEqual(
      expect.arrayContaining(['npm', 'pypi', 'golang', 'cargo', 'maven', 'gem', 'composer', 'nuget']),
    )
    const buildRaw = await readFile(path.join(SEED_DIR, 'build.json'), 'utf8')
    const build = JSON.parse(buildRaw)
    expect(build.seed).toBe(true)
    expect(build.checksum.algorithm).toBe('sha256')
    const size = (await stat(path.join(SEED_DIR, 'meta.json'))).size
    expect(size).toBeGreaterThan(0)
    // The whole seed directory is under 8 MiB (build.json records the total).
    expect(build.bytes.total).toBeLessThanOrEqual(8 * 1024 * 1024)
  })

  it('matches the demo project components against real advisories', async () => {
    diskBackedFetch()
    const components = DEMO_COMPONENTS.map((component) =>
      makeComponent(component.ecosystem, component.name, component.version),
    )
    const result = await queryVulnerabilities(components, {
      dataUrl: BASE,
      concurrency: DEFAULT_CONCURRENCY,
    })
    expect(result.meta).not.toBeNull()
    expect(result.warnings).toEqual([])
    expect(result.matches.length).toBeGreaterThan(20)

    const matchedRefs = new Set(result.matches.map((match) => match.ref))
    const matchedEcosystems = new Set(result.matches.map((match) => match.ecosystem))
    // Every ecosystem of the demo project must produce at least one match.
    for (const ecosystem of ['npm', 'pypi', 'golang', 'cargo', 'maven', 'gem', 'composer', 'nuget'] as Ecosystem[]) {
      expect(matchedEcosystems.has(ecosystem), `expected matches for ${ecosystem}`).toBe(true)
    }
    // At least 75% of the direct demo components are vulnerable.
    const matchedComponents = DEMO_COMPONENTS.filter((component) =>
      matchedRefs.has(purlFor(component.ecosystem, component.name, component.version)),
    )
    expect(matchedComponents.length).toBeGreaterThanOrEqual(Math.ceil(DEMO_COMPONENTS.length * 0.75))

    // Specific high-confidence advisories / fixes must be present.
    const findMatch = (name: string) =>
      result.matches.find((match) => match.componentName.toLowerCase() === name.toLowerCase())
    const lodash = findMatch('lodash')
    expect(lodash).toBeDefined()
    expect(lodash!.fixedVersion).toBe('4.17.21')
    expect(lodash!.vuln.id).toBeTruthy()

    const log4jBranches = ['2.0-beta9', '2.3.0', '2.4', '2.12.0', '2.13.0', '2.14.1']
    for (const version of log4jBranches) {
      const probe = await queryVulnerabilities(
        [makeComponent('maven', 'org.apache.logging.log4j:log4j-core', version)],
        { dataUrl: BASE },
      )
      const log4shell = probe.matches.find((match) =>
        [match.vuln.id, ...match.vuln.aliases].some((id) => /CVE-2021-44228/i.test(id)),
      )
      expect(log4shell, `Log4Shell must match log4j-core ${version} (multi-branch ranges)`).toBeDefined()
    }
    // 2.15.0 (and 2.17.0) are the fixed/younger releases and must not match.
    for (const version of ['2.15.0', '2.17.0']) {
      const probe = await queryVulnerabilities(
        [makeComponent('maven', 'org.apache.logging.log4j:log4j-core', version)],
        { dataUrl: BASE },
      )
      const log4shell = probe.matches.find((match) =>
        [match.vuln.id, ...match.vuln.aliases].some((id) => /CVE-2021-44228/i.test(id)),
      )
      expect(log4shell, `log4j-core ${version} is fixed for Log4Shell`).toBeUndefined()
    }

    const log4jMatches = result.matches.filter((match) => match.componentName === 'log4j-core')
    expect(log4jMatches.length).toBeGreaterThan(0)
    const log4shell = log4jMatches.find((match) =>
      [match.vuln.id, ...match.vuln.aliases].some((id) => /CVE-2021-44228/i.test(id)),
    )
    expect(log4shell, 'log4j-core must match Log4Shell (CVE-2021-44228)').toBeDefined()
    expect(log4shell!.fixedVersion).toBeDefined()

    const nugetJson = result.matches.find((match) => match.componentName === 'Newtonsoft.Json')
    expect(nugetJson).toBeDefined()

    expect(result.stats.matchedPackages).toBeGreaterThanOrEqual(25)
    expect(result.stats.matchedVulnerabilities).toBeGreaterThanOrEqual(20)
    expect(result.stats.requestedShards).toBeGreaterThan(0)
    expect(result.stats.fetchedShards).toBe(result.stats.requestedShards)
  })

  it('reports real remediation versions from composite patched constraints (F-02)', async () => {
    diskBackedFetch()
    // RubySec uses composite requirements like "~> 2.2.6, >= 2.2.6.3"; the old
    // parser reported 2.2.6 (a version that does not contain the fix).
    const rack = await queryVulnerabilities([makeComponent('gem', 'rack', '2.2.2')], { dataUrl: BASE })
    const rack30123 = rack.matches.find((match) =>
      [match.vuln.id, ...match.vuln.aliases].some((id) => /CVE-2022-30123/i.test(id)),
    )
    expect(rack30123).toBeDefined()
    expect(rack30123!.fixedVersion).toBe('2.2.3.1')
    const rack27530 = rack.matches.find((match) =>
      [match.vuln.id, ...match.vuln.aliases].some((id) => /CVE-2023-27530/i.test(id)),
    )
    expect(rack27530).toBeDefined()
    expect(rack27530!.fixedVersion).toBe('2.2.6.3')
    for (const match of rack.matches) {
      if (!match.fixedVersion) continue
      expect(['2.2.6', '2.2.8']).not.toContain(match.fixedVersion)
    }

    // RustSec time advisory: patched ">= 0.2.23" (not 0.2.0).
    const time = await queryVulnerabilities([makeComponent('cargo', 'time', '0.1.44')], { dataUrl: BASE })
    const timeAdvisory = time.matches.find((match) =>
      [match.vuln.id, ...match.vuln.aliases].some((id) => /CVE-2020-26235/i.test(id)),
    )
    expect(timeAdvisory).toBeDefined()
    expect(timeAdvisory!.fixedVersion).toBe('0.2.23')
  })

  it('reports union-safe nearest fixed versions (R-01: guzzle/rack/docker)', async () => {
    diskBackedFetch()
    const guzzle = await queryVulnerabilities([makeComponent('composer', 'guzzlehttp/guzzle', '7.4.0')], { dataUrl: BASE })
    const guzzleAdvisory = guzzle.matches.find((match) =>
      [match.vuln.id, ...match.vuln.aliases].some((id) => /GHSA-f7vp-7xgx-4w4r/i.test(id)),
    )
    expect(guzzleAdvisory).toBeDefined()
    expect(guzzleAdvisory!.fixedVersion).toBe('7.15.2')

    const rack = await queryVulnerabilities([makeComponent('gem', 'rack', '2.2.2')], { dataUrl: BASE })
    const rackAdvisory = rack.matches.find((match) =>
      [match.vuln.id, ...match.vuln.aliases].some((id) => /GHSA-5v64-555j-wjxm/i.test(id)),
    )
    expect(rackAdvisory).toBeDefined()
    expect(rackAdvisory!.fixedVersion).toBe('2.2.25')

    // The reported fix must never be matched by the same advisory (false-safe).
    const docker = await queryVulnerabilities(
      [makeComponent('golang', 'github.com/docker/docker', '19.03.0')],
      { dataUrl: BASE },
    )
    const dockerAdvisory = docker.matches.find((match) =>
      [match.vuln.id, ...match.vuln.aliases].some((id) => /GHSA-v2cv-wwxq-qq97/i.test(id)),
    )
    expect(dockerAdvisory).toBeDefined()
    expect(dockerAdvisory!.fixedVersion).toBeDefined()
    const dockerEntries = (dockerAdvisory!.vuln.affected ?? []).filter(
      (entry: VulnAffected) =>
        entry.package.ecosystem === 'golang' && entry.package.name === 'github.com/docker/docker',
    )
    expect(
      dockerEntries.some((entry: VulnAffected) =>
        versionInAffected('golang', dockerAdvisory!.fixedVersion, entry).affected,
      ),
      `reported fix ${dockerAdvisory!.fixedVersion} is still affected`,
    ).toBe(false)
  })

  it('does not widen OSV ranges with lower-fidelity feed ranges (F11 nokogiri)', async () => {
    diskBackedFetch()
    // OSV says GHSA-qv4q-mr5r-qprj affects nokogiri 1.13.8 <= v < 1.13.10.  The
    // old seed union added RubySec's implied 0 -> 1.13.10 range, which made
    // nokogiri 1.10.10 match.  The provenance policy keeps the OSV range only.
    const vulnerable = await queryVulnerabilities([makeComponent('gem', 'nokogiri', '1.13.9')], { dataUrl: BASE })
    const vulnerableIds = vulnerable.matches.flatMap((match) => [match.vuln.id, ...match.vuln.aliases])
    expect(vulnerableIds).toContain('GHSA-qv4q-mr5r-qprj')

    const oldVersion = await queryVulnerabilities([makeComponent('gem', 'nokogiri', '1.10.10')], { dataUrl: BASE })
    const oldIds = oldVersion.matches.flatMap((match) => [match.vuln.id, ...match.vuln.aliases])
    expect(oldIds).not.toContain('GHSA-qv4q-mr5r-qprj') // OSV introduced 1.13.8
    expect(oldIds).not.toContain('GHSA-4p39-36wj-23h4') // OSV introduced 1.12.0
    // A RubySec-only advisory (OSV has no record) legitimately keeps the
    // native-feed range; this is the documented fallback behaviour.
    expect(oldIds).toContain('GHSA-g9g8-vgvw-g3vf')
  })

  it('stores every merged branch range for multi-branch advisories (F-01)', async () => {
    const meta = JSON.parse(await readFile(path.join(SEED_DIR, 'meta.json'), 'utf8')) as VulnDbMeta
    const bucketCount = meta.ecosystems.maven?.buckets ?? 0
    expect(bucketCount).toBeGreaterThan(0)
    const bucket = bucketFor('maven', 'org.apache.logging.log4j:log4j-core', bucketCount)
    const shard = JSON.parse(
      await readFile(path.join(SEED_DIR, 'maven', `${bucket}.json`), 'utf8'),
    ) as { packages: Record<string, Array<{ id: string; aliases: string[]; affected: Array<{ package: { ecosystem: string; name: string }; ranges?: Array<{ events: Array<{ fixed?: string }> }> }> }>> }
    const records = shard.packages['org.apache.logging.log4j:log4j-core'] ?? []
    const log4shell = records.find((record) =>
      [record.id, ...(record.aliases ?? [])].some((id) => /CVE-2021-44228/i.test(id)),
    )
    expect(log4shell, 'Log4Shell record missing from seed shard').toBeDefined()
    const entry = log4shell!.affected.find(
      (candidate) =>
        candidate.package.ecosystem === 'maven' &&
        candidate.package.name === 'org.apache.logging.log4j:log4j-core',
    )
    expect(entry?.ranges?.length ?? 0).toBeGreaterThanOrEqual(3)
    const fixedVersions = (entry?.ranges ?? []).flatMap((range) =>
      (range.events ?? []).map((event) => event.fixed).filter((fixed): fixed is string => typeof fixed === 'string'),
    )
    expect(fixedVersions).toEqual(expect.arrayContaining(['2.3.1', '2.12.2', '2.15.0']))
  })

  it('never matches versions at/after the advisory fixed version', async () => {
    diskBackedFetch()
    // Real published releases that contain the fix for every advisory present
    // in the seed database for these packages (minimist fixes end at 1.2.6,
    // express security fixes are in the 4.19-4.21 line): they must not match.
    const healthy = await queryVulnerabilities(
      [
        makeComponent('npm', 'minimist', '1.2.8'),
        makeComponent('npm', 'express', '4.21.2'),
      ],
      { dataUrl: BASE },
    )
    expect(healthy.matches).toEqual([])

    // Strong invariant across every real match: when the advisory provides a
    // fixed version, the matched component version must be strictly lower.
    const demo = await queryVulnerabilities(
      DEMO_COMPONENTS.map((component) => makeComponent(component.ecosystem, component.name, component.version)),
      { dataUrl: BASE },
    )
    expect(demo.matches.length).toBeGreaterThan(0)
    for (const match of demo.matches) {
      if (!match.fixedVersion) continue
      expect(
        compareVersions(match.ecosystem, match.componentVersion, match.fixedVersion),
        `${match.componentName}@${match.componentVersion} vs fixed ${match.fixedVersion}`,
      ).toBeLessThan(0)
    }
  })

  it('works offline from the in-memory cache after one successful load', async () => {
    diskBackedFetch()
    const components = [
      makeComponent('npm', 'lodash', '4.17.15'),
      makeComponent('maven', 'org.apache.logging.log4j:log4j-core', '2.14.1'),
    ]
    const first = await queryVulnerabilities(components, { dataUrl: BASE })
    expect(first.matches.length).toBeGreaterThan(0)
    expect(first.warnings).toEqual([])

    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new TypeError('offline')
      }),
    )
    const offline = await queryVulnerabilities(components, { dataUrl: BASE })
    expect(offline.matches.length).toBe(first.matches.length)
    expect(offline.warnings.some((warning) => warning.startsWith(WARN_DB_OFFLINE_CACHED))).toBe(true)
  })
})
