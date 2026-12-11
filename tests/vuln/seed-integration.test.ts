import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { readFile, stat } from 'node:fs/promises'
import path from 'node:path'
import type { BomComponent } from '@/types'
import type { Ecosystem } from '@/types/bom'
import type { VulnDbMeta } from '@/types/vuln'
import {
  compareVersions,
  queryVulnerabilities,
  WARN_DB_OFFLINE_CACHED,
  DEFAULT_CONCURRENCY,
} from '@/vuln'
import { __resetVulnCaches } from '@/vuln/cache'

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

  it('never matches versions at/after the advisory fixed version', async () => {
    diskBackedFetch()
    // OSV confirms these versions are NOT affected by any advisory (lodash
    // 4.18.1 fixed the last lodash advisory; requests 2.33.0 fixed the last
    // requests advisory), so the database must yield no matches.
    const healthy = await queryVulnerabilities(
      [
        makeComponent('npm', 'lodash', '4.18.1'),
        makeComponent('pypi', 'requests', '2.33.0'),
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
