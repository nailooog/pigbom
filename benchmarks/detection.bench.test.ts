/**
 * Vulnerability-detection regression benchmark on real packages.
 *
 * A curated set of real package/version pairs with known advisories (plus two
 * known-clean controls) is matched against the committed offline database. This
 * measures detection throughput and guards against range/normalization
 * regressions without needing network access at benchmark time.
 */
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import type { Ecosystem } from '@/types'
import { loadVulnMeta, queryVulnerabilities } from '@/vuln'
import { packageComponent, startVulnDataServer } from './helpers'

const ROOT = process.cwd()
const RESULTS = join(ROOT, 'benchmarks', 'results')

interface Case {
  ecosystem: Ecosystem
  package: string
  version: string
  advisory: string
}

// Real packages and versions with known advisories in the shipped database.
const CASES: Case[] = [
  { ecosystem: 'npm', package: 'lodash', version: '4.17.15', advisory: 'prototype pollution' },
  { ecosystem: 'npm', package: 'minimist', version: '1.2.0', advisory: 'prototype pollution' },
  { ecosystem: 'npm', package: 'axios', version: '0.21.0', advisory: 'SSRF / ReDoS' },
  { ecosystem: 'npm', package: 'express', version: '4.17.1', advisory: 'open redirect' },
  { ecosystem: 'npm', package: 'ejs', version: '3.1.5', advisory: 'template injection' },
  { ecosystem: 'npm', package: 'jsonwebtoken', version: '8.5.1', advisory: 'verification bypass' },
  { ecosystem: 'npm', package: 'ws', version: '7.4.0', advisory: 'ReDoS' },
  { ecosystem: 'npm', package: 'moment', version: '2.29.1', advisory: 'path traversal' },
  { ecosystem: 'pypi', package: 'Django', version: '3.2.0', advisory: 'SQL injection / validation' },
  { ecosystem: 'pypi', package: 'requests', version: '2.25.0', advisory: 'proxy credential leak' },
  { ecosystem: 'pypi', package: 'PyYAML', version: '5.3', advisory: 'arbitrary code execution' },
  { ecosystem: 'pypi', package: 'Pillow', version: '8.1.1', advisory: 'buffer overflows' },
  { ecosystem: 'pypi', package: 'Jinja2', version: '2.11.2', advisory: 'sandbox escape' },
  { ecosystem: 'pypi', package: 'urllib3', version: '1.26.2', advisory: 'request smuggling' },
  { ecosystem: 'pypi', package: 'cryptography', version: '3.3.1', advisory: 'buffer overflow' },
  { ecosystem: 'golang', package: 'github.com/gin-gonic/gin', version: 'v1.6.3', advisory: 'XSS / header injection' },
  { ecosystem: 'golang', package: 'github.com/gorilla/websocket', version: 'v1.4.2', advisory: 'DoS' },
  { ecosystem: 'golang', package: 'golang.org/x/net', version: 'v0.0.0-20210226172049-e18ecbb05110', advisory: 'HTTP/2 DoS' },
  { ecosystem: 'cargo', package: 'hyper', version: '0.13.0', advisory: 'HTTP request smuggling' },
  { ecosystem: 'cargo', package: 'time', version: '0.1.44', advisory: 'segfault' },
  { ecosystem: 'cargo', package: 'tokio', version: '0.2.25', advisory: 'memory leak' },
  { ecosystem: 'maven', package: 'org.apache.logging.log4j:log4j-core', version: '2.14.1', advisory: 'Log4Shell' },
  { ecosystem: 'maven', package: 'com.fasterxml.jackson.core:jackson-databind', version: '2.9.10', advisory: 'deserialization' },
  { ecosystem: 'maven', package: 'org.apache.commons:commons-text', version: '1.9', advisory: 'code execution' },
  { ecosystem: 'gem', package: 'rails', version: '7.0.0', advisory: 'possible XSS' },
  { ecosystem: 'gem', package: 'rack', version: '2.2.2', advisory: 'path traversal / shell escape' },
  { ecosystem: 'gem', package: 'nokogiri', version: '1.10.10', advisory: 'XXE / DoS' },
  { ecosystem: 'composer', package: 'guzzlehttp/guzzle', version: '7.4.0', advisory: 'header injection' },
  { ecosystem: 'nuget', package: 'Newtonsoft.Json', version: '12.0.3', advisory: 'deserialization' },
]

const CLEAN_CONTROLS: Array<{ ecosystem: Ecosystem; package: string; version: string }> = [
  { ecosystem: 'npm', package: 'lodash', version: '4.18.1' },
  { ecosystem: 'pypi', package: 'requests', version: '2.33.0' },
]

describe('Pig BOM vulnerability detection benchmark', () => {
  it(
    'detects known advisories for real packages and leaves clean versions alone',
    async () => {
      const dataServer = await startVulnDataServer(ROOT)
      try {
        const database = await loadVulnMeta(dataServer.baseUrl)
        expect(database?.totalRecords ?? 0).toBeGreaterThan(0)
        const components = CASES.map((item) => packageComponent(item.ecosystem, item.package, item.version))
        const clean = CLEAN_CONTROLS.map((item) => packageComponent(item.ecosystem, item.package, item.version))
        const t0 = performance.now()
        const result = await queryVulnerabilities(components, { dataUrl: dataServer.baseUrl })
        const totalMs = Math.round(performance.now() - t0)
        const byRef = new Map<string, number>()
        for (const match of result.matches) byRef.set(match.ref, (byRef.get(match.ref) ?? 0) + 1)
        const cases = CASES.map((item, index) => {
          const component = components[index]!
          const matches = result.matches.filter((match) => match.ref === component.ref)
          const fixed = [...new Set(matches.map((match) => match.fixedVersion).filter((value): value is string => Boolean(value)))]
          return {
            ecosystem: item.ecosystem,
            package: item.package,
            version: item.version,
            expected: item.advisory,
            matched: matches.length,
            topSeverity: matches[0]?.severity ?? null,
            topAdvisory: matches[0]?.vuln.id ?? null,
            fixedVersions: fixed.slice(0, 3),
          }
        })
        const detected = cases.filter((item) => item.matched > 0).length
        const cleanResult = await queryVulnerabilities(clean, { dataUrl: dataServer.baseUrl })
        expect(detected).toBeGreaterThanOrEqual(Math.ceil(CASES.length * 0.9))
        expect(cleanResult.matches).toHaveLength(0)

        const report = {
          schema: 1,
          kind: 'detection',
          generatedAt: new Date().toISOString(),
          database: {
            generatedAt: database?.generatedAt ?? null,
            totalRecords: database?.totalRecords ?? 0,
          },
          cases: cases.length,
          detected,
          detectedRatio: Math.round((detected / cases.length) * 1000) / 10,
          advisories: result.matches.length,
          averageMatchesPerCase: Math.round((result.matches.length / cases.length) * 100) / 100,
          totalMs,
          averageMsPerCase: Math.round((totalMs / cases.length) * 100) / 100,
          cleanControls: clean.length,
          cleanFalsePositives: cleanResult.matches.length,
          details: cases,
        }
        mkdirSync(RESULTS, { recursive: true })
        writeFileSync(join(RESULTS, 'detection.json'), `${JSON.stringify(report, null, 2)}\n`)
        console.log(
          `detection: ${detected}/${cases.length} real packages detected, ${result.matches.length} advisories in ${totalMs} ms, ` +
            `${cleanResult.matches.length} clean-version false positives`,
        )
      } finally {
        await dataServer.close()
      }
    },
    600_000,
  )
})
