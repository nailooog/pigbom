/**
 * Pig BOM engine benchmark.
 *
 * Scans pinned real-world project archives (see `projects.json`) through the
 * production scanning pipeline and measures wall-clock time, throughput,
 * component/manifest counts and approximate memory, then aggregates every
 * real component into one BOM and measures offline vulnerability matching.
 *
 * Run: `npm run bench` (downloads archives first) or `npm run bench:engine`.
 * Env: BENCH_PASSES (default 3), BENCH_PROJECTS (comma separated ids).
 */
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import type { BomComponent, Ecosystem } from '@/types'
import { scanFiles } from '@/core/scan'
import { loadVulnMeta, queryVulnerabilities } from '@/vuln'
import {
  heapSnapshot,
  loadProjects,
  median,
  megabytes,
  readProjectArchive,
  startVulnDataServer,
  tryGc,
  type BenchProject,
} from './helpers'

const ROOT = process.cwd()
const RESULTS = join(ROOT, 'benchmarks', 'results')
const PASSES = Math.max(1, Number(process.env.BENCH_PASSES ?? 3))
const FILTER = (process.env.BENCH_PROJECTS ?? '')
  .split(',')
  .map((value) => value.trim())
  .filter(Boolean)

function selectedProjects(): BenchProject[] {
  const projects = loadProjects(ROOT)
  if (FILTER.length === 0) return projects
  return projects.filter((project) => FILTER.includes(project.id))
}

interface ScanSample {
  ms: number
  components: number
  manifests: number
  filesScanned: number
  bytesRead: number
  ecosystems: Partial<Record<Ecosystem, number>>
  warnings: number
  rssAfterMb: number
  heapAfterMb: number
  rssDeltaMb: number
}

describe('Pig BOM benchmark', () => {
  it(
    'scans real projects and matches their dependencies against the offline DB',
    async () => {
      const projects = selectedProjects()
      expect(projects.length).toBeGreaterThan(0)
      const dataServer = await startVulnDataServer(ROOT)
      let database = null
      try {
        database = await loadVulnMeta(dataServer.baseUrl)
      } finally {
        // keep the server for matching below; closed in the outer finally.
      }
      expect(database?.totalRecords ?? 0).toBeGreaterThan(0)

      const records: Array<Record<string, unknown>> = []
      const allComponents = new Map<string, BomComponent>()
      const startedAt = new Date().toISOString()

      for (const project of projects) {
        const archive = readProjectArchive(project, ROOT)
        const samples: ScanSample[] = []
        let coldMs = 0
        let lastDocument: Awaited<ReturnType<typeof scanFiles>> | null = null

        for (let pass = 0; pass <= PASSES; pass += 1) {
          tryGc()
          const before = heapSnapshot()
          const file = new File([new Uint8Array(archive.bytes)], archive.fileName, {
            type: archive.fileName.endsWith('.zip') ? 'application/zip' : 'application/gzip',
          })
          const t0 = performance.now()
          const document = await scanFiles([file])
          const ms = Math.round(performance.now() - t0)
          tryGc()
          const after = heapSnapshot()
          lastDocument = document
          if (pass === 0) {
            coldMs = ms
            continue
          }
          samples.push({
            ms,
            components: document.components.length,
            manifests: document.manifests.length,
            filesScanned: document.stats.filesScanned,
            bytesRead: document.stats.bytesRead,
            ecosystems: document.stats.ecosystems,
            warnings: document.warnings.length,
            rssAfterMb: after.rssMb,
            heapAfterMb: after.heapMb,
            rssDeltaMb: Math.round((after.rssMb - before.rssMb) * 10) / 10,
          })
        }

        if (!lastDocument) throw new Error(`${project.id}: no scan result`)
        for (const component of lastDocument.components) {
          if (!allComponents.has(component.ref)) allComponents.set(component.ref, component)
        }
        const warmMs = samples.map((sample) => sample.ms)
        const scanMs = median(warmMs)
        const bestMs = Math.min(...warmMs)
        const avg = samples.length > 0 ? samples[0]! : null
        const present = new Set(Object.keys(lastDocument.stats.ecosystems))
        const missing = project.expectedEcosystems.filter((ecosystem) => !present.has(ecosystem))
        expect(lastDocument.components.length).toBeGreaterThan(0)

        records.push({
          id: project.id,
          name: project.name,
          repo: project.repo,
          ref: project.ref,
          ecosystem: project.ecosystem,
          manifestsHint: project.manifests,
          notes: project.notes,
          archiveBytes: archive.bytes.length,
          archiveMiB: megabytes(archive.bytes.length),
          passes: samples.length,
          coldMs,
          scanMs,
          bestMs,
          throughputMBps: scanMs > 0 ? Math.round((megabytes(archive.bytes.length) / (scanMs / 1000)) * 100) / 100 : 0,
          components: lastDocument.components.length,
          manifests: lastDocument.manifests.length,
          filesScanned: lastDocument.stats.filesScanned,
          extractedBytes: lastDocument.stats.bytesRead,
          direct: lastDocument.stats.direct,
          transitive: lastDocument.stats.transitive,
          ecosystems: lastDocument.stats.ecosystems,
          warnings: lastDocument.warnings.length,
          expectedEcosystemsOk: missing.length === 0,
          missingEcosystems: missing,
          rssPeakMb: avg ? Math.max(...samples.map((sample) => sample.rssAfterMb)) : 0,
          rssDeltaMb: avg ? avg.rssDeltaMb : 0,
          heapAfterMb: avg ? avg.heapAfterMb : 0,
          samples: warmMs,
        })
        console.log(
          `scan ${project.id.padEnd(14)} ${String(lastDocument.components.length).padStart(6)} components  ` +
            `median ${String(scanMs).padStart(5)} ms  ${megabytes(archive.bytes.length)} MiB`,
        )
      }

      // Aggregate matching: one query over every real component from every project.
      const components = [...allComponents.values()]
      try {
        const t0 = performance.now()
        const result = await queryVulnerabilities(components, { dataUrl: dataServer.baseUrl })
        const matchMs = Math.round(performance.now() - t0)
        const advisoriesBySeverity: Record<string, number> = {}
        const matchesByEcosystem: Record<string, number> = {}
        const matchedPackages = new Set<string>()
        for (const match of result.matches) {
          advisoriesBySeverity[match.severity] = (advisoriesBySeverity[match.severity] ?? 0) + 1
          matchesByEcosystem[match.ecosystem] = (matchesByEcosystem[match.ecosystem] ?? 0) + 1
          matchedPackages.add(match.ref)
        }
        expect(result.meta).not.toBeNull()

        const report = {
          schema: 1,
          kind: 'engine',
          generatedAt: new Date().toISOString(),
          startedAt,
          environment: {
            node: process.version,
            platform: process.platform,
            arch: process.arch,
            cpu: (await import('node:os')).cpus()[0]?.model ?? 'unknown',
            cores: (await import('node:os')).cpus().length,
            totalMemoryMiB: Math.round((await import('node:os')).totalmem() / 1024 / 1024),
          },
          database: {
            generatedAt: database?.generatedAt ?? null,
            totalRecords: database?.totalRecords ?? 0,
            sources: database?.sources.map((source) => source.id) ?? [],
          },
          passes: PASSES,
          projects: records,
          matching: {
            components: components.length,
            uniqueEcosystems: Object.keys(matchesByEcosystem).length,
            requestedShards: result.stats.requestedShards,
            fetchedShards: result.stats.fetchedShards,
            cacheHits: result.stats.cacheHits,
            matchMs,
            advisories: result.matches.length,
            affectedPackages: matchedPackages.size,
            warnings: result.warnings.length,
            advisoriesBySeverity,
            advisoriesByEcosystem: matchesByEcosystem,
          },
          totals: {
            archives: records.length,
            archiveMiB: Math.round(records.reduce((sum, record) => sum + (record.archiveMiB as number), 0) * 100) / 100,
            components: records.reduce((sum, record) => sum + (record.components as number), 0),
            uniqueComponents: components.length,
            scanMs: records.reduce((sum, record) => sum + (record.scanMs as number), 0),
          },
        }
        mkdirSync(RESULTS, { recursive: true })
        writeFileSync(join(RESULTS, 'latest.json'), `${JSON.stringify(report, null, 2)}\n`)
        console.log(
          `match ${String(components.length).padStart(6)} components  ${result.stats.fetchedShards} shards  ` +
            `${matchMs} ms  ${result.matches.length} advisories / ${matchedPackages.size} packages`,
        )
      } finally {
        await dataServer.close()
      }
    },
    1_200_000,
  )
})
