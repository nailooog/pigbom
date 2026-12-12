/** Output formatting for the Pig BOM CLI. */
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import type { BomDocument, Severity, VulnDbMeta, VulnMatch, VulnQueryResult } from '@/types'
import { SEVERITY_ORDER } from '@/types'
import { exportBom } from '@/core/export'
import type { ExportFormat } from '@/types/api'
import type { FailOn, OutputFormat } from './args'

const numberFormat = new Intl.NumberFormat('en-US')

function n(value: number): string {
  return numberFormat.format(value)
}

function severityRank(severity: Severity): number {
  switch (severity) {
    case 'critical':
      return 5
    case 'high':
      return 4
    case 'medium':
      return 3
    case 'low':
      return 2
    case 'info':
      return 1
    default:
      return 0
  }
}

function countSeverities(matches: readonly VulnMatch[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 }
  for (const match of matches) counts[match.severity] += 1
  return counts
}

function ecosystemSummary(doc: BomDocument): string {
  return Object.entries(doc.stats.ecosystems)
    .sort((left, right) => (right[1] ?? 0) - (left[1] ?? 0))
    .map(([ecosystem, count]) => `${ecosystem} ${n(count ?? 0)}`)
    .join(', ')
}

interface AdvisoryGroup {
  id: string
  severity: Severity
  summary: string
  packages: string[]
  fixed: string[]
  matches: VulnMatch[]
}

function groupAdvisories(matches: readonly VulnMatch[]): AdvisoryGroup[] {
  const groups = new Map<string, AdvisoryGroup>()
  for (const match of matches) {
    const existing = groups.get(match.vuln.id)
    const label = `${match.componentName}@${match.componentVersion}`
    if (existing) {
      existing.matches.push(match)
      if (!existing.packages.includes(label)) existing.packages.push(label)
      if (match.fixedVersion && !existing.fixed.includes(match.fixedVersion)) existing.fixed.push(match.fixedVersion)
      continue
    }
    groups.set(match.vuln.id, {
      id: match.vuln.id,
      severity: match.severity,
      summary: match.vuln.summary ?? match.vuln.details?.split('\n')[0] ?? match.vuln.id,
      packages: [label],
      fixed: match.fixedVersion ? [match.fixedVersion] : [],
      matches: [match],
    })
  }
  return [...groups.values()].sort(
    (left, right) => severityRank(right.severity) - severityRank(left.severity) || left.id.localeCompare(right.id),
  )
}

export interface RenderOptions {
  version: string
  limit: number
  database: VulnDbMeta | null
}

export interface RenderResult {
  content: string
  /** Suggested file name when writing SBOM formats to disk. */
  suggestedName?: string
}

export function renderText(doc: BomDocument, vulnerabilities: VulnQueryResult | null, options: RenderOptions): RenderResult {
  const lines: string[] = []
  lines.push(`Pig BOM ${options.version}`)
  lines.push(`Project: ${doc.project.name}${doc.project.version ? ` ${doc.project.version}` : ''}`)
  lines.push(`Source: ${doc.source.name} — ${n(doc.source.fileCount)} files, ${(doc.source.totalSize / 1024 / 1024).toFixed(2)} MiB`)
  lines.push(
    `Scanned in ${n(doc.stats.durationMs)} ms · ${n(doc.stats.components)} components ` +
      `(${n(doc.stats.direct)} direct, ${n(doc.stats.transitive)} transitive) · ${n(doc.manifests.length)} manifests`,
  )
  if (Object.keys(doc.stats.ecosystems).length > 0) lines.push(`Ecosystems: ${ecosystemSummary(doc)}`)
  if (doc.project.monorepo && doc.project.monorepo.length > 0) lines.push(`Monorepo: ${doc.project.monorepo.join(', ')}`)
  if (doc.warnings.length > 0) {
    lines.push('')
    lines.push(`Warnings (${n(doc.warnings.length)}):`)
    for (const warning of doc.warnings.slice(0, 8)) lines.push(`  - ${warning}`)
    if (doc.warnings.length > 8) lines.push(`  … ${n(doc.warnings.length - 8)} more (see JSON output)`)
  }

  if (vulnerabilities) {
    lines.push('')
    const severity = countSeverities(vulnerabilities.matches)
    const dbDescription = options.database
      ? `${n(options.database.totalRecords)} advisories, built ${options.database.generatedAt.slice(0, 10)}`
      : 'database metadata unavailable'
    const affectedPackages = new Set(vulnerabilities.matches.map((match) => match.ref)).size
    lines.push(`Vulnerabilities — ${dbDescription}`)
    if (vulnerabilities.matches.length === 0) {
      lines.push('  No known vulnerabilities.')
    } else {
      lines.push(
        `  ${n(vulnerabilities.matches.length)} advisories across ${n(affectedPackages)} packages: ` +
          SEVERITY_ORDER.map((level) => `${level} ${n(severity[level])}`).join(' · '),
      )
      lines.push('')
      const groups = groupAdvisories(vulnerabilities.matches).slice(0, options.limit)
      for (const group of groups) {
        const packages = group.packages.slice(0, 3).join(', ')
        const more = group.packages.length > 3 ? ` +${group.packages.length - 3}` : ''
        const fixed = group.fixed.length > 0 ? ` — fix: ${group.fixed.slice(0, 3).join(', ')}` : ''
        lines.push(`  ${group.severity.toUpperCase().padEnd(8)} ${group.id.padEnd(24)} ${group.summary}`)
        lines.push(`           ${packages}${more}${fixed}`)
      }
      const groupsTotal = groupAdvisories(vulnerabilities.matches).length
      if (groupsTotal > options.limit) lines.push(`  … ${n(groupsTotal - options.limit)} more advisories (use --format json)`)
    }
    if (vulnerabilities.warnings.length > 0) {
      lines.push('')
      lines.push(`Database warnings: ${vulnerabilities.warnings.join('; ')}`)
    }
  }
  return { content: `${lines.join('\n')}\n` }
}

export function renderJson(doc: BomDocument, vulnerabilities: VulnQueryResult | null, options: RenderOptions): RenderResult {
  const payload = {
    schema: 1,
    generator: { name: 'Pig BOM CLI', version: options.version },
    generatedAt: new Date().toISOString(),
    summary: {
      project: doc.project.name,
      components: doc.stats.components,
      direct: doc.stats.direct,
      transitive: doc.stats.transitive,
      manifests: doc.manifests.length,
      ecosystems: doc.stats.ecosystems,
      warnings: doc.warnings.length,
      advisories: vulnerabilities?.matches.length ?? null,
      affectedPackages: vulnerabilities ? new Set(vulnerabilities.matches.map((match) => match.ref)).size : null,
    },
    bom: doc,
    vulnerabilities: vulnerabilities
      ? {
          meta: vulnerabilities.meta,
          stats: vulnerabilities.stats,
          matches: vulnerabilities.matches,
        }
      : null,
  }
  return { content: `${JSON.stringify(payload, null, 2)}\n` }
}

const EXPORT_FORMATS: Partial<Record<OutputFormat, ExportFormat>> = {
  cyclonedx: 'cyclonedx-json',
  spdx: 'spdx-json',
  csv: 'csv',
}

export function renderExport(doc: BomDocument, format: OutputFormat): RenderResult {
  const exportFormat = EXPORT_FORMATS[format]
  if (!exportFormat) throw new Error(`unsupported export format: ${format}`)
  const result = exportBom(doc, exportFormat, { pretty: true })
  return { content: result.content, suggestedName: result.filename }
}

/** Exit code 3 when a matching vulnerability meets the requested threshold. */
export function failOnTriggered(vulnerabilities: VulnQueryResult | null, failOn: FailOn | null): boolean {
  if (!failOn || !vulnerabilities || vulnerabilities.matches.length === 0) return false
  if (failOn === 'any') return true
  const threshold = severityRank(failOn)
  return vulnerabilities.matches.some((match) => severityRank(match.severity) >= threshold)
}

/** Write rendered output to stdout or a file, creating parent directories. */
export function writeOutput(result: RenderResult, output: string | null): string {
  if (!output) {
    process.stdout.write(result.content)
    return 'stdout'
  }
  const target = resolve(output)
  mkdirSync(dirname(target), { recursive: true })
  writeFileSync(target, result.content)
  return target
}
