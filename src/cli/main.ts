#!/usr/bin/env node
/**
 * Pig BOM CLI entry point.
 *
 * Runs the exact same scanning and vulnerability-matching engines as the web
 * app, without a browser. Network use is limited to the public vulnerability
 * database (and `db update` downloading its release asset); scanned source code
 * and generated BOMs never leave the machine.
 */
import packageJson from '../../package.json'
import type { ScanProgress } from '@/types'
import type { VulnDbMeta, VulnQueryProgress } from '@/types/vuln'
import { isScanError } from '@/core/errors'
import { scanFiles } from '@/core/scan'
import { queryVulnerabilities } from '@/vuln'
import { HELP_TEXT, parseArgs, UsageError, type DbOptions, type ScanOptions } from './args'
import { collectInputs } from './files'
import { databaseMeta, describeDatabase, resolveDatabase, updateDatabase } from './db'
import { failOnTriggered, renderExport, renderJson, renderText, writeOutput } from './report'

const VERSION: string = packageJson.version

interface ProgressPrinter {
  update(message: string): void
  finish(): void
}

function createProgress(enabled: boolean): ProgressPrinter {
  let lastWrite = 0
  let lastMessage = ''
  const interactive = Boolean(process.stderr.isTTY)
  return {
    update(message: string): void {
      if (!enabled || message === lastMessage) return
      const now = Date.now()
      if (now - lastWrite < 300) return
      lastWrite = now
      lastMessage = message
      process.stderr.write(interactive ? `\r${message}\x1b[K` : `${message}\n`)
    },
    finish(): void {
      if (!enabled || !interactive || lastMessage === '') return
      process.stderr.write('\r\x1b[K')
      lastMessage = ''
    },
  }
}

function scanProgressMessage(progress: ScanProgress): string {
  const parts = [`scanning (${progress.phase})`]
  if (progress.components > 0) parts.push(`${progress.components} components`)
  if (progress.manifests > 0) parts.push(`${progress.manifests} manifests`)
  if (progress.file) parts.push(progress.file.length > 60 ? `…${progress.file.slice(-58)}` : progress.file)
  return `  ${parts.join(' · ')}`
}

function vulnProgressMessage(progress: VulnQueryProgress): string {
  return `  checking vulnerabilities · ${progress.loaded}/${progress.total} shards · ${progress.matched} matches`
}

async function handleScan(options: ScanOptions): Promise<void> {
  const progress = createProgress(!options.quiet && options.format !== 'json')
  const controller = new AbortController()
  const interrupt = (): void => controller.abort()
  process.once('SIGINT', interrupt)
  try {
    progress.update('  collecting files…')
    const collected = await collectInputs(options.paths, { includeInstalled: options.includeInstalled })
    if (collected.files.length === 0) {
      throw new Error(
        `no supported manifests or archives found in: ${options.paths.join(', ')}. ` +
          'Pass a project directory, a .zip/.tar/.tar.gz archive, or a manifest file.',
      )
    }
    if (options.verbose) {
      for (const warning of collected.warnings) process.stderr.write(`warning: ${warning}\n`)
      process.stderr.write(
        `collected ${collected.files.length} candidate file(s) from ${collected.roots.join(', ')} ` +
          `(${collected.walkedEntries} filesystem entries walked)\n`,
      )
    }

    const document = await scanFiles(collected.files, {
      includeDev: options.includeDev,
      scanInstalledTrees: options.includeInstalled,
      maxFiles: options.maxFiles ?? undefined,
      maxBytes: options.maxBytes ?? undefined,
      maxComponents: options.maxComponents ?? undefined,
      signal: controller.signal,
      onProgress: (scan) => progress.update(scanProgressMessage(scan)),
    })
    progress.update(
      `  scanned ${document.stats.components} components in ${document.stats.durationMs} ms`,
    )

    const wantsVulnerabilities =
      options.vulner && (options.format === 'text' || options.format === 'json' || options.failOn !== null)
    let vulnerabilities: Awaited<ReturnType<typeof queryVulnerabilities>> | null = null
    let databaseInfo: VulnDbMeta | null = null
    let closeDatabase: (() => Promise<void>) | null = null
    if (wantsVulnerabilities) {
      const database = await resolveDatabase({ database: options.database, offline: options.offline })
      closeDatabase = database.close
      try {
        vulnerabilities = await queryVulnerabilities(document.components, {
          dataUrl: database.dataUrl,
          onProgress: (update) => progress.update(vulnProgressMessage(update)),
        })
        databaseInfo = vulnerabilities.meta
      } finally {
        await closeDatabase?.()
      }
    }
    progress.finish()

    const renderOptions = { version: VERSION, limit: 10, database: databaseInfo }
    let rendered = options.format === 'json' ? renderJson(document, vulnerabilities, renderOptions) : null
    if (!rendered && (options.format === 'cyclonedx' || options.format === 'spdx' || options.format === 'csv')) {
      rendered = renderExport(document, options.format)
    }
    if (!rendered) rendered = renderText(document, vulnerabilities, renderOptions)

    const destination = writeOutput(rendered, options.output)
    if (options.verbose) process.stderr.write(`wrote ${destination}\n`)

    if (options.failOn) {
      const failed = failOnTriggered(vulnerabilities, options.failOn)
      if (failed) {
        const count = vulnerabilities?.matches.filter((match) =>
          options.failOn === 'any'
            ? true
            : severityAtLeast(match.severity, options.failOn as Exclude<typeof options.failOn, null>),
        ).length
        process.stderr.write(
          `pigbom: failing because ${count ?? 'some'} vulnerabilit${count === 1 ? 'y' : 'ies'} meet --fail-on ${options.failOn}\n`,
        )
        process.exitCode = 3
      }
    }
  } finally {
    process.removeListener('SIGINT', interrupt)
  }
}

function severityAtLeast(severity: string, threshold: string): boolean {
  const order = ['unknown', 'info', 'low', 'medium', 'high', 'critical']
  const index = (value: string): number => {
    const found = order.indexOf(value)
    return found === -1 ? 0 : found
  }
  return index(severity) >= index(threshold)
}

async function handleDb(options: DbOptions): Promise<void> {
  if (options.action === 'update') {
    if (options.offline) throw new UsageError('db update requires network access; remove --offline')
    const result = await updateDatabase({ force: options.force })
    const meta = result.meta
    process.stdout.write(
      [
        `Database installed: ${result.directory}`,
        `  advisories: ${meta.totalRecords}`,
        `  built: ${meta.generatedAt}`,
        `  size: ${(result.bytes / 1024 / 1024).toFixed(2)} MiB${result.sha256 === 'cached' ? ' (already cached)' : ''}`,
        `  sha256: ${result.sha256 === 'cached' ? 'cached' : result.sha256}`,
        '',
        'Scans now use this database automatically; add --offline to guarantee no network access.',
        '',
      ].join('\n'),
    )
    return
  }
  if (options.action === 'path') {
    process.stdout.write(`${describeDatabase({ database: options.database, offline: options.offline })}\n`)
    return
  }
  const database = await resolveDatabase({ database: options.database, offline: options.offline })
  try {
    const meta = await databaseMeta(database)
    process.stdout.write(
      [
        `Source: ${describeDatabase({ database: options.database, offline: options.offline })}`,
        meta
          ? `Generated: ${meta.generatedAt}\nAdvisories: ${meta.totalRecords}\nMinimum client: ${meta.minClientVersion ?? '—'}`
          : 'Metadata unavailable (the database could not be loaded).',
        ...(meta
          ? [
              '',
              'Sources:',
              ...meta.sources.map(
                (source) => `  ${source.id.padEnd(10)} ${String(source.records).padStart(7)}  ${source.name}`,
              ),
              '',
              'Ecosystems:',
              ...Object.entries(meta.ecosystems).map(
                ([ecosystem, info]) => `  ${ecosystem.padEnd(12)} ${String(info?.records ?? 0).padStart(7)} advisories`,
              ),
            ]
          : []),
        '',
      ].join('\n'),
    )
  } finally {
    await database.close?.()
  }
}

async function main(): Promise<void> {
  const parsed = parseArgs(process.argv.slice(2))
  if (parsed.command === 'help') {
    process.stdout.write(HELP_TEXT)
    return
  }
  if (parsed.command === 'version') {
    process.stdout.write(`pigbom ${VERSION}\n`)
    return
  }
  if (parsed.command === 'db') {
    await handleDb(parsed)
    return
  }
  await handleScan(parsed)
}

main().catch((error: unknown) => {
  if (error instanceof UsageError) {
    process.stderr.write(`pigbom: ${error.message}\n\nRun "pigbom --help" for usage.\n`)
    process.exitCode = 2
    return
  }
  if (isScanError(error)) {
    process.stderr.write(`pigbom: scan failed (${error.code}): ${error.message}\n`)
    process.exitCode = 1
    return
  }
  process.stderr.write(`pigbom: ${error instanceof Error ? error.message : String(error)}\n`)
  process.exitCode = 1
})
