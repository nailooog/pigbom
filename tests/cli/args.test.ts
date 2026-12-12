import { describe, expect, it } from 'vitest'
import { parseArgs, UsageError } from '@/cli/args'
import { failOnTriggered } from '@/cli/report'
import type { VulnQueryResult } from '@/types'

describe('CLI argument parsing', () => {
  it('parses scan paths and defaults', () => {
    const parsed = parseArgs(['scan', './project'])
    expect(parsed.command).toBe('scan')
    if (parsed.command !== 'scan') throw new Error('expected scan')
    expect(parsed.paths).toEqual(['./project'])
    expect(parsed.format).toBe('text')
    expect(parsed.vulner).toBe(true)
    expect(parsed.includeDev).toBe(true)
    expect(parsed.includeInstalled).toBe(false)
    expect(parsed.failOn).toBeNull()
  })

  it('treats shorthand paths as scan', () => {
    const parsed = parseArgs(['./service.zip', '--no-vuln', '-f', 'cyclonedx', '-o', 'out.json'])
    if (parsed.command !== 'scan') throw new Error('expected scan')
    expect(parsed.paths).toEqual(['./service.zip'])
    expect(parsed.vulner).toBe(false)
    expect(parsed.format).toBe('cyclonedx')
    expect(parsed.output).toBe('out.json')
  })

  it('parses database and safety flags', () => {
    const parsed = parseArgs([
      'scan',
      '.',
      '--offline',
      '--db',
      './db',
      '--fail-on',
      'high',
      '--no-dev',
      '--include-installed',
      '--max-files',
      '100',
      '--max-bytes',
      '2048',
      '--max-components',
      '50',
    ])
    if (parsed.command !== 'scan') throw new Error('expected scan')
    expect(parsed.offline).toBe(true)
    expect(parsed.database).toBe('./db')
    expect(parsed.failOn).toBe('high')
    expect(parsed.includeDev).toBe(false)
    expect(parsed.includeInstalled).toBe(true)
    expect(parsed.maxFiles).toBe(100)
    expect(parsed.maxBytes).toBe(2048)
    expect(parsed.maxComponents).toBe(50)
  })

  it('parses db subcommands', () => {
    expect(parseArgs(['db', 'update', '--force'])).toMatchObject({ command: 'db', action: 'update', force: true })
    expect(parseArgs(['db', 'path', '--offline'])).toMatchObject({ command: 'db', action: 'path', offline: true })
    expect(parseArgs(['db'])).toMatchObject({ command: 'db', action: 'info' })
  })

  it('parses help and version', () => {
    expect(parseArgs(['--help'])).toEqual({ command: 'help' })
    expect(parseArgs(['version'])).toEqual({ command: 'version' })
    expect(parseArgs([])).toEqual({ command: 'help' })
  })

  it('rejects invalid input', () => {
    expect(() => parseArgs(['scan'])).toThrow(UsageError)
    expect(() => parseArgs(['scan', '.', '--bogus'])).toThrow(UsageError)
    expect(() => parseArgs(['scan', '.', '--format', 'xml'])).toThrow(UsageError)
    expect(() => parseArgs(['scan', '.', '--fail-on', 'severe'])).toThrow(UsageError)
    expect(() => parseArgs(['scan', '.', '--db'])).toThrow(UsageError)
    expect(() => parseArgs(['scan', '.', '--max-files', '0'])).toThrow(UsageError)
  })
})

describe('CLI --fail-on evaluation', () => {
  function result(severity: VulnQueryResult['matches'][number]['severity']): VulnQueryResult {
    return {
      matches: [
        {
          ref: 'pkg:npm/x@1.0.0',
          componentName: 'x',
          componentVersion: '1.0.0',
          ecosystem: 'npm',
          direct: true,
          matchedVersion: '1.0.0',
          severity,
          vuln: {
            id: 'GHSA-test',
            aliases: [],
            severity,
            affected: [],
            references: [],
            sources: ['osv'],
          },
        },
      ],
      meta: null,
      warnings: [],
      stats: { requestedShards: 1, fetchedShards: 1, cacheHits: 0, durationMs: 1, matchedPackages: 1, matchedVulnerabilities: 1 },
    }
  }

  it('triggers at or above the threshold', () => {
    expect(failOnTriggered(result('critical'), 'high')).toBe(true)
    expect(failOnTriggered(result('high'), 'high')).toBe(true)
    expect(failOnTriggered(result('medium'), 'high')).toBe(false)
    expect(failOnTriggered(result('critical'), 'any')).toBe(true)
    expect(failOnTriggered(result('critical'), null)).toBe(false)
    expect(failOnTriggered({ ...result('critical'), matches: [] }, 'any')).toBe(false)
  })
})
