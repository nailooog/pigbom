/**
 * Command-line argument parsing for the Pig BOM CLI.
 *
 * The parser is intentionally dependency-free and strict: unknown flags are
 * reported instead of being silently ignored so CI typos cannot produce a
 * different scan than intended.
 */
import type { Severity } from '@/types'

export type CliCommand = 'scan' | 'db' | 'help' | 'version'
export type OutputFormat = 'text' | 'json' | 'cyclonedx' | 'spdx' | 'csv'
export type FailOn = Severity | 'any'

export interface CommonOptions {
  quiet: boolean
  verbose: boolean
}

export interface ScanOptions {
  command: 'scan'
  paths: string[]
  format: OutputFormat
  output: string | null
  vulner: boolean
  failOn: FailOn | null
  includeDev: boolean
  includeInstalled: boolean
  database: string | null
  offline: boolean
  maxFiles: number | null
  maxBytes: number | null
  maxComponents: number | null
  quiet: boolean
  verbose: boolean
}

export interface DbOptions extends CommonOptions {
  command: 'db'
  action: 'update' | 'info' | 'path'
  force: boolean
  database: string | null
  offline: boolean
}

export type ParsedArgs = ScanOptions | DbOptions | { command: 'help' } | { command: 'version' }

export class UsageError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'UsageError'
  }
}

const FORMATS: readonly OutputFormat[] = ['text', 'json', 'cyclonedx', 'spdx', 'csv']
const SEVERITIES: readonly FailOn[] = ['critical', 'high', 'medium', 'low', 'info', 'any']

function parsePositiveInteger(value: string, flag: string): number {
  const parsed = Number.parseInt(value, 10)
  if (!Number.isFinite(parsed) || parsed <= 0) throw new UsageError(`${flag} expects a positive integer`)
  return parsed
}

function takeValue(argv: string[], index: number, flag: string): string {
  const value = argv[index + 1]
  if (value === undefined || value.startsWith('-')) throw new UsageError(`${flag} requires a value`)
  return value
}

/** Parse `process.argv.slice(2)` into a command description. */
export function parseArgs(argv: string[]): ParsedArgs {
  if (argv.length === 0) return { command: 'help' }
  const [first, ...rest] = argv
  if (first === '--help' || first === '-h' || first === 'help') return { command: 'help' }
  if (first === '--version' || first === '-v' || first === 'version') return { command: 'version' }
  if (first === 'db') {
    return parseDbArgs(rest)
  }
  if (first === 'scan') {
    return parseScanArgs(rest)
  }
  // Convenience: `pigbom ./project` behaves like `pigbom scan ./project`.
  return parseScanArgs(argv)
}

function parseDbArgs(argv: string[]): DbOptions {
  let action: DbOptions['action'] = 'info'
  let force = false
  let database: string | null = null
  let offline = false
  let quiet = false
  let verbose = false
  let paths = 0
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index] as string
    if (arg === '--help' || arg === '-h') return { ...baseDb(), action: 'info', force: false, database: null, offline: false, quiet: false, verbose: false }
    if (arg === '--force') force = true
    else if (arg === '--offline') offline = true
    else if (arg === '--quiet') quiet = true
    else if (arg === '--verbose') verbose = true
    else if (arg === '--db') {
      database = takeValue(argv, index, '--db')
      index += 1
    } else if (arg.startsWith('-')) throw new UsageError(`unknown option for "db": ${arg}`)
    else {
      if (paths > 0) throw new UsageError('db accepts a single action: update, info or path')
      if (arg !== 'update' && arg !== 'info' && arg !== 'path') throw new UsageError(`unknown db action: ${arg}`)
      action = arg
      paths += 1
    }
  }
  return { ...baseDb(), action, force, database, offline, quiet, verbose }
}

function baseDb(): DbOptions {
  return { command: 'db', action: 'info', force: false, database: null, offline: false, quiet: false, verbose: false }
}

function parseScanArgs(argv: string[]): ScanOptions {
  const options: ScanOptions = {
    command: 'scan',
    paths: [],
    format: 'text',
    output: null,
    vulner: true,
    failOn: null,
    includeDev: true,
    includeInstalled: false,
    database: null,
    offline: false,
    maxFiles: null,
    maxBytes: null,
    maxComponents: null,
    quiet: false,
    verbose: false,
  }
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index] as string
    if (arg === '--help' || arg === '-h') return { ...options, paths: [], format: 'text' }
    if (arg === '--no-vuln') options.vulner = false
    else if (arg === '--include-dev') options.includeDev = true
    else if (arg === '--no-dev') options.includeDev = false
    else if (arg === '--include-installed') options.includeInstalled = true
    else if (arg === '--offline') options.offline = true
    else if (arg === '--quiet') options.quiet = true
    else if (arg === '--verbose') options.verbose = true
    else if (arg === '-f' || arg === '--format') {
      const value = takeValue(argv, index, arg) as OutputFormat
      if (!FORMATS.includes(value)) throw new UsageError(`--format must be one of: ${FORMATS.join(', ')}`)
      options.format = value
      index += 1
    } else if (arg === '-o' || arg === '--output') {
      options.output = takeValue(argv, index, arg)
      index += 1
    } else if (arg === '--db') {
      options.database = takeValue(argv, index, arg)
      index += 1
    } else if (arg === '--fail-on') {
      const value = takeValue(argv, index, arg) as FailOn
      if (!SEVERITIES.includes(value)) throw new UsageError(`--fail-on must be one of: ${SEVERITIES.join(', ')}`)
      options.failOn = value
      index += 1
    } else if (arg === '--max-files') {
      options.maxFiles = parsePositiveInteger(takeValue(argv, index, arg), arg)
      index += 1
    } else if (arg === '--max-bytes') {
      options.maxBytes = parsePositiveInteger(takeValue(argv, index, arg), arg)
      index += 1
    } else if (arg === '--max-components') {
      options.maxComponents = parsePositiveInteger(takeValue(argv, index, arg), arg)
      index += 1
    } else if (arg.startsWith('-')) {
      throw new UsageError(`unknown option: ${arg}`)
    } else {
      options.paths.push(arg)
    }
  }
  if (options.paths.length === 0) throw new UsageError('scan requires at least one path (directory or archive)')
  return options
}

export const HELP_TEXT = `Pig BOM — client-side SBOM and vulnerability scanner (CLI)

Usage:
  pigbom scan <path...> [options]     Scan directories, archives or manifest files
  pigbom <path...> [options]          Shorthand for "pigbom scan"
  pigbom db update [--force]          Download the published offline vulnerability DB
  pigbom db info                      Show the active vulnerability database
  pigbom db path                      Print the active database source
  pigbom --version | --help

Scan options:
  -f, --format <text|json|cyclonedx|spdx|csv>   Output format (default: text)
  -o, --output <file>                           Write output to a file instead of stdout
      --no-vuln                                 Skip vulnerability matching
      --fail-on <critical|high|medium|low|info|any>  Exit 3 when a match is found
      --no-dev                                  Exclude development dependencies
      --include-installed                       Also scan installed package trees
      --offline                                 Use a local database only (no network)
      --db <dir|url>                            Use a specific database directory or URL
      --max-files <n>                           File/extraction cap
      --max-bytes <n>                           Uncompressed byte cap
      --max-components <n>                      Component cap
      --quiet                                   Suppress progress output
      --verbose                                 More detail on stderr

Database resolution (in order):
  1. --db <dir|url>
  2. cached copy from "pigbom db update" (~/.cache/pigbom/vuln-db)
  3. committed seed database in a repository checkout (--offline only)
  4. the daily published database at https://nailooog.github.io/pigbom/data/vuln/

Examples:
  pigbom scan ./my-project
  pigbom scan ./service.zip --format cyclonedx --output sbom.cdx.json
  pigbom scan ./repo --no-vuln --format json
  pigbom scan . --fail-on high
  pigbom db update && pigbom scan ./project --offline
`
