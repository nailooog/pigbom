/**
 * Vulnerability database resolution for the CLI.
 *
 * The GUI fetches sharded JSON over HTTP, and the CLI does the same: remote
 * sources are used directly, local directories are served through a short-lived
 * loopback HTTP server so the exact same client engine can be reused. Users who
 * want a fully offline full database can run `pigbom db update`, which downloads
 * the daily release asset once and caches it.
 */
import { createHash } from 'node:crypto'
import { createReadStream, createWriteStream, existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { homedir } from 'node:os'
import { dirname, join, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { Readable } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import type { ReadableStream as NodeReadableStream } from 'node:stream/web'
import type { VulnDbMeta } from '@/types'
import { gunzipChunks } from '@/core/archive/gzip'
import { TarParser, type TarSink } from '@/core/archive/tar'
import { loadVulnMeta } from '@/vuln'

/** Production database served by the deployed site (shards fetched on demand). */
export const PUBLISHED_DB_URL = 'https://nailooog.github.io/pigbom/data/vuln/'
/** Daily release asset produced by the sync-vulns workflow. */
export const RELEASE_ASSET_BASE = 'https://github.com/nailooog/pigbom/releases/download/vuln-db/'

export interface DatabaseHandle {
  dataUrl: string
  kind: 'remote' | 'local'
  /** Local directory when `kind === 'local'`. */
  directory: string | null
  close: (() => Promise<void>) | null
}

export interface DatabaseSelection {
  /** Explicit --db value (URL or directory). */
  database: string | null
  offline: boolean
}

export function cacheRoot(): string {
  const override = process.env.PIGBOM_CACHE_DIR?.trim()
  if (override) return resolve(override)
  return join(homedir(), '.cache', 'pigbom')
}

export function cachedDatabaseDir(): string {
  return join(cacheRoot(), 'vuln-db')
}

function isHttpUrl(value: string): boolean {
  return /^https?:\/\//i.test(value)
}

function ensureTrailingSlash(value: string): string {
  return value.endsWith('/') ? value : `${value}/`
}

function isDatabaseDirectory(directory: string): boolean {
  const metaPath = join(directory, 'meta.json')
  if (!existsSync(metaPath)) return false
  try {
    const meta = JSON.parse(readFileSync(metaPath, 'utf8')) as VulnDbMeta
    return meta.schema === 1 && typeof meta.generatedAt === 'string' && typeof meta.totalRecords === 'number'
  } catch {
    return false
  }
}

/** Candidate repository checkouts that may contain the committed seed database. */
function repositorySeedCandidates(): string[] {
  const candidates: string[] = []
  try {
    // Bundled CLI lives at <repo>/dist-cli/pigbom.mjs; source runs from <repo>/src/cli.
    const moduleDirectory = dirname(fileURLToPath(import.meta.url))
    candidates.push(resolve(moduleDirectory, '..', 'public', 'data', 'vuln'))
    candidates.push(resolve(moduleDirectory, '..', '..', 'public', 'data', 'vuln'))
  } catch {
    /* import.meta.url unavailable in exotic runtimes */
  }
  candidates.push(resolve(process.cwd(), 'public', 'data', 'vuln'))
  return candidates
}

export function findRepositorySeedDatabase(): string | null {
  for (const candidate of repositorySeedCandidates()) {
    if (isDatabaseDirectory(candidate)) return candidate
  }
  return null
}

/** Serve a local database directory over loopback HTTP for the shard client. */
export async function serveDatabaseDirectory(directory: string): Promise<{ dataUrl: string; close: () => Promise<void> }> {
  const root = resolve(directory)
  const server = createServer((request, response) => {
    const rawPath = (request.url ?? '/').split('?')[0] ?? '/'
    const path = decodeURIComponent(rawPath).replace(/^\/+/, '')
    const relative = path.startsWith('data/vuln/') ? path.slice('data/vuln/'.length) : path
    const filePath = resolve(root, relative)
    if (!filePath.startsWith(root + sep) && filePath !== root) {
      response.writeHead(403)
      response.end('forbidden')
      return
    }
    try {
      const stat = statSync(filePath)
      if (!stat.isFile()) throw new Error('not a file')
      response.writeHead(200, {
        'content-type': 'application/json; charset=utf-8',
        'content-length': stat.size,
        'cache-control': 'no-store',
      })
      createReadStream(filePath).pipe(response)
    } catch {
      response.writeHead(404)
      response.end('not found')
    }
  })
  await new Promise<void>((resolveListen, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => resolveListen())
  })
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('could not bind the local database server')
  return {
    dataUrl: `http://127.0.0.1:${address.port}/data/vuln/`,
    close: () => new Promise<void>((resolveClose) => server.close(() => resolveClose())),
  }
}

/** Resolve the active database according to CLI flags and local caches. */
export async function resolveDatabase(selection: DatabaseSelection): Promise<DatabaseHandle> {
  const explicit = selection.database?.trim() || null
  if (explicit) {
    if (isHttpUrl(explicit)) {
      return { dataUrl: ensureTrailingSlash(explicit), kind: 'remote', directory: null, close: null }
    }
    const directory = resolve(explicit)
    if (!isDatabaseDirectory(directory)) {
      throw new Error(`"${explicit}" is not a Pig BOM vulnerability database directory (meta.json missing or invalid)`)
    }
    const served = await serveDatabaseDirectory(directory)
    return { dataUrl: served.dataUrl, kind: 'local', directory, close: served.close }
  }

  const cached = cachedDatabaseDir()
  if (isDatabaseDirectory(cached)) {
    const served = await serveDatabaseDirectory(cached)
    return { dataUrl: served.dataUrl, kind: 'local', directory: cached, close: served.close }
  }

  if (selection.offline) {
    const seed = findRepositorySeedDatabase()
    if (seed) {
      const served = await serveDatabaseDirectory(seed)
      return { dataUrl: served.dataUrl, kind: 'local', directory: seed, close: served.close }
    }
    throw new Error(
      'no local vulnerability database found. Run "pigbom db update" first, or pass --db <dir>, or drop --offline to use the published online database.',
    )
  }

  return { dataUrl: PUBLISHED_DB_URL, kind: 'remote', directory: null, close: null }
}

/** Human-readable description of the active database without fetching it. */
export function describeDatabase(selection: DatabaseSelection): string {
  const explicit = selection.database?.trim() || null
  if (explicit) {
    if (isHttpUrl(explicit)) return `remote ${ensureTrailingSlash(explicit)}`
    const directory = resolve(explicit)
    return `local ${directory}${isDatabaseDirectory(directory) ? '' : ' (missing/invalid meta.json)'}`
  }
  const cached = cachedDatabaseDir()
  if (isDatabaseDirectory(cached)) return `local cache ${cached}`
  if (selection.offline) {
    const seed = findRepositorySeedDatabase()
    return seed ? `committed seed ${seed}` : 'offline (no database available)'
  }
  return `remote ${PUBLISHED_DB_URL}`
}

/** Load database metadata for `db info` / scan headers. */
export async function databaseMeta(handle: DatabaseHandle): Promise<VulnDbMeta | null> {
  return loadVulnMeta(handle.dataUrl)
}

function sha256File(path: string): Promise<string> {
  return new Promise((resolveHash, reject) => {
    const hash = createHash('sha256')
    createReadStream(path)
      .on('data', (chunk) => hash.update(chunk))
      .on('error', reject)
      .on('end', () => resolveHash(hash.digest('hex')))
  })
}

function safeTarPath(entryPath: string): string | null {
  const normalized = entryPath.replace(/\\/g, '/').replace(/^\.\//, '')
  if (!normalized || normalized.startsWith('/')) return null
  const segments = normalized.split('/')
  if (segments.some((segment) => segment === '..' || segment === '')) return null
  return segments.join(sep)
}

/** Extract a gzip-compressed tar database asset without third-party helpers. */
async function extractDatabaseTarball(bytes: Uint8Array, targetDirectory: string): Promise<number> {
  mkdirSync(targetDirectory, { recursive: true })
  let extracted = 0
  let currentPath: string | null = null
  let currentChunks: Uint8Array[] = []
  const sink: TarSink = {
    onEntry(path: string): boolean {
      currentPath = safeTarPath(path)
      currentChunks = []
      return currentPath !== null
    },
    onData(chunk: Uint8Array): void {
      currentChunks.push(chunk)
    },
    onEntryEnd(): void {
      if (!currentPath) return
      const destination = join(targetDirectory, currentPath)
      mkdirSync(dirname(destination), { recursive: true })
      writeFileSync(destination, Buffer.concat(currentChunks.map((chunk) => Buffer.from(chunk))))
      extracted += 1
      currentPath = null
      currentChunks = []
    },
    onWarning(): void {
      /* non-fatal; verification below rejects an incomplete database */
    },
  }
  const parser = new TarParser(sink, 512 * 1024 * 1024)
  const blob = new Blob([Uint8Array.from(bytes)])
  for await (const chunk of gunzipChunks(blob, undefined)) parser.push(chunk)
  parser.end()
  return extracted
}

async function downloadToFile(url: string, destination: string): Promise<void> {
  const response = await fetch(url, { redirect: 'follow' })
  if (!response.ok || !response.body) {
    throw new Error(`HTTP ${response.status} downloading ${url}`)
  }
  await pipeline(Readable.fromWeb(response.body as unknown as NodeReadableStream), createWriteStream(destination))
}

export interface UpdateDatabaseResult {
  directory: string
  meta: VulnDbMeta
  bytes: number
  sha256: string
}

/**
 * Download and install the latest published vulnerability database.
 *
 * The sync workflow publishes `vuln-db.tar.gz` plus a `.sha256` checksum on the
 * `vuln-db` GitHub release; until that first run exists the command reports a
 * clear error instead of caching a broken database.
 */
export async function updateDatabase(options: { force?: boolean } = {}): Promise<UpdateDatabaseResult> {
  const target = cachedDatabaseDir()
  if (!options.force && isDatabaseDirectory(target)) {
    const meta = JSON.parse(readFileSync(join(target, 'meta.json'), 'utf8')) as VulnDbMeta
    return { directory: target, meta, bytes: 0, sha256: 'cached' }
  }
  const root = cacheRoot()
  mkdirSync(root, { recursive: true })
  const downloadPath = join(root, 'vuln-db.tar.gz.download')
  const checksumPath = join(root, 'vuln-db.tar.gz.sha256.download')
  const temporaryDirectory = join(root, `vuln-db.tmp-${process.pid}`)
  const archiveUrl = `${RELEASE_ASSET_BASE}vuln-db.tar.gz`
  try {
    await downloadToFile(`${archiveUrl}`, downloadPath).catch((error: unknown) => {
      const message = error instanceof Error ? error.message : String(error)
      throw new Error(
        `could not download the published database (${message}). ` +
          'The daily "Sync vulnerability data" workflow publishes this release asset; run it once, or use --offline with the committed seed database.',
      )
    })
    try {
      await downloadToFile(`${archiveUrl}.sha256`, checksumPath)
    } catch {
      writeFileSync(checksumPath, '')
    }
    const actual = await sha256File(downloadPath)
    const expectedFile = existsSync(checksumPath) ? readFileSync(checksumPath, 'utf8').trim() : ''
    const expected = expectedFile.split(/\s+/)[0]?.toLowerCase() ?? ''
    if (expected && expected !== actual) {
      throw new Error(`database checksum mismatch (expected ${expected.slice(0, 16)}…, got ${actual.slice(0, 16)}…)`)
    }
    const archiveBytes = readFileSync(downloadPath)
    rmSync(temporaryDirectory, { recursive: true, force: true })
    const extracted = await extractDatabaseTarball(new Uint8Array(archiveBytes), temporaryDirectory)
    if (!isDatabaseDirectory(temporaryDirectory)) {
      throw new Error('downloaded database is incomplete (meta.json missing)')
    }
    const meta = JSON.parse(readFileSync(join(temporaryDirectory, 'meta.json'), 'utf8')) as VulnDbMeta
    rmSync(target, { recursive: true, force: true })
    renameSync(temporaryDirectory, target)
    writeFileSync(
      join(root, 'source.json'),
      `${JSON.stringify({ url: archiveUrl, sha256: actual, bytes: archiveBytes.length, extractedFiles: extracted, installedAt: new Date().toISOString() }, null, 2)}\n`,
    )
    return { directory: target, meta, bytes: archiveBytes.length, sha256: actual }
  } finally {
    rmSync(downloadPath, { force: true })
    rmSync(checksumPath, { force: true })
    rmSync(temporaryDirectory, { recursive: true, force: true })
  }
}
