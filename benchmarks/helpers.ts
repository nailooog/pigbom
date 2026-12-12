/**
 * Shared helpers for the benchmark suites: project manifest loading, archive
 * materialization and a tiny static server for the committed vulnerability DB.
 */
import { createServer, type Server } from 'node:http'
import { createReadStream, readFileSync, statSync } from 'node:fs'
import { extname, join, normalize, resolve } from 'node:path'
import type { BomComponent, Ecosystem } from '@/types'
import { buildPurl, purlTypeFor } from '@/core/purl'

export interface BenchProject {
  id: string
  name: string
  repo: string | null
  ref: string | null
  ecosystem: string
  manifests: string
  url: string | null
  archive: string
  localPath?: string
  bytes: number
  sha256: string
  expectedEcosystems: Ecosystem[]
  notes: string
}

export interface ProjectArchive {
  project: BenchProject
  bytes: Uint8Array
  fileName: string
  path: string
}

export function loadProjects(root = process.cwd()): BenchProject[] {
  const manifest = JSON.parse(readFileSync(join(root, 'benchmarks', 'projects.json'), 'utf8')) as { projects: BenchProject[] }
  return manifest.projects
}

export function readProjectArchive(project: BenchProject, root = process.cwd()): ProjectArchive {
  const path = project.localPath ? join(root, project.localPath) : join(root, '.bench-cache', project.archive)
  if (!statSync(path, { throwIfNoEntry: false })) {
    throw new Error(`missing benchmark archive ${path}; run: npm run bench:prepare`)
  }
  return {
    project,
    bytes: readFileSync(path),
    fileName: project.localPath ? project.localPath.split('/').pop() ?? project.archive : project.archive,
    path,
  }
}

const MIME: Record<string, string> = {
  '.json': 'application/json; charset=utf-8',
}

/** Serve `public/data/vuln` over localhost for the client vulnerability engine. */
export async function startVulnDataServer(root = process.cwd()): Promise<{ baseUrl: string; close: () => Promise<void>; server: Server }> {
  const dataRoot = resolve(root, 'public', 'data', 'vuln')
  const server = createServer((request, response) => {
    const rawPath = (request.url ?? '/').split('?')[0] ?? '/'
    const normalizedPath = decodeURIComponent(rawPath).replace(/^\/+/, '')
    const relative = normalizedPath.startsWith('data/vuln/') ? normalizedPath.slice('data/vuln/'.length) : normalizedPath
    const filePath = normalize(join(dataRoot, relative))
    if (!filePath.startsWith(dataRoot)) {
      response.writeHead(403)
      response.end()
      return
    }
    try {
      const stat = statSync(filePath)
      if (!stat.isFile()) throw new Error('not a file')
      response.writeHead(200, {
        'content-type': MIME[extname(filePath)] ?? 'application/octet-stream',
        'content-length': stat.size,
        'cache-control': 'no-store',
      })
      createReadStream(filePath).pipe(response)
    } catch {
      response.writeHead(404)
      response.end()
    }
  })
  await new Promise<void>((resolveListen, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => resolveListen())
  })
  const address = server.address()
  if (address === null || typeof address === 'string') throw new Error('failed to bind vulnerability data server')
    const baseUrl = `http://127.0.0.1:${address.port}/data/vuln/`
  return {
    baseUrl,
    server,
    close: () => new Promise<void>((resolveClose) => server.close(() => resolveClose())),
  }
}

/** Build a minimal real-package component for vulnerability detection checks. */
export function packageComponent(
  ecosystem: Ecosystem,
  fullName: string,
  version: string,
): BomComponent {
  let namespace: string | undefined
  let name = fullName
  if (ecosystem === 'maven' || ecosystem === 'composer') {
    const separator = ecosystem === 'maven' ? ':' : '/'
    const index = fullName.lastIndexOf(separator)
    if (index > 0) {
      namespace = fullName.slice(0, index)
      name = fullName.slice(index + 1)
    }
  } else if (ecosystem === 'golang') {
    const index = fullName.lastIndexOf('/')
    if (index > 0) {
      namespace = fullName.slice(0, index)
      name = fullName.slice(index + 1)
    }
  }
  const purl = buildPurl({ type: purlTypeFor(ecosystem), namespace, name, version })
  return {
    ref: purl,
    purl,
    type: ecosystem,
    namespace,
    name,
    version,
    scope: 'required',
    direct: true,
    dev: false,
    optional: false,
    licenses: [],
    source: { manifest: 'benchmark', resolvedBy: 'lockfile' },
  }
}

export function median(values: readonly number[]): number {
  if (values.length === 0) return 0
  const sorted = [...values].sort((a, b) => a - b)
  const middle = Math.floor(sorted.length / 2)
  return sorted.length % 2 === 0 ? (sorted[middle - 1]! + sorted[middle]!) / 2 : sorted[middle]!
}

export function megabytes(bytes: number): number {
  return Math.round((bytes / (1024 * 1024)) * 100) / 100
}

export function heapSnapshot(): { rssMb: number; heapMb: number } {
  const usage = process.memoryUsage()
  return {
    rssMb: Math.round((usage.rss / 1024 / 1024) * 10) / 10,
    heapMb: Math.round((usage.heapUsed / 1024 / 1024) * 10) / 10,
  }
}

export function tryGc(): void {
  const collect = (globalThis as { gc?: () => void }).gc
  if (typeof collect === 'function') {
    try {
      collect()
    } catch {
      /* ignore */
    }
  }
}
