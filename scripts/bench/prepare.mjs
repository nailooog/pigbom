#!/usr/bin/env node
/**
 * Download and verify the pinned real-world project archives used by the
 * Pig BOM benchmark. Archives are cached under `.bench-cache/` (gitignored);
 * the checksums in `benchmarks/projects.json` guarantee reproducibility.
 *
 * Usage: node scripts/bench/prepare.mjs [--project <id>] [--force]
 */
import { createHash } from 'node:crypto'
import { createReadStream, createWriteStream, existsSync, mkdirSync, readFileSync, renameSync, statSync, unlinkSync } from 'node:fs'
import { pipeline } from 'node:stream/promises'
import { Readable } from 'node:stream'
import { dirname, join } from 'node:path'

const root = process.cwd()
const cacheDir = join(root, '.bench-cache')
const projectsFile = join(root, 'benchmarks', 'projects.json')
const args = process.argv.slice(2)
const force = args.includes('--force')
const projectFilter = args.includes('--project') ? args[args.indexOf('--project') + 1] : null

const { projects } = JSON.parse(readFileSync(projectsFile, 'utf8'))
const selected = projects.filter((project) => !projectFilter || project.id === projectFilter)

mkdirSync(cacheDir, { recursive: true })

function sha256File(path) {
  return new Promise((resolve, reject) => {
    const hash = createHash('sha256')
    createReadStream(path)
      .on('data', (chunk) => hash.update(chunk))
      .on('error', reject)
      .on('end', () => resolve(hash.digest('hex')))
  })
}

async function download(project, destination) {
  const temporary = `${destination}.part`
  const response = await fetch(project.url, { redirect: 'follow' })
  if (!response.ok || !response.body) {
    throw new Error(`${project.id}: HTTP ${response.status} downloading ${project.url}`)
  }
  await pipeline(Readable.fromWeb(response.body), createWriteStream(temporary))
  renameSync(temporary, destination)
}

const rows = []
let failures = 0
for (const project of selected) {
  if (project.localPath) {
    const path = join(root, project.localPath)
    const actual = existsSync(path) ? await sha256File(path) : null
    const size = actual ? statSync(path).size : 0
    rows.push({ id: project.id, cached: actual !== null, bytes: size, hash: actual, local: true })
    if (actual === null || actual !== project.sha256) {
      failures += 1
      console.error(`MISSING/CHANGED local archive: ${project.localPath}`)
    }
    continue
  }
  const destination = join(cacheDir, project.archive)
  let hash = existsSync(destination) ? await sha256File(destination) : null
  if (hash !== project.sha256 || force) {
    if (existsSync(destination)) unlinkSync(destination)
    process.stdout.write(`downloading ${project.id} (${(project.bytes / 1024 / 1024).toFixed(1)} MiB) ... `)
    try {
      await download(project, destination)
    } catch (error) {
      failures += 1
      console.error(`\nFAILED ${project.id}: ${error.message}`)
      continue
    }
    hash = await sha256File(destination)
    console.log(hash === project.sha256 ? 'verified' : 'CHECKSUM MISMATCH')
  }
  if (hash !== project.sha256) {
    failures += 1
    console.error(`${project.id}: sha256 mismatch (expected ${project.sha256.slice(0, 16)}…, got ${hash?.slice(0, 16) ?? 'missing'}…)`)
    continue
  }
  rows.push({ id: project.id, cached: true, bytes: statSync(destination).size, hash, local: false })
}

const total = rows.reduce((sum, row) => sum + row.bytes, 0)
for (const row of rows) {
  console.log(`${row.id.padEnd(14)} ${(row.bytes / 1024 / 1024).toFixed(2).padStart(8)} MiB  ${row.hash?.slice(0, 16) ?? '-'}  ${row.local ? 'bundled' : 'cached'}`)
}
console.log(`\n${rows.length} archives, ${(total / 1024 / 1024).toFixed(1)} MiB total`)
if (failures > 0) {
  console.error(`${failures} archive(s) failed verification; benchmark may be incomplete.`)
  process.exit(1)
}
