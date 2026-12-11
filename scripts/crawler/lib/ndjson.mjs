/**
 * NDJSON (newline delimited JSON) helpers plus deterministic JSON output.
 *
 * The crawler keeps intermediate records as NDJSON under `.crawl-output/`
 * (gitignored) so the build step can stream them without holding everything in
 * memory and CI can inspect/compare runs easily.
 */

import { createReadStream, createWriteStream } from 'node:fs'
import { mkdir, stat, rm } from 'node:fs/promises'
import readline from 'node:readline'
import path from 'node:path'

/** Recursively make a directory. */
export async function ensureDir(dir) {
  await mkdir(dir, { recursive: true })
}

/** True when the path exists. */
export async function pathExists(target) {
  try {
    await stat(target)
    return true
  } catch {
    return false
  }
}

/** Remove a file or directory if it exists. */
export async function removePath(target) {
  await rm(target, { recursive: true, force: true })
}

/** File size in bytes (0 when missing). */
export async function fileSize(target) {
  try {
    const info = await stat(target)
    return info.size
  } catch {
    return 0
  }
}

/**
 * Write an iterable/async-iterable of JSON objects as NDJSON.
 * Returns the number of records written.
 */
export async function writeNdjson(filePath, records) {
  await ensureDir(path.dirname(filePath))
  const stream = createWriteStream(filePath, { encoding: 'utf8' })
  let count = 0
  try {
    for await (const record of records) {
      if (record === undefined || record === null) continue
      stream.write(`${JSON.stringify(record)}\n`)
      count += 1
      if (stream.writableNeedDrain) {
        await new Promise((resolve) => stream.once('drain', resolve))
      }
    }
  } finally {
    await new Promise((resolve, reject) => {
      stream.end((error) => (error ? reject(error) : resolve()))
    })
  }
  return count
}

/** Iterate the JSON records of an NDJSON file as an async generator. */
export async function* readNdjson(filePath) {
  const stream = createReadStream(filePath, { encoding: 'utf8' })
  const lines = readline.createInterface({ input: stream, crlfDelay: Infinity })
  try {
    for await (const line of lines) {
      const trimmed = line.trim()
      if (!trimmed) continue
      try {
        yield JSON.parse(trimmed)
      } catch {
        // Corrupt line: skip rather than aborting the whole build.
        continue
      }
    }
  } finally {
    lines.close()
    stream.destroy()
  }
}

/** Recursively sort object keys so JSON output is byte-for-byte deterministic. */
export function sortKeysDeep(value) {
  if (Array.isArray(value)) return value.map((item) => sortKeysDeep(item))
  if (value && typeof value === 'object') {
    const result = {}
    for (const key of Object.keys(value).sort()) {
      result[key] = sortKeysDeep(value[key])
    }
    return result
  }
  return value
}

/** Deterministic (stable key order) JSON serialization. */
export function stableJson(value, space) {
  return JSON.stringify(sortKeysDeep(value), null, space)
}
