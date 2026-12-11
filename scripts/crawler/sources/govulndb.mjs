/**
 * Source 4 — Go vulnerability database (https://vuln.go.dev).
 *
 * Downloads the golang/vulndb codeload tarball and reads the pre-generated OSV
 * documents under `data/osv/*.json`.  Each document already uses the OSV
 * schema with `ecosystem: "Go"`, so it is passed through with only the source
 * tag changed.
 *
 * License: CC-BY-4.0.
 */

import { childLogger } from '../lib/log.mjs'
import { fetchBuffer } from '../lib/http.mjs'
import { forEachTarGzEntry } from '../lib/tar.mjs'

export const id = 'govulndb'
export const kind = 'advisory'
export const info = {
  id: 'govulndb',
  name: 'Go Vulnerability Database',
  url: 'https://vuln.go.dev',
  license: 'CC-BY-4.0',
}

const TARBALL = 'https://codeload.github.com/golang/vulndb/tar.gz/refs/heads/master'

/** Async generator of Go vulndb OSV records. */
export async function* crawl(ctx) {
  const log = ctx.log ?? childLogger('govulndb')
  const buffer = await fetchBuffer(TARBALL, {
    label: 'govulndb:tarball',
    timeoutMs: 300_000,
    retries: 3,
    cacheMaxAgeMs: ctx.cacheMaxAgeMs,
    signal: ctx.signal,
  })
  const records = []
  let invalid = 0
  forEachTarGzEntry(
    buffer,
    (name, data) => {
      if (ctx.maxRecords && ctx.emitted + records.length >= ctx.maxRecords) return false
      let raw
      try {
        raw = JSON.parse(data.toString('utf8'))
      } catch {
        invalid += 1
        return undefined
      }
      if (!raw || typeof raw !== 'object' || !raw.id) {
        invalid += 1
        return undefined
      }
      records.push(raw)
      return undefined
    },
    { filter: (name) => /\/data\/osv\/[^/]+\.json$/.test(name) },
  )
  let count = 0
  for (const record of records) {
    if (ctx.maxRecords && ctx.emitted >= ctx.maxRecords) break
    ctx.emitted += 1
    count += 1
    yield record
  }
  log.info('govulndb.done', { records: count, invalid, bytes: buffer.length })
}
