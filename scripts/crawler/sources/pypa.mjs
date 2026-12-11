/**
 * Source 5 — PyPA advisory database
 * (https://github.com/pypa/advisory-database).
 *
 * The repository stores one OSV YAML document per advisory under `vulns/`
 * (PYSEC-* ids with CVE/GHSA aliases and ECOSYSTEM ranges).  Records are parsed
 * with the `yaml` package and passed through unchanged.
 *
 * License: CC0-1.0.
 */

import { parse as parseYaml } from 'yaml'
import { childLogger } from '../lib/log.mjs'
import { fetchBuffer } from '../lib/http.mjs'
import { forEachTarGzEntry } from '../lib/tar.mjs'

export const id = 'pypa'
export const kind = 'advisory'
export const info = {
  id: 'pypa',
  name: 'PyPA Advisory Database',
  url: 'https://github.com/pypa/advisory-database',
  license: 'CC-BY-4.0',
}

const TARBALL = 'https://codeload.github.com/pypa/advisory-database/tar.gz/refs/heads/main'

/** Async generator of PyPA advisories (OSV YAML). */
export async function* crawl(ctx) {
  const log = ctx.log ?? childLogger('pypa')
  const buffer = await fetchBuffer(TARBALL, {
    label: 'pypa:tarball',
    timeoutMs: 180_000,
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
        raw = parseYaml(data.toString('utf8'))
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
    { filter: (name) => /\/vulns\/(?:[^/]+\/)?[^/]+\.ya?ml$/.test(name) },
  )
  let count = 0
  for (const record of records) {
    if (ctx.maxRecords && ctx.emitted >= ctx.maxRecords) break
    ctx.emitted += 1
    count += 1
    yield record
  }
  log.info('pypa.done', { records: count, invalid, bytes: buffer.length })
}
