/**
 * Source 6 — RubySec ruby-advisory-db
 * (https://github.com/rubysec/ruby-advisory-db).
 *
 * Advisories are YAML documents under `gems/<gem>/<id>.yaml` with fields such
 * as `gem`, `cve`, `ghsa`, `title`, `date`, `description`, `cvss_v2`,
 * `cvss_v3`, `patched_versions`, `unaffected_versions` and `related`.  They are
 * converted to OSV-ish ECOSYSTEM ranges for the `gem` ecosystem.
 *
 * License: CC0-1.0 (per advisory).
 */

import path from 'node:path'
import { parse as parseYaml } from 'yaml'
import { childLogger } from '../lib/log.mjs'
import { fetchBuffer } from '../lib/http.mjs'
import { forEachTarGzEntry } from '../lib/tar.mjs'
import { rangesFromPatchedRequirements } from '../lib/requirements.mjs'

export const id = 'rubysec'
export const kind = 'advisory'
export const info = {
  id: 'rubysec',
  name: 'RubySec Advisory Database',
  url: 'https://github.com/rubysec/ruby-advisory-db',
  license: 'Public domain dedication with OSVDB carve-out',
}

const TARBALL = 'https://codeload.github.com/rubysec/ruby-advisory-db/tar.gz/refs/heads/master'

function asArray(value) {
  if (Array.isArray(value)) return value
  if (value === undefined || value === null || value === '') return []
  return [value]
}

/** Convert one RubySec YAML advisory to OSV-ish form. */
export function convertRubySec(document, { gemName, fileId }) {
  if (!document || typeof document !== 'object') return null
  const packageName = String(document.gem ?? gemName ?? '').trim()
  if (!packageName) return null
  const cves = asArray(document.cve).map(String).filter((cve) => /^CVE-\d{4}-\d+$/i.test(cve) || /^\d{4}-\d+$/.test(cve))
  const ghsas = asArray(document.ghsa).map(String).filter(Boolean)
  const aliases = []
  for (const cve of cves) aliases.push(/^CVE-/i.test(cve) ? cve : `CVE-${cve}`)
  for (const ghsa of ghsas) aliases.push(/^GHSA-/i.test(ghsa) ? ghsa : `GHSA-${ghsa}`)

  let id = fileId
  if (!id) {
    if (cves.length > 0) id = /^CVE-/i.test(cves[0]) ? cves[0] : `CVE-${cves[0]}`
    else if (ghsas.length > 0) id = ghsas[0]
    else return null
  }
  if (!/^CVE-|^GHSA-|^OSVDB-/i.test(id)) {
    // File names can also be CVE-*.yml; keep them as-is when they look like ids.
    if (!/^[A-Z]+-/i.test(id)) return null
  }
  if (!aliases.some((alias) => alias.toUpperCase() === id.toUpperCase())) {
    if (!/^CVE-|^GHSA-/i.test(id)) aliases.unshift(id)
  }

  const ranges = rangesFromPatchedRequirements(asArray(document.patched_versions).map(String), 'ECOSYSTEM')
  if (ranges.length === 0) return null

  const references = []
  const seen = new Set()
  const pushReference = (type, url) => {
    if (typeof url !== 'string' || !/^https?:\/\//.test(url) || seen.has(url)) return
    seen.add(url)
    references.push({ type, url })
  }
  pushReference('ADVISORY', document.url)
  pushReference('WEB', `https://github.com/rubysec/ruby-advisory-db/blob/master/gems/${gemName}/${fileId}.yml`)
  const related = document.related ?? {}
  for (const url of asArray(related.url)) pushReference('WEB', url)
  for (const cve of aliases) {
    if (/^CVE-/i.test(cve)) pushReference('ADVISORY', `https://nvd.nist.gov/vuln/detail/${cve}`)
  }

  const databaseSpecific = {}
  if (document.cvss_v2 !== undefined) databaseSpecific.cvss_v2 = String(document.cvss_v2)
  if (document.cvss_v3 !== undefined) databaseSpecific.cvss_v3 = String(document.cvss_v3)

  return {
    id,
    aliases,
    summary: document.title,
    details: document.description,
    ...(typeof document.cvss_v3 === 'string' && /^CVSS:/i.test(document.cvss_v3) ? { cvss: document.cvss_v3 } : {}),
    published: document.date,
    modified: document.date,
    affected: [
      {
        package: { ecosystem: 'gem', name: packageName },
        ranges,
        ...(asArray(document.unaffected_versions).length > 0
          ? { ecosystem_specific: { unaffected_versions: asArray(document.unaffected_versions).map(String).slice(0, 100) } }
          : {}),
      },
    ],
    references,
    ...(Object.keys(databaseSpecific).length > 0 ? { database_specific: databaseSpecific } : {}),
  }
}

/** Async generator of RubySec advisories in OSV-ish form. */
export async function* crawl(ctx) {
  const log = ctx.log ?? childLogger('rubysec')
  const buffer = await fetchBuffer(TARBALL, {
    label: 'rubysec:tarball',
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
      let document
      try {
        document = parseYaml(data.toString('utf8'))
      } catch {
        invalid += 1
        return undefined
      }
      const parts = name.split('/')
      const fileId = path.basename(name).replace(/\.ya?ml$/, '')
      const gemName = parts[parts.length - 2] ?? ''
      const record = convertRubySec(document, { gemName, fileId })
      if (!record) {
        invalid += 1
        return undefined
      }
      records.push(record)
      return undefined
    },
    { filter: (name) => /\/gems\/[^/]+\/[^/]+\.ya?ml$/.test(name) },
  )
  let count = 0
  for (const record of records) {
    if (ctx.maxRecords && ctx.emitted >= ctx.maxRecords) break
    ctx.emitted += 1
    count += 1
    yield record
  }
  log.info('rubysec.done', { records: count, invalid, bytes: buffer.length })
}
