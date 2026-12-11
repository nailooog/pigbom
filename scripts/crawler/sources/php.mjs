/**
 * Source 7 — FriendsOfPHP security-advisories
 * (https://github.com/FriendsOfPHP/security-advisories).
 *
 * One YAML file per (package, advisory) under `<vendor>/<package>/<id>.yaml`:
 *
 *   title: "..."
 *   link: https://...
 *   cve: CVE-2021-1234          # optional
 *   ghsa: GHSA-....             # optional
 *   branches:
 *     1.x:
 *       time: 2021-01-01 00:00:00
 *       versions: ['<1.5.7']
 *   reference: composer://vendor/package
 *
 * The `versions` entries are Composer constraints describing *affected*
 * versions; every branch range is collected into ECOSYSTEM ranges for the
 * `composer` ecosystem.
 *
 * License: CC0-1.0.
 */

import path from 'node:path'
import { parse as parseYaml } from 'yaml'
import { childLogger } from '../lib/log.mjs'
import { fetchBuffer } from '../lib/http.mjs'
import { forEachTarGzEntry } from '../lib/tar.mjs'
import { rangesFromAffectedConstraints } from '../lib/requirements.mjs'

export const id = 'php'
export const kind = 'advisory'
export const info = {
  id: 'php',
  name: 'FriendsOfPHP Security Advisories',
  url: 'https://github.com/FriendsOfPHP/security-advisories',
  license: 'Unlicense (public domain dedication)',
}

const TARBALL = 'https://codeload.github.com/FriendsOfPHP/security-advisories/tar.gz/refs/heads/master'

/** Convert one FriendsOfPHP YAML advisory to OSV-ish form. */
export function convertPhpAdvisory(document, { packageName, fileId }) {
  if (!document || typeof document !== 'object') return null
  const reference = typeof document.reference === 'string' ? document.reference : ''
  const fromReference = reference.startsWith('composer://') ? reference.slice('composer://'.length) : ''
  const packageId = (fromReference || packageName || '').trim()
  if (!packageId || !packageId.includes('/')) return null

  const cves = Array.isArray(document.cve) ? document.cve : document.cve ? [document.cve] : []
  const ghsas = Array.isArray(document.ghsa) ? document.ghsa : document.ghsa ? [document.ghsa] : []
  const aliases = []
  for (const cve of cves) {
    const value = String(cve)
    if (/^CVE-\d{4}-\d+$/i.test(value)) aliases.push(value)
  }
  for (const ghsa of ghsas) {
    const value = String(ghsa)
    if (/^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/i.test(value)) aliases.push(value)
  }
  const id = aliases.find((alias) => /^CVE-/i.test(alias)) ?? aliases.find((alias) => /^GHSA-/i.test(alias)) ?? fileId
  if (!id) return null

  const branches = document.branches && typeof document.branches === 'object' ? document.branches : {}
  const constraints = []
  let published
  let modified
  for (const branch of Object.values(branches)) {
    if (!branch || typeof branch !== 'object') continue
    const versions = Array.isArray(branch.versions) ? branch.versions.map(String) : []
    constraints.push(...versions)
    const time = typeof branch.time === 'string' ? branch.time : undefined
    if (time) {
      const normalized = time.includes('T') ? time : time.replace(' ', 'T')
      const parsed = Date.parse(normalized)
      if (Number.isFinite(parsed)) {
        const iso = new Date(parsed).toISOString()
        if (!published || iso < published) published = iso
        if (!modified || iso > modified) modified = iso
      }
    }
  }
  const ranges = rangesFromAffectedConstraints(constraints, 'ECOSYSTEM')
  if (ranges.length === 0) return null

  const references = []
  const seen = new Set()
  const pushReference = (type, url) => {
    if (typeof url !== 'string' || !/^https?:\/\//.test(url) || seen.has(url)) return
    seen.add(url)
    references.push({ type, url })
  }
  pushReference('WEB', document.link)
  for (const alias of aliases) {
    if (/^CVE-/i.test(alias)) pushReference('ADVISORY', `https://nvd.nist.gov/vuln/detail/${alias}`)
  }

  return {
    id,
    aliases: aliases.filter((alias) => alias.toUpperCase() !== id.toUpperCase()),
    summary: document.title,
    published,
    modified,
    affected: [{ package: { ecosystem: 'composer', name: packageId }, ranges }],
    references,
    database_specific: { source: 'friends-of-php' },
  }
}

/** Async generator of FriendsOfPHP advisories in OSV-ish form. */
export async function* crawl(ctx) {
  const log = ctx.log ?? childLogger('php')
  const buffer = await fetchBuffer(TARBALL, {
    label: 'php:tarball',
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
      const parts = name.split('/').filter(Boolean)
      // <root>/<vendor>/<package>/<id>.yaml
      if (parts.length < 4) {
        invalid += 1
        return undefined
      }
      const packageName = parts.slice(1, -1).join('/')
      const fileId = path.basename(name).replace(/\.ya?ml$/, '')
      const record = convertPhpAdvisory(document, { packageName, fileId })
      if (!record) {
        invalid += 1
        return undefined
      }
      records.push(record)
      return undefined
    },
    { filter: (name) => /\/[^/]+\/[^/]+\/[^/]+\.ya?ml$/.test(name) && !name.includes('/.github/') },
  )
  let count = 0
  for (const record of records) {
    if (ctx.maxRecords && ctx.emitted >= ctx.maxRecords) break
    ctx.emitted += 1
    count += 1
    yield record
  }
  log.info('php.done', { records: count, invalid, bytes: buffer.length })
}
