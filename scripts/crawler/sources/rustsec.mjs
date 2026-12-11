/**
 * Source 3 — RustSec Advisory Database
 * (https://github.com/rustsec/advisory-db).
 *
 * Advisories live in `crates/<crate>/RUSTSEC-YYYY-NNNN.md` files: a Markdown
 * document whose first fenced `toml` block contains the advisory metadata plus
 * a [versions] section listing the patched requirements.  This source parses
 * the TOML into OSV-ish ranges for the `cargo` ecosystem.
 *
 * License: CC0-1.0.
 */

import { parse as parseToml } from 'smol-toml'
import { childLogger } from '../lib/log.mjs'
import { fetchBuffer } from '../lib/http.mjs'
import { forEachTarGzEntry } from '../lib/tar.mjs'
import { rangesFromPatchedRequirements } from '../lib/requirements.mjs'

export const id = 'rustsec'
export const kind = 'advisory'
export const info = {
  id: 'rustsec',
  name: 'RustSec Advisory Database',
  url: 'https://github.com/rustsec/advisory-db',
  license: 'CC0-1.0',
}

const TARBALL = 'https://codeload.github.com/rustsec/advisory-db/tar.gz/refs/heads/main'

/** Extract the fenced TOML block from a RustSec Markdown advisory. */
export function extractTomlBlock(markdown) {
  const match = /```toml\s*\r?\n([\s\S]*?)```/i.exec(String(markdown ?? ''))
  if (match) return match[1]
  // Some advisories are plain TOML files.
  const trimmed = String(markdown ?? '').trimStart()
  if (trimmed.startsWith('[')) return trimmed
  return null
}

/** Extract the Markdown description (everything after the fenced TOML block). */
function extractMarkdownBody(markdown) {
  const text = String(markdown ?? '')
  const end = text.indexOf('```', text.indexOf('```toml') + 7)
  if (end === -1) return undefined
  const rest = text.slice(end + 3).trim()
  return rest || undefined
}

/** Convert one RustSec advisory (TOML document) to OSV-ish form. */
export function convertRustSec(advisory, fallbackId) {
  if (!advisory || typeof advisory !== 'object') return null
  const advisoryMeta = advisory.advisory ?? {}
  const advisoryId = typeof advisoryMeta.id === 'string' ? advisoryMeta.id : fallbackId
  const packageName = typeof advisoryMeta.package === 'string' ? advisoryMeta.package : ''
  if (!advisoryId || !packageName) return null
  // Informational advisories (unmaintained / unsound notices) are not
  // vulnerabilities; dropping them keeps the offline DB focused on matches.
  if (advisoryMeta.informational) return null

  const versions = advisory.versions ?? {}
  const patched = Array.isArray(versions.patched) ? versions.patched.map(String) : []
  let ranges = rangesFromPatchedRequirements(patched, 'SEMVER')
  if (ranges.length === 0) {
    // No patch information: if the advisory explicitly lists unaffected
    // versions we cannot express exclusions offline; skip instead of matching
    // every version.
    return null
  }

  const aliases = Array.isArray(advisoryMeta.aliases) ? advisoryMeta.aliases.filter((alias) => typeof alias === 'string') : []
  const references = []
  const seen = new Set()
  const pushReference = (type, url) => {
    if (typeof url !== 'string' || !/^https?:\/\//.test(url) || seen.has(url)) return
    seen.add(url)
    references.push({ type, url })
  }
  pushReference('ADVISORY', advisoryMeta.url)
  pushReference('WEB', `https://rustsec.org/advisories/${advisoryId}.html`)
  for (const alias of aliases) {
    if (/^CVE-/i.test(alias)) pushReference('ADVISORY', `https://nvd.nist.gov/vuln/detail/${alias}`)
  }

  const description = typeof advisoryMeta.description === 'string' ? advisoryMeta.description : undefined
  return {
    id: advisoryId,
    aliases,
    summary: advisoryMeta.title,
    details: description,
    ...(typeof advisoryMeta.cvss === 'string' ? { cvss: advisoryMeta.cvss } : {}),
    published: advisoryMeta.date,
    modified: advisoryMeta.date,
    affected: [
      {
        package: { ecosystem: 'cargo', name: packageName },
        ranges,
        ...(Array.isArray(versions.unaffected) && versions.unaffected.length > 0
          ? { ecosystem_specific: { unaffected: versions.unaffected.slice(0, 100) } }
          : {}),
      },
    ],
    references,
    database_specific: {
      categories: Array.isArray(advisoryMeta.categories) ? advisoryMeta.categories.slice(0, 10) : [],
      keywords: Array.isArray(advisoryMeta.keywords) ? advisoryMeta.keywords.slice(0, 10) : [],
    },
  }
}

/** Async generator of RustSec advisories in OSV-ish form. */
export async function* crawl(ctx) {
  const log = ctx.log ?? childLogger('rustsec')
  const buffer = await fetchBuffer(TARBALL, {
    label: 'rustsec:tarball',
    timeoutMs: 180_000,
    retries: 3,
    cacheMaxAgeMs: ctx.cacheMaxAgeMs,
    signal: ctx.signal,
  })
  let skipped = 0
  const records = []
  forEachTarGzEntry(
    buffer,
    (name, data) => {
      if (ctx.maxRecords && ctx.emitted + records.length >= ctx.maxRecords) return false
      let tomlText
      if (name.endsWith('.md')) tomlText = extractTomlBlock(data.toString('utf8'))
      else if (name.endsWith('.toml') && name.includes('/crates/')) tomlText = data.toString('utf8')
      else return undefined
      if (!tomlText) {
        skipped += 1
        return undefined
      }
      let parsed
      try {
        parsed = parseToml(tomlText)
      } catch {
        skipped += 1
        return undefined
      }
      const fallbackId = name.split('/').pop()?.replace(/\.(md|toml)$/, '')
      const record = convertRustSec(parsed, fallbackId)
      if (!record) {
        skipped += 1
        return undefined
      }
      // Attach the Markdown body as details when it is more descriptive.
      if (name.endsWith('.md')) {
        const body = extractMarkdownBody(data.toString('utf8'))
        if (body && (!record.details || body.length > record.details.length)) record.details = body
      }
      records.push(record)
      return undefined
    },
    { filter: (name) => /\/crates\/[^/]+\/[^/]+\.(md|toml)$/.test(name) },
  )
  let count = 0
  for (const record of records) {
    if (ctx.maxRecords && ctx.emitted >= ctx.maxRecords) break
    ctx.emitted += 1
    count += 1
    yield record
  }
  log.info('rustsec.done', { records: count, parsed: records.length, skipped, bytes: buffer.length })
}
