#!/usr/bin/env node
/**
 * Fetch and normalise the curated icon sets used by `src/icons`.
 *
 * Sources: Simple Icons (CC0 1.0) via the jsDelivr CDN. The curated manifest
 * lives in `./manifest.mjs`; the generated TypeScript modules are committed so
 * the app never performs a network request at runtime.
 *
 * Usage:
 *   node scripts/icons/fetch.mjs            # fetch + write data modules
 *   node scripts/icons/fetch.mjs --check    # verify committed data is current
 *
 * Set PIGBOM_ICON_CACHE to a directory to cache downloaded SVGs between runs.
 * The script fails with a clear message when it cannot reach the CDN.
 */
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { ECOSYSTEMS, MANUAL_ICONS, PACKAGES, SIMPLE_ICONS_VERSION } from './manifest.mjs'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..')
const DATA_DIR = join(ROOT, 'src', 'icons', 'data')
const RAW_DIR = join(ROOT, 'public', 'icons', 'ecosystems')
const CACHE_DIR = process.env.PIGBOM_ICON_CACHE ?? ''
const CDN = 'https://cdn.jsdelivr.net/npm/simple-icons@' + SIMPLE_ICONS_VERSION

const CHECK = process.argv.includes('--check')

/** Simple Icons slug -> { path, title } for every icon the manifest references. */
const cache = new Map()

/**
 * Re-serialise an SVG path with coordinates rounded to one decimal place.
 *
 * Simple Icons ships 2-3 decimal precision, which is invisible at UI sizes but
 * expensive in bundle bytes. This parses the path with a real command grammar
 * (including compact arc flags such as `00.23`) instead of a blind number
 * regex, rounds only the coordinate values, and writes a normalised string.
 */
const PATH_COMMANDS = { M: 2, L: 2, H: 1, V: 1, C: 6, S: 4, Q: 4, T: 2, A: 7, Z: 0 }
const PATH_NUMBER = /[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?/y
const PATH_IS_SEP = (ch) => ch === ' ' || ch === ',' || ch === '\t' || ch === '\n' || ch === '\r'
const PATH_IS_COMMAND = (ch) => /[MmZzLlHhVvCcSsQqTtAa]/.test(ch)

function normalizePath(d) {
  let index = 0
  const length = d.length
  const out = []
  let command = null
  const skipSeparators = () => {
    while (index < length && PATH_IS_SEP(d[index])) index += 1
  }
  const readNumber = () => {
    PATH_NUMBER.lastIndex = index
    const match = PATH_NUMBER.exec(d)
    if (match === null) throw new Error('invalid number at ' + index + ' in ' + d.slice(Math.max(0, index - 24), index + 24))
    index = PATH_NUMBER.lastIndex
    const value = Math.round(Number(match[0]) * 10) / 10
    return Object.is(value, -0) ? '0' : String(value)
  }
  const readFlag = () => {
    const ch = d[index]
    if (ch !== '0' && ch !== '1') {
      throw new Error('invalid arc flag at ' + index + ' in ' + d.slice(Math.max(0, index - 24), index + 24))
    }
    index += 1
    return ch
  }
  while (index < length) {
    skipSeparators()
    if (index >= length) break
    if (PATH_IS_COMMAND(d[index])) {
      command = d[index]
      index += 1
      if (command === 'Z' || command === 'z') {
        out.push(command)
        continue
      }
      out.push(command)
    } else if (command === null) {
      throw new Error('path does not start with a command: ' + d.slice(0, 24))
    }
    const upper = command.toUpperCase()
    const count = PATH_COMMANDS[upper]
    if (count === undefined) throw new Error('unsupported command ' + command)
    const args = []
    for (let arg = 0; arg < count; arg += 1) {
      skipSeparators()
      args.push(upper === 'A' && (arg === 3 || arg === 4) ? readFlag() : readNumber())
    }
    out.push(args.join(' '))
  }
  return out.join(' ')
}

function stripSvg(svg) {
  const title = (svg.match(/<title>([^<]*)<\/title>/) ?? [])[1] ?? ''
  const paths = [...svg.matchAll(/<path\b[^>]*\bd="([^"]+)"/g)].map((m) => m[1])
  if (paths.length === 0) throw new Error('no <path> found in ' + title)
  return { path: paths.map(normalizePath).join(''), title }
}

async function fetchText(url, attempt = 1) {
  try {
    const res = await fetch(url, { headers: { 'user-agent': 'pigbom-icon-fetch (+https://github.com/)' } })
    if (res.status === 404) throw new Error('404 ' + url)
    if (!res.ok) throw new Error('HTTP ' + res.status + ' ' + url)
    return await res.text()
  } catch (err) {
    if (attempt >= 3) throw err
    await new Promise((r) => setTimeout(r, 400 * attempt))
    return fetchText(url, attempt + 1)
  }
}

async function loadIcon(slug) {
  if (cache.has(slug)) return cache.get(slug)
  let svg = null
  if (CACHE_DIR) {
    const file = join(CACHE_DIR, slug + '.svg')
    if (existsSync(file)) svg = await readFile(file, 'utf8')
  }
  if (svg === null) {
    try {
      svg = await fetchText(CDN + '/icons/' + slug + '.svg')
    } catch (err) {
      throw new Error(
        'Could not download Simple Icons "' + slug + '".\n' +
        'The fetch needs network access to ' + CDN + '/icons/.\n' +
        'Underlying error: ' + (err instanceof Error ? err.message : String(err)),
      )
    }
    if (CACHE_DIR) {
      await mkdir(CACHE_DIR, { recursive: true })
      await writeFile(join(CACHE_DIR, slug + '.svg'), svg)
    }
  }
  const icon = stripSvg(svg)
  cache.set(slug, icon)
  return icon
}

let colors = null
async function loadColors() {
  if (colors !== null) return colors
  const raw = await fetchText(CDN + '/data/simple-icons.json')
  const list = JSON.parse(raw)
  colors = new Map(list.map((entry) => [entry.title, entry.hex]))
  return colors
}

function ts(value) {
  return JSON.stringify(value)
}

function iconTs(data) {
  const fields = ['path: ' + ts(data.path), 'title: ' + ts(data.title)]
  if (data.slug) fields.push('slug: ' + ts(data.slug))
  if (data.color) fields.push('color: ' + ts(data.color))
  if (data.fillRule) fields.push('fillRule: ' + ts(data.fillRule))
  return '{ ' + fields.join(', ') + ' }'
}

const header = (what) => `/**
 * ${what}
 *
 * GENERATED FILE — do not edit by hand. Run \`npm run icons:fetch\`
 * (scripts/icons/fetch.mjs) to regenerate from the curated manifest.
 *
 * Icons are from Simple Icons v${SIMPLE_ICONS_VERSION} (CC0 1.0, https://simpleicons.org);
 * hand-drawn glyphs are original. All icons are trademarks of their owners and
 * are used only to identify the corresponding project. See THIRD_PARTY_NOTICES.md.
 */

import type { IconData } from './icon-types'
`

async function main() {
  const colorMap = await loadColors()

  // -- ecosystems -----------------------------------------------------------
  const ecoEntries = []
  const rawWrites = []
  for (const entry of ECOSYSTEMS) {
    if (entry.manual) {
      const manual = MANUAL_ICONS[entry.manual]
      if (!manual) throw new Error('missing manual icon ' + entry.manual)
      ecoEntries.push({ key: entry.ecosystem, data: { path: manual.path, title: manual.title, fillRule: manual.fillRule } })
      rawWrites.push([entry.ecosystem + '.svg', manualRaw(manual)])
      continue
    }
    const icon = await loadIcon(entry.slug)
    const color = colorMap.get(icon.title)
    ecoEntries.push({ key: entry.ecosystem, data: { path: icon.path, title: icon.title, slug: entry.slug, ...(color ? { color: '#' + color } : {}) } })
    rawWrites.push([entry.slug + '.svg', await rawSvg(entry.slug)])
  }
  await mkdir(RAW_DIR, { recursive: true })
  for (const [file, svg] of rawWrites) await writeFile(join(RAW_DIR, file), svg)

  const ecoBody = ecoEntries
    .map(({ key, data }) => `  ${key}: ${iconTs(data, data.slug ?? '', data.color?.slice(1))},`)
    .join('\n')
  const ecoModule = header('Icon paths for the 19 supported package ecosystems.')
    + "\nimport type { Ecosystem } from '@/types'\n"
    + "\nexport const ECOSYSTEM_ICONS: Record<Ecosystem, IconData> = {\n"
    + ecoBody.replace(/ (slug|color): '',/g, '')
    + '\n}\n'

  // -- packages -------------------------------------------------------------
  const unique = new Map() // slug -> IconData
  const keyMap = new Map() // lookup key -> slug
  for (const entry of PACKAGES) {
    if (!unique.has(entry.slug)) {
      const icon = await loadIcon(entry.slug)
      const color = colorMap.get(icon.title)
      const data = { path: icon.path, title: icon.title, slug: entry.slug, ...(color ? { color: '#' + color } : {}) }
      unique.set(entry.slug, data)
    }
    const name = entry.name.toLowerCase()
    const short = shortName(name)
    for (const key of [entry.ecosystem + ':' + name, name]) {
      if (!keyMap.has(key)) keyMap.set(key, entry.slug)
    }
    for (const key of [entry.ecosystem + ':' + short]) {
      if (!keyMap.has(key)) keyMap.set(key, entry.slug)
    }
  }
  const packageModule = header('Brand icon paths for well-known packages across ecosystems.')
    + '\nconst ICONS: Record<string, IconData> = {\n'
    + [...unique.entries()].map(([slug, data]) => `  ${ts(slug)}: ${iconTs(data)},`).join('\n')
    + '\n}\n'
    + '\n/** Typed accessor: the record is total for every slug listed below. */\n'
    + 'function icon(slug: string): IconData {\n'
    + "  const value = ICONS[slug]\n"
    + "  if (value === undefined) throw new Error('unknown package icon slug: ' + slug)\n"
    + '  return value\n'
    + '}\n'
    + '\n/** Normalised package name -> icon key. Lookup order is ecosystem-qualified first. */\n'
    + 'export const PACKAGE_ICONS: Record<string, IconData> = {\n'
    + [...keyMap.entries()].map(([key, slug]) => `  ${ts(key)}: icon(${ts(slug)}),`).join('\n')
    + '\n}\n'

  const typeModule = `/**
 * Shape of a single monochrome icon: one or more SVG path commands normalised
 * to a 24x24 viewBox, plus optional attribution metadata.
 */
export interface IconData {
  /** SVG path data, normalised to a 24x24 viewBox. */
  path: string
  /** Human-readable brand title from the source. */
  title: string
  /** Upstream Simple Icons slug, when the icon comes from Simple Icons. */
  slug?: string
  /** Official brand colour as a CSS hex string. */
  color?: string
  /** Fill rule for glyphs that use even-odd cut-outs. */
  fillRule?: 'nonzero' | 'evenodd'
}
`

  const files = {
    [join(DATA_DIR, 'icon-types.ts')]: typeModule,
    [join(DATA_DIR, 'ecosystem-icons.ts')]: ecoModule,
    [join(DATA_DIR, 'package-icons.ts')]: packageModule,
  }
  let stale = 0
  for (const [file, content] of Object.entries(files)) {
    if (CHECK) {
      let current = null
      try { current = await readFile(file, 'utf8') } catch { /* missing */ }
      if (current !== content) { stale += 1; console.error('stale: ' + file) }
    } else {
      await mkdir(dirname(file), { recursive: true })
      await writeFile(file, content)
    }
  }
  if (CHECK) {
    if (stale > 0) process.exit(1)
    console.log('icon data is up to date (' + cache.size + ' icons)')
    return
  }
  console.log('wrote ' + Object.keys(files).length + ' data modules (' + cache.size + ' Simple Icons, ' +
    (ECOSYSTEMS.filter((e) => e.manual).length) + ' hand-drawn)')
}

function shortName(name) {
  return name.split('/').pop().split(':').pop()
}

async function rawSvg(slug) {
  const dir = CACHE_DIR
  if (dir) {
    const file = join(dir, slug + '.svg')
    if (existsSync(file)) return await readFile(file, 'utf8')
  }
  return await fetchText(CDN + '/icons/' + slug + '.svg')
}

function manualRaw(manual) {
  return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><title>' + manual.title +
    '</title><path d="' + manual.path + '"' + (manual.fillRule ? ' fill-rule="' + manual.fillRule + '"' : '') +
    ' fill="currentColor"/></svg>\n'
}

main().catch((err) => {
  console.error('\nicon fetch failed:\n' + (err instanceof Error ? err.message : String(err)) + '\n')
  process.exit(1)
})
