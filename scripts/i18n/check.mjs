#!/usr/bin/env node
/**
 * Validate every locale file against the English source of truth.
 *
 * Checks
 *  - every expected locale file exists and the expected 20 codes are present
 *  - valid JSON, no duplicate keys, `_meta` with a name and a known direction
 *  - exact key parity with `en.json`; extra keys are only allowed when they are
 *    CLDR plural variants (`_zero`, `_two`, `_few`, `_many`) of a known key
 *  - interpolation placeholders such as `{count}` and `{name}` match en.json
 *  - reports a matrix and flags suspiciously long translations (non-fatal)
 *
 * Exits non-zero on any error. Run with: npm run i18n:check
 */
import { readFile, readdir } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const HERE = dirname(fileURLToPath(import.meta.url))
const LOCALES_DIR = join(HERE, '..', '..', 'src', 'i18n', 'locales')
const SOURCE = 'en.json'
const LOCALES = [
  'zh-CN', 'zh-TW', 'ja', 'ko', 'es', 'fr', 'de', 'pt-BR', 'ru', 'it',
  'nl', 'tr', 'vi', 'th', 'id', 'pl', 'uk', 'ar', 'hi',
]
const PLURAL_SUFFIX = /_(zero|one|two|few|many|other)$/
const PLURAL_CATEGORIES = new Set(['zero', 'one', 'two', 'few', 'many', 'other'])
const PLACEHOLDER = /\{([a-zA-Z][a-zA-Z0-9_]*)\}/g
const KEY_LINE = /^\s*"([^"]+)"\s*:/gm
/** A translation longer than this multiple of the English text is worth a look. */
const LONG_THRESHOLD = 1.65
const LONG_MIN_LENGTH = 12

const errors = []
const warnings = []

function fail(locale, message) {
  errors.push({ locale, message })
}

function placeholders(value) {
  const found = new Set()
  let match
  while ((match = PLACEHOLDER.exec(value)) !== null) found.add(match[1])
  return found
}

function sameSet(a, b) {
  if (a.size !== b.size) return false
  for (const value of a) if (!b.has(value)) return false
  return true
}

/** Find keys that appear more than once in the raw JSON text. */
function duplicateKeys(raw) {
  const seen = new Map()
  const duplicates = new Set()
  for (const match of raw.matchAll(KEY_LINE)) {
    const key = match[1]
    if (seen.has(key)) duplicates.add(key)
    else seen.set(key, true)
  }
  return [...duplicates]
}

async function loadSource() {
  const raw = await readFile(join(LOCALES_DIR, SOURCE), 'utf8')
  const data = JSON.parse(raw)
  const keys = Object.keys(data).filter((key) => key !== '_meta')
  return { keys, data, keySet: new Set(keys) }
}

async function main() {
  const { keys: sourceKeys, data: sourceData, keySet: sourceKeySet } = await loadSource()
  const onDisk = (await readdir(LOCALES_DIR)).filter((name) => name.endsWith('.json'))
  const onDiskCodes = onDisk.map((name) => name.slice(0, -'.json'.length)).sort()
  const expected = ['en', ...LOCALES].sort()

  for (const code of expected) {
    if (!onDiskCodes.includes(code)) fail(code, 'missing locale file')
  }
  for (const code of onDiskCodes) {
    if (!expected.includes(code)) fail(code, 'unexpected locale file (not part of the 20 supported codes)')
  }

  const rows = []
  for (const locale of LOCALES) {
    const file = join(LOCALES_DIR, locale + '.json')
    let raw
    try {
      raw = await readFile(file, 'utf8')
    } catch {
      continue
    }

    let data
    try {
      data = JSON.parse(raw)
    } catch (err) {
      fail(locale, 'invalid JSON: ' + (err instanceof Error ? err.message : String(err)))
      rows.push({ locale, status: 'JSON ERROR' })
      continue
    }

    for (const key of duplicateKeys(raw)) fail(locale, 'duplicate key: ' + key)

    const meta = data._meta
    if (meta === null || typeof meta !== 'object') fail(locale, 'missing _meta object')
    else {
      if (typeof meta.name !== 'string' || meta.name.trim() === '') fail(locale, '_meta.name must be a non-empty string')
      if (meta.dir !== 'ltr' && meta.dir !== 'rtl') fail(locale, '_meta.dir must be "ltr" or "rtl"')
      else if ((locale === 'ar') !== (meta.dir === 'rtl')) fail(locale, '_meta.dir should be "rtl" only for ar')
    }

    const localeKeys = Object.keys(data).filter((key) => key !== '_meta')
    const localeKeySet = new Set(localeKeys)
    const missing = sourceKeys.filter((key) => !localeKeySet.has(key))
    const extra = localeKeys.filter((key) => {
      if (sourceKeySet.has(key)) return false
      const match = key.match(PLURAL_SUFFIX)
      if (match === null || !PLURAL_CATEGORIES.has(match[1])) return true
      return !sourceKeySet.has(key.slice(0, -match[0].length) + '_one') && !sourceKeySet.has(key.slice(0, -match[0].length) + '_other')
    })

    for (const key of missing) fail(locale, 'missing key: ' + key)
    for (const key of extra) fail(locale, 'extra key: ' + key)

    let placeholderIssues = 0
    let longStrings = 0
    for (const key of sourceKeys) {
      const sourceValue = sourceData[key]
      const value = data[key]
      if (typeof value !== 'string') {
        if (localeKeySet.has(key)) {
          fail(locale, 'non-string value for ' + key)
          placeholderIssues += 1
        }
        continue
      }
      if (!sameSet(placeholders(sourceValue), placeholders(value))) {
        fail(locale, 'placeholder mismatch for ' + key + ' (expected ' + JSON.stringify([...placeholders(sourceValue)]) + ')')
        placeholderIssues += 1
      }
      if (value.length > LONG_MIN_LENGTH && value.length > sourceValue.length * LONG_THRESHOLD) {
        longStrings += 1
        if (longStrings <= 6) warnings.push(locale + ': long translation ' + key + ' (' + value.length + ' vs ' + sourceValue.length + ' chars)')
      }
    }

    rows.push({
      locale,
      keys: localeKeys.length,
      missing: missing.length,
      extra: extra.length,
      placeholders: placeholderIssues,
      long: longStrings,
      status: missing.length + extra.length + placeholderIssues === 0 ? 'ok' : 'FAIL',
    })
  }

  rows.sort((a, b) => a.locale.localeCompare(b.locale))
  console.log('\nPig BOM locale check — source ' + SOURCE + ' (' + sourceKeys.length + ' keys)\n')
  console.log(pad('locale', 10) + pad('keys', 7) + pad('missing', 9) + pad('extra', 7) + pad('ph', 5) + pad('long', 6) + 'status')
  console.log('-'.repeat(52))
  for (const row of rows) {
    console.log(
      pad(row.locale, 10) + pad(String(row.keys ?? '-'), 7) + pad(String(row.missing ?? '-'), 9) +
      pad(String(row.extra ?? '-'), 7) + pad(String(row.placeholders ?? '-'), 5) +
      pad(String(row.long ?? '-'), 6) + row.status,
    )
  }
  if (warnings.length > 0) {
    console.log('\nLong-string warnings (review layout at the smallest viewport):')
    for (const warning of warnings) console.log('  ! ' + warning)
  }
  if (errors.length > 0) {
    console.log('\nErrors:')
    for (const error of errors) console.log('  ✗ ' + error.locale + ': ' + error.message)
    console.log('\n' + errors.length + ' error(s).\n')
    process.exit(1)
  }
  console.log('\nAll ' + rows.length + ' locales match ' + SOURCE + '.\n')
}

function pad(value, width) {
  return String(value).padEnd(width, ' ')
}

main().catch((err) => {
  console.error(err)
  process.exit(1)
})
