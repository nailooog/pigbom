/**
 * JSON-schema-style validation for everything the crawler builds.
 *
 * `verify.mjs`, `data/build.mjs` (self-check) and the vitest crawler tests use
 * these functions to guarantee that the shard/meta documents strictly satisfy
 * the frozen `src/types/vuln.ts` contract before they are committed/published.
 */

import { SUPPORTED_ECOSYSTEMS } from './ecosystems.mjs'
import { SEVERITY_ORDER } from './normalize.mjs'

const SEVERITY_SET = new Set(SEVERITY_ORDER)
const SOURCE_IDS = new Set([
  'osv',
  'ghsa',
  'nvd',
  'cve',
  'rustsec',
  'govulndb',
  'pypa',
  'rubysec',
  'php',
  'npm',
  'other',
])

function isObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isIsoDate(value) {
  return typeof value === 'string' && value.length >= 10 && Number.isFinite(Date.parse(value))
}

function isFiniteNumber(value) {
  return typeof value === 'number' && Number.isFinite(value)
}

/** Compare two dotted numeric versions (loose semver; missing parts = 0). */
export function compareSemverLoose(a, b) {
  const parse = (value) =>
    String(value ?? '')
      .trim()
      .replace(/^v/i, '')
      .split(/[.+-]/)
      .map((part) => Number.parseInt(part, 10))
      .filter((part) => Number.isFinite(part))
  const left = parse(a)
  const right = parse(b)
  const limit = Math.max(left.length, right.length)
  for (let i = 0; i < limit; i += 1) {
    const l = left[i] ?? 0
    const r = right[i] ?? 0
    if (l !== r) return l < r ? -1 : 1
  }
  return 0
}

/** Validate one `VulnRecord`. */
export function validateRecord(record, path = 'record', errors = []) {
  if (!isObject(record)) {
    errors.push(`${path}: not an object`)
    return errors
  }
  if (typeof record.id !== 'string' || !record.id.trim()) errors.push(`${path}.id: missing`)
  if (!Array.isArray(record.aliases) || record.aliases.some((alias) => typeof alias !== 'string')) {
    errors.push(`${path}.aliases: must be a string array`)
  }
  if (!SEVERITY_SET.has(record.severity)) errors.push(`${path}.severity: invalid "${record.severity}"`)
  if (!Array.isArray(record.affected) || record.affected.length === 0) {
    errors.push(`${path}.affected: must be a non-empty array`)
    return errors
  }
  for (let i = 0; i < record.affected.length; i += 1) {
    const entry = record.affected[i]
    const entryPath = `${path}.affected[${i}]`
    if (!isObject(entry) || !isObject(entry.package)) {
      errors.push(`${entryPath}: invalid package`)
      continue
    }
    if (!SUPPORTED_ECOSYSTEMS.includes(entry.package.ecosystem)) {
      errors.push(`${entryPath}.package.ecosystem: unsupported "${entry.package.ecosystem}"`)
    }
    if (typeof entry.package.name !== 'string' || !entry.package.name.trim()) {
      errors.push(`${entryPath}.package.name: missing`)
    }
    const ranges = entry.ranges
    const versions = entry.versions
    if ((!Array.isArray(ranges) || ranges.length === 0) && (!Array.isArray(versions) || versions.length === 0)) {
      errors.push(`${entryPath}: needs ranges or versions`)
    }
    if (Array.isArray(ranges)) {
      for (let j = 0; j < ranges.length; j += 1) {
        const range = ranges[j]
        const rangePath = `${entryPath}.ranges[${j}]`
        if (!isObject(range)) {
          errors.push(`${rangePath}: not an object`)
          continue
        }
        if (!['SEMVER', 'ECOSYSTEM'].includes(range.type)) {
          errors.push(`${rangePath}.type: must be SEMVER or ECOSYSTEM offline (GIT is dropped)`)
        }
        if (!Array.isArray(range.events) || range.events.length === 0) {
          errors.push(`${rangePath}.events: empty`)
          continue
        }
        for (const event of range.events) {
          if (!isObject(event)) {
            errors.push(`${rangePath}.events: invalid event`)
            continue
          }
          const keys = Object.keys(event)
          if (keys.length === 0) errors.push(`${rangePath}.events: empty event`)
          for (const key of keys) {
            if (!['introduced', 'fixed', 'last_affected', 'limit'].includes(key)) {
              errors.push(`${rangePath}.events: unknown key "${key}"`)
            } else if (typeof event[key] !== 'string') {
              errors.push(`${rangePath}.events.${key}: must be string`)
            }
          }
        }
      }
    }
    if (Array.isArray(versions) && versions.some((version) => typeof version !== 'string')) {
      errors.push(`${entryPath}.versions: must be string array`)
    }
  }
  if (!Array.isArray(record.references)) {
    errors.push(`${path}.references: must be an array`)
  } else {
    for (const reference of record.references) {
      if (!isObject(reference) || typeof reference.url !== 'string' || typeof reference.type !== 'string') {
        errors.push(`${path}.references: invalid reference`)
      }
    }
  }
  if (!Array.isArray(record.sources) || record.sources.length === 0) {
    errors.push(`${path}.sources: must be a non-empty array`)
  } else {
    for (const source of record.sources) {
      if (!SOURCE_IDS.has(source)) errors.push(`${path}.sources: unknown source "${source}"`)
    }
  }
  if (record.published !== undefined && !isIsoDate(record.published)) errors.push(`${path}.published: invalid ISO date`)
  if (record.modified !== undefined && !isIsoDate(record.modified)) errors.push(`${path}.modified: invalid ISO date`)
  if (record.withdrawn !== undefined && !isIsoDate(record.withdrawn)) errors.push(`${path}.withdrawn: invalid ISO date`)
  if (record.cvss !== undefined) {
    if (!isObject(record.cvss)) errors.push(`${path}.cvss: not an object`)
    else if (record.cvss.score !== undefined && typeof record.cvss.score !== 'number') {
      errors.push(`${path}.cvss.score: must be a number`)
    }
  }
  return errors
}

/** Validate `meta.json`. */
export function validateMeta(meta, { requireSources = true, maxBytes } = {}) {
  const errors = []
  if (!isObject(meta)) return ['meta: not an object']
  if (meta.schema !== 1) errors.push('meta.schema: must be 1')
  if (!isIsoDate(meta.generatedAt)) errors.push('meta.generatedAt: invalid ISO date')
  if (!Array.isArray(meta.sources)) errors.push('meta.sources: must be an array')
  else {
    if (requireSources && meta.sources.length === 0) errors.push('meta.sources: empty')
    for (const [index, source] of meta.sources.entries()) {
      const path = `meta.sources[${index}]`
      if (!isObject(source)) {
        errors.push(`${path}: not an object`)
        continue
      }
      if (!SOURCE_IDS.has(source.id)) errors.push(`${path}.id: unknown "${source.id}"`)
      if (typeof source.name !== 'string' || !source.name) errors.push(`${path}.name: missing`)
      if (typeof source.url !== 'string' || !/^https?:\/\//.test(source.url)) errors.push(`${path}.url: invalid`)
      if (!isIsoDate(source.updatedAt)) errors.push(`${path}.updatedAt: invalid ISO date`)
      if (!isFiniteNumber(source.records)) errors.push(`${path}.records: must be a number`)
      if (source.license !== undefined && typeof source.license !== 'string') errors.push(`${path}.license: invalid`)
    }
  }
  if (!isObject(meta.ecosystems)) errors.push('meta.ecosystems: must be an object')
  else {
    let packageTotal = 0
    for (const [ecosystem, info] of Object.entries(meta.ecosystems)) {
      const path = `meta.ecosystems.${ecosystem}`
      if (!SUPPORTED_ECOSYSTEMS.includes(ecosystem)) errors.push(`${path}: unsupported ecosystem`)
      if (!isObject(info)) {
        errors.push(`${path}: not an object`)
        continue
      }
      if (!isFiniteNumber(info.buckets) || info.buckets < 0) errors.push(`${path}.buckets: invalid`)
      if (!isFiniteNumber(info.records) || info.records < 0) errors.push(`${path}.records: invalid`)
      if (!isFiniteNumber(info.packages) || info.packages < 0) errors.push(`${path}.packages: invalid`)
      packageTotal += info.records || 0
    }
    if (packageTotal === 0 && meta.totalRecords !== 0) {
      errors.push('meta: totalRecords > 0 but no ecosystem records')
    }
  }
  if (!isFiniteNumber(meta.totalRecords) || meta.totalRecords < 0) errors.push('meta.totalRecords: invalid')
  if (meta.minClientVersion !== undefined) {
    if (typeof meta.minClientVersion !== 'string' || !/^\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.-]+)?$/.test(meta.minClientVersion.trim())) {
      errors.push('meta.minClientVersion: invalid version string')
    }
  }
  if (maxBytes && Buffer.byteLength(JSON.stringify(meta)) > maxBytes) errors.push(`meta: larger than ${maxBytes} bytes`)
  return errors
}

/** Validate one shard file. */
export function validateShard(shard, { ecosystem, bucket, maxRecords = 25 } = {}, errors = []) {
  const path = ecosystem !== undefined ? `shard[${ecosystem}/${bucket}]` : 'shard'
  if (!isObject(shard)) {
    errors.push(`${path}: not an object`)
    return errors
  }
  if (shard.schema !== 1) errors.push(`${path}.schema: must be 1`)
  if (!SUPPORTED_ECOSYSTEMS.includes(shard.ecosystem)) errors.push(`${path}.ecosystem: unsupported`)
  if (ecosystem !== undefined && shard.ecosystem !== ecosystem) errors.push(`${path}.ecosystem: mismatch`)
  if (!isFiniteNumber(shard.bucket)) errors.push(`${path}.bucket: invalid`)
  if (bucket !== undefined && shard.bucket !== bucket) errors.push(`${path}.bucket: mismatch`)
  if (!isIsoDate(shard.generatedAt)) errors.push(`${path}.generatedAt: invalid ISO date`)
  if (!isObject(shard.packages)) {
    errors.push(`${path}.packages: must be an object`)
    return errors
  }
  let checked = 0
  for (const [packageName, records] of Object.entries(shard.packages)) {
    if (!packageName || packageName !== packageName.toLowerCase()) {
      errors.push(`${path}.packages["${packageName}"]: key must be a lowercase normalized name`)
    }
    if (!Array.isArray(records)) {
      errors.push(`${path}.packages["${packageName}"]: must be an array`)
      continue
    }
    for (const record of records) {
      checked += 1
      if (checked > maxRecords) break
      validateRecord(record, `${path}.packages["${packageName}"][${checked - 1}]`, errors)
    }
    if (checked > maxRecords) break
  }
  return errors
}

/** Validate `build.json`. */
export function validateBuildManifest(manifest) {
  const errors = []
  if (!isObject(manifest)) return ['build: not an object']
  if (manifest.schemaVersion !== 1) errors.push('build.schemaVersion: must be 1')
  if (!isIsoDate(manifest.generatedAt)) errors.push('build.generatedAt: invalid ISO date')
  if (!isObject(manifest.ecosystems)) errors.push('build.ecosystems: must be an object')
  if (!isFiniteNumber(manifest.totalRecords)) errors.push('build.totalRecords: invalid')
  if (!isFiniteNumber(manifest.shardCount)) errors.push('build.shardCount: invalid')
  if (typeof manifest.seed !== 'boolean') errors.push('build.seed: must be boolean')
  return errors
}

/** Throw a descriptive error when validation failed. */
export function assertValid(errors, label) {
  if (errors.length === 0) return
  const preview = errors.slice(0, 20).join('\n  ')
  throw new Error(`${label} validation failed (${errors.length} error(s)):\n  ${preview}`)
}
