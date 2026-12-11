#!/usr/bin/env node
/**
 * Pre-publish gate for the offline vulnerability database.
 *
 * The nightly sync workflow crawls, normalizes and builds a new database, then
 * runs this gate *before* uploading the release asset.  It refuses to publish
 * when the run looks degraded:
 *
 *  - any crawler source failed,
 *  - the OSV bulk crawl fell back to the curated package list (partial data),
 *  - a required source is missing or produced no records,
 *  - the total advisory count regressed by more than `--min-ratio` (default
 *    20%) against the currently published database,
 *  - the database is unexpectedly a seed build.
 *
 * A missing baseline (first ever release) is allowed unless
 * `--require-baseline` is passed.
 *
 * Usage:
 *   node scripts/crawler/gate.mjs \
 *     --current-run .crawl-output/run.json \
 *     --current-meta public/data/vuln/meta.json \
 *     --baseline .crawl-cache/previous-meta.json
 */

import { readFile } from 'node:fs/promises'
import { pathToFileURL } from 'node:url'
import path from 'node:path'
import { childLogger, setLogLevel } from './lib/log.mjs'

export const DEFAULT_REQUIRED_SOURCES = ['osv', 'nvd', 'rustsec', 'govulndb', 'pypa', 'rubysec', 'php']

/** Parse CLI arguments. */
export function parseArgs(argv) {
  const options = {
    currentRun: path.resolve('.crawl-output/run.json'),
    currentMeta: path.resolve('public/data/vuln/meta.json'),
    currentBuild: path.resolve('public/data/vuln/build.json'),
    baseline: null,
    minRatio: 0.8,
    requiredSources: [...DEFAULT_REQUIRED_SOURCES],
    allowDegraded: false,
    requireBaseline: false,
    allowSeed: false,
    logLevel: 'info',
    help: false,
  }
  for (const raw of argv) {
    if (!raw.startsWith('--')) continue
    const [flag, inlineValue] = raw.slice(2).split('=')
    const nextValue = () => {
      if (inlineValue !== undefined) return inlineValue
      const index = argv.indexOf(raw)
      const candidate = argv[index + 1]
      if (candidate && !candidate.startsWith('--')) return candidate
      return undefined
    }
    switch (flag) {
      case 'current-run':
        options.currentRun = path.resolve(nextValue() ?? options.currentRun)
        break
      case 'current-meta':
        options.currentMeta = path.resolve(nextValue() ?? options.currentMeta)
        break
      case 'current-build':
        options.currentBuild = path.resolve(nextValue() ?? options.currentBuild)
        break
      case 'baseline':
        options.baseline = path.resolve(nextValue() ?? '')
        break
      case 'min-ratio':
        options.minRatio = Math.min(1, Math.max(0, Number.parseFloat(nextValue() ?? '') || 0.8))
        break
      case 'required-sources':
        options.requiredSources = (nextValue() ?? '')
          .split(',')
          .map((source) => source.trim())
          .filter(Boolean)
        break
      case 'allow-degraded':
        options.allowDegraded = true
        break
      case 'require-baseline':
        options.requireBaseline = true
        break
      case 'allow-seed':
        options.allowSeed = true
        break
      case 'log-level':
        options.logLevel = nextValue() ?? 'info'
        break
      case 'help':
        options.help = true
        break
      default:
        break
    }
  }
  return options
}

function isObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * Evaluate the publishability of a freshly built database.
 *
 * @param {object} input
 * @param {object|null} input.runJson        `.crawl-output/run.json`
 * @param {object|null} input.meta           freshly built `public/data/vuln/meta.json`
 * @param {object|null} input.build          freshly built `public/data/vuln/build.json`
 * @param {object|null} input.baselineMeta   previously published `meta.json`
 * @param {number} [input.minRatio]
 * @param {string[]} [input.requiredSources]
 * @param {boolean} [input.allowDegraded]
 * @param {boolean} [input.requireBaseline]
 * @param {boolean} [input.allowSeed]
 */
export function evaluateGate({
  runJson,
  meta,
  build,
  baselineMeta,
  minRatio = 0.8,
  requiredSources = DEFAULT_REQUIRED_SOURCES,
  allowDegraded = false,
  requireBaseline = false,
  allowSeed = false,
}) {
  const errors = []
  const warnings = []

  if (!isObject(meta)) {
    errors.push('current meta.json is missing or invalid')
  }
  if (!isObject(build)) {
    warnings.push('current build.json is missing; size/seed checks skipped')
  } else {
    if (build.seed === true && !allowSeed) errors.push('refusing to publish a database built with seed=true')
    if (!Number.isFinite(Number(build.totalRecords))) errors.push('build.json totalRecords is invalid')
  }
  const currentRecords = Number(meta?.totalRecords ?? 0)
  if (!Number.isFinite(currentRecords) || currentRecords <= 0) errors.push('current database contains no advisories')

  if (!isObject(runJson)) {
    errors.push('crawl run.json is missing (the database was not built by a completed crawl)')
  } else {
    const failedSources = Array.isArray(runJson.failedSources) ? runJson.failedSources : []
    const failedInList = Array.isArray(runJson.sources) ? runJson.sources.filter((source) => source?.failed) : []
    if (failedSources.length > 0 || failedInList.length > 0) {
      const ids = [...new Set([...failedSources.map((source) => source?.id), ...failedInList.map((source) => source?.id)])]
      errors.push(`crawler source(s) failed: ${ids.filter(Boolean).join(', ') || 'unknown'}`)
    }
    const degraded = runJson.degraded === true || (Array.isArray(runJson.fallbacks) && runJson.fallbacks.length > 0)
    if (degraded && !allowDegraded) {
      const fallbackIds = Array.isArray(runJson.fallbacks)
        ? [...new Set(runJson.fallbacks.map((fallback) => `${fallback.source ?? '?'}:${fallback.ecosystem ?? '?'}`))]
        : []
      errors.push(
        `crawl is degraded (OSV bulk->API fallback for ${fallbackIds.join(', ') || 'unknown ecosystem(s)'}); refusing to publish partial coverage`,
      )
    }
    const sources = Array.isArray(runJson.sources) ? runJson.sources : []
    for (const required of requiredSources) {
      const source = sources.find((candidate) => candidate?.id === required)
      if (!source) {
        errors.push(`required source "${required}" did not run`)
      } else if (source.failed) {
        errors.push(`required source "${required}" failed`)
      } else if (!(Number(source.records) > 0)) {
        errors.push(`required source "${required}" produced no records`)
      }
    }
  }

  const baselineRecords = Number(baselineMeta?.totalRecords ?? 0)
  let ratio = null
  if (isObject(baselineMeta) && baselineRecords > 0) {
    ratio = currentRecords / baselineRecords
    if (ratio < minRatio) {
      errors.push(
        `advisory count regression: ${currentRecords} now vs ${baselineRecords} previously (${(ratio * 100).toFixed(1)}% < ${(minRatio * 100).toFixed(0)}% threshold)`,
      )
    } else if (ratio < 0.95) {
      warnings.push(`advisory count dropped to ${(ratio * 100).toFixed(1)}% of the previous release`)
    }
    // Per-ecosystem regression warnings (never fatal: ecosystems legitimately
    // shrink when duplicates merge across feeds).
    const baselineEcosystems = isObject(baselineMeta?.ecosystems) ? baselineMeta.ecosystems : {}
    const currentEcosystems = isObject(meta?.ecosystems) ? meta.ecosystems : {}
    for (const [ecosystem, baselineInfo] of Object.entries(baselineEcosystems)) {
      const baselineCount = Number(baselineInfo?.records ?? 0)
      if (baselineCount < 100) continue
      const currentCount = Number(currentEcosystems[ecosystem]?.records ?? 0)
      if (currentCount < baselineCount * minRatio) {
        warnings.push(
          `ecosystem ${ecosystem} records dropped from ${baselineCount} to ${currentCount}`,
        )
      }
    }
  } else if (requireBaseline) {
    errors.push('no baseline database provided (--require-baseline)')
  } else if (isObject(baselineMeta)) {
    warnings.push('baseline database has no advisories (first release?)')
  } else {
    warnings.push('no previous release database available; regression check skipped (first release)')
  }

  const stats = {
    currentRecords,
    baselineRecords: baselineRecords || null,
    ratio: ratio === null ? null : Math.round(ratio * 1000) / 1000,
    minRatio,
    degraded: runJson?.degraded === true,
    failedSources: Array.isArray(runJson?.failedSources) ? runJson.failedSources.map((source) => source?.id) : [],
    sources: Array.isArray(runJson?.sources)
      ? runJson.sources.map((source) => ({ id: source?.id, records: source?.records ?? 0, failed: source?.failed === true }))
      : [],
  }
  return { ok: errors.length === 0, errors, warnings, stats }
}

async function readJson(filePath) {
  if (!filePath) return null
  try {
    return JSON.parse(await readFile(filePath, 'utf8'))
  } catch {
    return null
  }
}

/** CLI entry point. */
export async function main(argv = process.argv.slice(2)) {
  const options = parseArgs(argv)
  if (options.help) {
    process.stdout.write(
      'Usage: node scripts/crawler/gate.mjs [--current-run run.json] [--current-meta meta.json] ' +
        '[--current-build build.json] [--baseline previous-meta.json] [--min-ratio 0.8] ' +
        '[--required-sources a,b] [--allow-degraded] [--require-baseline] [--allow-seed]\n',
    )
    return
  }
  setLogLevel(options.logLevel)
  const log = childLogger('gate')
  const [runJson, meta, build, baselineMeta] = await Promise.all([
    readJson(options.currentRun),
    readJson(options.currentMeta),
    readJson(options.currentBuild),
    readJson(options.baseline),
  ])
  const result = evaluateGate({
    runJson,
    meta,
    build,
    baselineMeta,
    minRatio: options.minRatio,
    requiredSources: options.requiredSources,
    allowDegraded: options.allowDegraded,
    requireBaseline: options.requireBaseline,
    allowSeed: options.allowSeed,
  })
  for (const warning of result.warnings) log.warn('gate.warning', { message: warning })
  for (const error of result.errors) log.error('gate.error', { message: error })
  process.stdout.write(`${JSON.stringify({ event: 'gate.summary', ok: result.ok, ...result.stats, errors: result.errors, warnings: result.warnings })}\n`)
  if (!result.ok) process.exitCode = 1
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href
if (isMain) main()
