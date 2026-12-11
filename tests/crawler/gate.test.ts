import { describe, expect, it } from 'vitest'
// @ts-ignore -- plain Node ESM crawler modules (no type declarations)
import { evaluateGate, DEFAULT_REQUIRED_SOURCES } from '../../scripts/crawler/gate.mjs'

/**
 * F-06 regression coverage: the pre-publish gate must refuse to publish a
 * degraded crawl (failed source, OSV bulk->API fallback, missing required
 * source, big advisory-count regression, accidental seed build).
 */

function makeRun(overrides: Record<string, unknown> = {}) {
  return {
    schemaVersion: 1,
    sources: (DEFAULT_REQUIRED_SOURCES as string[]).map((id: string) => ({ id, records: 1000, failed: false, fallbacks: 0 })),
    failedSources: [],
    fallbacks: [],
    degraded: false,
    ...overrides,
  }
}

function makeMeta(totalRecords = 30_000): Record<string, unknown> {
  return {
    schema: 1,
    generatedAt: '2026-12-11T00:00:00.000Z',
    sources: [],
    ecosystems: { npm: { buckets: 128, records: 10_000, packages: 8000 } },
    totalRecords,
  }
}

const BUILD = { schemaVersion: 1, seed: false, totalRecords: 30_000, shardCount: 456 }

describe('evaluateGate', () => {
  it('passes a complete crawl that is within the regression threshold', () => {
    const result = evaluateGate({
      runJson: makeRun(),
      meta: makeMeta(30_000),
      build: BUILD,
      baselineMeta: makeMeta(33_000),
    })
    expect(result.ok).toBe(true)
    expect(result.errors).toEqual([])
    expect(result.stats.ratio).toBeCloseTo(0.909, 3)
  })

  it('refuses to publish when a source failed', () => {
    const run = makeRun({ failedSources: [{ id: 'nvd', error: 'API down' }] })
    const result = evaluateGate({ runJson: run, meta: makeMeta(), build: BUILD, baselineMeta: null })
    expect(result.ok).toBe(false)
    expect(result.errors.join('\n')).toContain('source(s) failed: nvd')
  })

  it('refuses to publish when the OSV bulk crawl fell back to the curated package list', () => {
    const run = makeRun({ degraded: true, fallbacks: [{ source: 'osv', ecosystem: 'npm', reason: 'bulk-download-failed' }] })
    const result = evaluateGate({ runJson: run, meta: makeMeta(), build: BUILD, baselineMeta: null })
    expect(result.ok).toBe(false)
    expect(result.errors.join('\n')).toContain('degraded')
    expect(result.errors.join('\n')).toContain('osv:npm')
    // ... unless explicitly allowed.
    const allowed = evaluateGate({
      runJson: run,
      meta: makeMeta(),
      build: BUILD,
      baselineMeta: null,
      allowDegraded: true,
    })
    expect(allowed.ok).toBe(true)
  })

  it('refuses to publish when a required source is missing or empty', () => {
    const run = makeRun({
      sources: (DEFAULT_REQUIRED_SOURCES as string[]).filter((id: string) => id !== 'nvd').map((id: string) => ({ id, records: 1000, failed: false })),
    })
    const missing = evaluateGate({ runJson: run, meta: makeMeta(), build: BUILD, baselineMeta: null })
    expect(missing.ok).toBe(false)
    expect(missing.errors.join('\n')).toContain('"nvd" did not run')

    const emptyRun = makeRun({
      sources: (DEFAULT_REQUIRED_SOURCES as string[]).map((id: string) => ({ id, records: id === 'pypa' ? 0 : 1000, failed: false })),
    })
    const empty = evaluateGate({ runJson: emptyRun, meta: makeMeta(), build: BUILD, baselineMeta: null })
    expect(empty.ok).toBe(false)
    expect(empty.errors.join('\n')).toContain('"pypa" produced no records')
  })

  it('refuses an advisory-count regression beyond the threshold', () => {
    const result = evaluateGate({
      runJson: makeRun(),
      meta: makeMeta(20_000),
      build: { ...BUILD, totalRecords: 20_000 },
      baselineMeta: makeMeta(35_000),
    })
    expect(result.ok).toBe(false)
    expect(result.errors.join('\n')).toContain('advisory count regression')
  })

  it('allows a first release without a baseline, but can require one', () => {
    const first = evaluateGate({ runJson: makeRun(), meta: makeMeta(), build: BUILD, baselineMeta: null })
    expect(first.ok).toBe(true)
    expect(first.warnings.join('\n')).toContain('first release')
    const required = evaluateGate({
      runJson: makeRun(),
      meta: makeMeta(),
      build: BUILD,
      baselineMeta: null,
      requireBaseline: true,
    })
    expect(required.ok).toBe(false)
  })

  it('refuses to publish a seed build and a missing run', () => {
    const seed = evaluateGate({
      runJson: makeRun(),
      meta: makeMeta(),
      build: { ...BUILD, seed: true },
      baselineMeta: null,
    })
    expect(seed.ok).toBe(false)
    expect(seed.errors.join('\n')).toContain('seed=true')
    const noRun = evaluateGate({ runJson: null, meta: makeMeta(), build: BUILD, baselineMeta: null })
    expect(noRun.ok).toBe(false)
  })

  it('warns when an ecosystem shrinks but the total stays within the threshold', () => {
    const baseline = makeMeta(30_000) as { ecosystems: Record<string, unknown> }
    baseline.ecosystems = {
      npm: { buckets: 128, records: 10_000, packages: 8000 },
      maven: { buckets: 64, records: 5_000, packages: 3000 },
    }
    const current = makeMeta(30_000) as { ecosystems: Record<string, unknown> }
    current.ecosystems = {
      npm: { buckets: 128, records: 10_000, packages: 8000 },
      maven: { buckets: 64, records: 1_000, packages: 800 },
    }
    const result = evaluateGate({ runJson: makeRun(), meta: current, build: BUILD, baselineMeta: baseline })
    expect(result.ok).toBe(true)
    expect(result.warnings.join('\n')).toContain('ecosystem maven records dropped')
  })
})
