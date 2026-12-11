import { describe, expect, it } from 'vitest'
// @ts-ignore -- plain Node ESM crawler modules (no type declarations)
import {
  computePageCount,
  splitInterval,
  planInterval,
  planLeaves,
  convertNvdCve,
  RESULTS_PER_PAGE,
  DEFAULT_MAX_PAGES_PER_INTERVAL,
} from '../../scripts/crawler/sources/nvd.mjs'

/**
 * F-05 regression coverage: the NVD window planner must guarantee pagination
 * completes instead of silently truncating at a fixed page count, and must
 * report incomplete leaves when the maximum split depth is reached.
 */

const WINDOW_START = Date.parse('2026-11-27T00:00:00.000Z')
const WINDOW_END = Date.parse('2026-12-11T00:00:00.000Z')

describe('NVD pagination planning', () => {
  it('computes page counts', () => {
    expect(computePageCount(0)).toBe(0)
    expect(computePageCount(1)).toBe(1)
    expect(computePageCount(RESULTS_PER_PAGE)).toBe(1)
    expect(computePageCount(RESULTS_PER_PAGE + 1)).toBe(2)
    expect(computePageCount(16_915)).toBe(9)
  })

  it('splits a window in half', () => {
    const halves = splitInterval(WINDOW_START, WINDOW_END)
    expect(halves).not.toBeNull()
    expect(halves.left.endMs).toBe(halves.right.startMs)
    expect(halves.left.startMs).toBe(WINDOW_START)
    expect(halves.right.endMs).toBe(WINDOW_END)
    expect(splitInterval(WINDOW_START, WINDOW_START + 30_000)).toBeNull()
  })

  it('fits a typical 7-day window in a single complete leaf', () => {
    const plan = planInterval({
      startMs: WINDOW_START,
      endMs: WINDOW_END,
      totalResults: 8_500,
      maxPages: DEFAULT_MAX_PAGES_PER_INTERVAL,
    })
    expect(plan.kind).toBe('leaf')
    expect(plan.complete).toBe(true)
    expect(plan.pages).toBe(5)
  })

  it('splits an oversized window (the measured 14-day / 16,915 CVE case) until every leaf completes', () => {
    // The QA finding: 3 pages x 2000 < 16,915 CVEs; the old crawler never
    // completed.  The planner must split until every leaf has <= maxPages.
    const plan = planInterval({
      startMs: WINDOW_START,
      endMs: WINDOW_END,
      totalResults: 16_915,
      maxPages: 5,
    })
    expect(plan.kind).toBe('split')
    const leaves = planLeaves(plan) as Array<{ pages: number; complete: boolean; pagesFetched: number; startMs: number; endMs: number }>
    expect(leaves.length).toBeGreaterThan(1)
    for (const leaf of leaves) {
      expect(leaf.pages).toBeLessThanOrEqual(5)
      expect(leaf.complete).toBe(true)
      expect(leaf.pagesFetched).toBe(leaf.pages)
      expect(leaf.endMs).toBeGreaterThan(leaf.startMs)
    }
    // Leaves cover the whole original window contiguously.
    expect(leaves[0]!.startMs).toBe(WINDOW_START)
    expect(leaves[leaves.length - 1]!.endMs).toBe(WINDOW_END)
    for (let i = 1; i < leaves.length; i += 1) {
      expect(leaves[i]!.startMs).toBe(leaves[i - 1]!.endMs)
    }
    // The plan is a conservative upper bound (halves assume an even split), so
    // it may over-estimate by at most one page per split; no leaf overlaps.
    const totalPages = leaves.reduce((sum: number, leaf: { pages: number }) => sum + leaf.pages, 0)
    expect(totalPages).toBeGreaterThanOrEqual(9)
    expect(totalPages).toBeLessThanOrEqual(10)
  })

  it('reports incomplete leaves rather than dropping data at max depth', () => {
    const plan = planInterval({
      startMs: WINDOW_START,
      endMs: WINDOW_END,
      totalResults: 10_000_000,
      maxPages: 1,
      maxDepth: 2,
    })
    const leaves = planLeaves(plan) as Array<{ complete: boolean; pagesFetched: number }>
    expect(leaves.length).toBeGreaterThan(0)
    for (const leaf of leaves) {
      expect(leaf.complete).toBe(false)
      expect(leaf.pagesFetched).toBe(1)
    }
  })
})

describe('NVD CVE conversion', () => {
  it('extracts CVSS, description, CWE and references; drops rejected CVEs', () => {
    const cve = {
      id: 'CVE-2021-44228',
      vulnStatus: 'Analyzed',
      descriptions: [{ lang: 'en', value: 'Apache Log4j2 JNDI features ...' }],
      metrics: {
        cvssMetricV31: [{ cvssData: { baseScore: 10, vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', version: '3.1' } }],
      },
      weaknesses: [{ description: [{ lang: 'en', value: 'CWE-502' }] }],
      references: [{ url: 'https://logging.apache.org/log4j/2.x/security.html' }],
      published: '2021-12-10T00:00:00.000',
      lastModified: '2021-12-14T00:00:00.000',
    }
    const enrichment = convertNvdCve(cve)
    expect(enrichment).toMatchObject({ id: 'CVE-2021-44228' })
    expect(enrichment.cvss.score).toBe(10)
    expect(enrichment.cwes).toEqual(['CWE-502'])
    expect(enrichment.references[0]).toMatchObject({ url: 'https://logging.apache.org/log4j/2.x/security.html' })
    expect(convertNvdCve({ ...cve, vulnStatus: 'Rejected' })).toBeNull()
    expect(convertNvdCve({ id: 'CVE-0000-0000', descriptions: [] })).toBeNull()
  })
})
