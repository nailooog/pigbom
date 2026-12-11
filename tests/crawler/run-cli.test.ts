import { afterEach, describe, expect, it, vi } from 'vitest'
// @ts-ignore -- plain Node ESM crawler modules (no type declarations)
import { parseArgs, USAGE, main } from '../../scripts/crawler/run.mjs'

/**
 * P2-04 regression coverage: the crawler CLI must show usage instead of
 * silently starting a ~300 MB crawl, and must reject unknown flags.
 */

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('crawler CLI', () => {
  it('supports --help and a bare invocation without touching the network', async () => {
    const write = vi.spyOn(process.stdout, 'write').mockImplementation(() => true)
    const fetchSpy = vi.fn()
    vi.stubGlobal('fetch', fetchSpy)

    expect(parseArgs(['--help']).help).toBe(true)
    await main(['--help'])
    expect(fetchSpy).not.toHaveBeenCalled()
    expect(write.mock.calls.flat().join('')).toContain('Usage:')

    write.mockClear()
    await main([])
    expect(fetchSpy).not.toHaveBeenCalled()
    const output = write.mock.calls.flat().join('')
    expect(output).toContain(USAGE.trim().slice(0, 40))
    expect(output).toContain('Refusing to start a crawl without arguments')
  })

  it('parses scoped development flags and rejects unknown options', () => {
    const options = parseArgs(['--ecosystems', 'npm,pypi', '--max-records', '500', '--sources', 'osv', '--strict', '--full'])
    expect(options.ecosystems).toEqual(['npm', 'pypi'])
    expect(options.maxRecords).toBe(500)
    expect(options.sources).toEqual(['osv'])
    expect(options.strict).toBe(true)
    expect(options.mode).toBe('full')
    expect(() => parseArgs(['--not-a-flag'])).toThrow(/unknown option/)
  })
})
