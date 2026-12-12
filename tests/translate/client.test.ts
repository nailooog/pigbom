import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { VulnRecord } from '@/types'
import {
  parseDetailBlocks,
  resetTranslationCachesForTests,
  splitTranslationChunks,
  translateAdvisory,
  translationAvailability,
  TranslationError,
} from '@/translate/client'
import { translationTargetFor } from '@/translate/languages'

const translateMock = vi.fn(async (text: string) => `zh:${text}`)
const destroyMock = vi.fn()

function installTranslator(availability: string = 'available') {
  vi.stubGlobal('Translator', {
    availability: vi.fn(async () => availability),
    create: vi.fn(async () => ({ translate: translateMock, destroy: destroyMock })),
  })
}

function sampleRecord(overrides: Partial<VulnRecord> = {}): VulnRecord {
  return {
    id: 'GHSA-test-1234',
    aliases: ['CVE-2024-0001'],
    summary: 'Remote code injection in a test package',
    details: '## Impact\nAllows attackers to run code.\n\n```\nuse Test::Unsafe;\n```',
    severity: 'critical',
    affected: [],
    references: [],
    sources: ['osv'],
    ...overrides,
  }
}

beforeEach(() => {
  resetTranslationCachesForTests()
  translateMock.mockClear()
  destroyMock.mockClear()
})

afterEach(() => {
  vi.unstubAllGlobals()
  resetTranslationCachesForTests()
})

describe('translation targets', () => {
  it('maps UI locales to browser language tags', () => {
    expect(translationTargetFor('zh-CN')).toBe('zh')
    expect(translationTargetFor('zh-TW')).toBe('zh-Hant')
    expect(translationTargetFor('pt-BR')).toBe('pt')
    expect(translationTargetFor('ja')).toBe('ja')
    expect(translationTargetFor('en')).toBeNull()
    expect(translationTargetFor('xx')).toBeNull()
  })
})

describe('availability', () => {
  it('reports unsupported without the browser API', async () => {
    expect(await translationAvailability('zh-CN')).toBe('unsupported')
  })

  it('passes through downloadable and unavailable pairs', async () => {
    installTranslator('downloadable')
    expect(await translationAvailability('zh-CN')).toBe('downloadable')
    resetTranslationCachesForTests()
    installTranslator('unavailable')
    expect(await translationAvailability('fr')).toBe('unavailable')
  })
})

describe('detail parsing', () => {
  it('separates prose from fenced code blocks', () => {
    const blocks = parseDetailBlocks('Intro line\n\n```\ncode line\n```\n\nOutro')
    expect(blocks.map((block) => block.type)).toEqual(['text', 'code', 'text'])
    expect(blocks[1]?.content).toContain('code line')
  })

  it('chunks long text while keeping every character', () => {
    const text = Array.from({ length: 40 }, (_, index) => `Line number ${index} with some advisory wording.`).join('\n')
    const chunks = splitTranslationChunks(text, 120)
    expect(chunks.length).toBeGreaterThan(1)
    expect(chunks.every((chunk) => chunk.length <= 120)).toBe(true)
    expect(chunks.join('\n')).toBe(text)
  })
})

describe('translateAdvisory', () => {
  it('translates summary and prose but keeps code blocks verbatim', async () => {
    installTranslator('available')
    const result = await translateAdvisory(sampleRecord(), { locale: 'zh-CN' })
    expect(result.title).toBe('zh:Remote code injection in a test package')
    const textBlocks = result.blocks.filter((block) => block.type === 'text')
    const codeBlocks = result.blocks.filter((block) => block.type === 'code')
    expect(textBlocks.every((block) => block.content.startsWith('zh:'))).toBe(true)
    expect(codeBlocks).toHaveLength(1)
    expect(codeBlocks[0]?.content).toContain('use Test::Unsafe;')
    expect(result.cached).toBe(false)
  })

  it('serves subsequent requests from the cache without a translator', async () => {
    installTranslator('available')
    const first = await translateAdvisory(sampleRecord(), { locale: 'zh-CN' })
    const calls = translateMock.mock.calls.length
    vi.unstubAllGlobals()
    const second = await translateAdvisory(sampleRecord(), { locale: 'zh-CN' })
    expect(second.cached).toBe(true)
    expect(second.title).toBe(first.title)
    expect(translateMock.mock.calls.length).toBe(calls)
  })

  it('rejects pre-aborted requests', async () => {
    installTranslator('available')
    const controller = new AbortController()
    controller.abort()
    await expect(
      translateAdvisory(sampleRecord(), { locale: 'zh-CN', signal: controller.signal }),
    ).rejects.toBeInstanceOf(TranslationError)
  })

  it('rejects when the API is missing', async () => {
    await expect(translateAdvisory(sampleRecord(), { locale: 'zh-CN' })).rejects.toBeInstanceOf(TranslationError)
  })
})
