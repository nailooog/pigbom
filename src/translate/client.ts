/**
 * On-device advisory translation.
 *
 * Pig BOM uses the browser's built-in translation API (Chrome/Edge "Translator"
 * API): the language model is provided by the browser, runs locally and never
 * sends advisory text to a server. After the browser has downloaded a language
 * pair once, translation works fully offline.
 *
 * This module owns availability probing, translator sessions, chunking,
 * in-memory + IndexedDB caching and abort handling.
 */
import type { VulnRecord } from '@/types'
import { translationTargetFor } from './languages'

/* -------------------------------------------------------------------------- */
/* Browser API                                                                 */
/* -------------------------------------------------------------------------- */

type Availability = 'available' | 'downloadable' | 'downloading' | 'unavailable' | 'unsupported'

interface LanguagePair {
  sourceLanguage: string
  targetLanguage: string
}

interface DownloadProgressEvent {
  loaded?: number
}

interface TranslatorMonitor {
  addEventListener(type: 'downloadprogress', listener: (event: DownloadProgressEvent) => void): void
}

interface TranslatorSession {
  translate(input: string): Promise<string>
  destroy(): void
}

interface TranslatorApi {
  availability(options: LanguagePair): Promise<string>
  create(options: LanguagePair & { monitor?: (monitor: TranslatorMonitor) => void }): Promise<TranslatorSession>
}

function getTranslatorApi(): TranslatorApi | null {
  const candidate = (globalThis as { Translator?: unknown }).Translator
  // `Translator` is a constructor function with static availability/create.
  if (candidate === null || (typeof candidate !== 'object' && typeof candidate !== 'function')) return null
  const api = candidate as Partial<TranslatorApi>
  if (typeof api.availability !== 'function' || typeof api.create !== 'function') return null
  return candidate as TranslatorApi
}

/** Whether this browser exposes an on-device translation API at all. */
export function isTranslationSupported(): boolean {
  return getTranslatorApi() !== null
}

const availabilityCache = new Map<string, Promise<Availability>>()

/** Probe whether `locale` can be used as a translation target. */
export function translationAvailability(locale: string): Promise<Availability> {
  const target = translationTargetFor(locale)
  if (!target) return Promise.resolve('unsupported')
  const cached = availabilityCache.get(target)
  if (cached) return cached
  const api = getTranslatorApi()
  const probe = (async (): Promise<Availability> => {
    if (!api) return 'unsupported'
    try {
      const result = await api.availability({ sourceLanguage: 'en', targetLanguage: target })
      switch (result) {
        case 'available':
        case 'downloadable':
        case 'downloading':
          return result
        case 'unavailable':
          return 'unavailable'
        default:
          return 'unavailable'
      }
    } catch {
      return 'unsupported'
    }
  })()
  availabilityCache.set(target, probe)
  return probe
}

/* -------------------------------------------------------------------------- */
/* Translator sessions                                                         */
/* -------------------------------------------------------------------------- */

const sessions = new Map<string, Promise<TranslatorSession>>()

function sessionFor(target: string): Promise<TranslatorSession> {
  const existing = sessions.get(target)
  if (existing) return existing
  const api = getTranslatorApi()
  if (!api) return Promise.reject(new Error('translation API unavailable'))
  const session = api.create({ sourceLanguage: 'en', targetLanguage: target })
  sessions.set(target, session)
  session.catch(() => {
    sessions.delete(target)
  })
  return session
}

/* -------------------------------------------------------------------------- */
/* Detail structure                                                            */
/* -------------------------------------------------------------------------- */

export interface TranslatedBlock {
  type: 'text' | 'code'
  content: string
}

/** Split advisory details into prose and fenced-code blocks. */
export function parseDetailBlocks(details: string): TranslatedBlock[] {
  const blocks: TranslatedBlock[] = []
  let current: TranslatedBlock | null = null
  let inCode = false
  const flush = (): void => {
    if (current && current.content.trim() !== '') blocks.push(current)
    current = null
  }
  for (const rawLine of details.replace(/\r\n/g, '\n').split('\n')) {
    const trimmed = rawLine.trim()
    if (trimmed.startsWith('```')) {
      flush()
      inCode = !inCode
      continue
    }
    const type: TranslatedBlock['type'] = inCode ? 'code' : 'text'
    if (!current || current.type !== type) {
      flush()
      current = { type, content: '' }
    }
    current.content += `${current.content ? '\n' : ''}${rawLine}`
  }
  flush()
  return blocks
}

/** Split text into translation-sized chunks, preferring line boundaries. */
export function splitTranslationChunks(text: string, maxChars = 900): string[] {
  const normalized = text.trim()
  if (normalized.length <= maxChars) return normalized ? [normalized] : []
  const chunks: string[] = []
  let buffer = ''
  const pushBuffer = (): void => {
    if (buffer.trim()) chunks.push(buffer.trim())
    buffer = ''
  }
  for (const line of normalized.split('\n')) {
    let remaining = line
    while (remaining.length > maxChars) {
      pushBuffer()
      chunks.push(remaining.slice(0, maxChars))
      remaining = remaining.slice(maxChars)
    }
    if ((buffer + (buffer ? '\n' : '') + remaining).length > maxChars) pushBuffer()
    buffer += `${buffer ? '\n' : ''}${remaining}`
  }
  pushBuffer()
  return chunks
}

/* -------------------------------------------------------------------------- */
/* Cache                                                                       */
/* -------------------------------------------------------------------------- */

const DB_NAME = 'pigbom-translations'
const DB_VERSION = 1
const STORE = 'translations'

interface CachedTranslation {
  key: string
  title: string
  blocks: TranslatedBlock[]
  translatedAt: string
}

let dbPromise: Promise<IDBDatabase | null> | null = null

function openDb(): Promise<IDBDatabase | null> {
  if (dbPromise) return dbPromise
  dbPromise = new Promise((resolve) => {
    try {
      const factory = (globalThis as { indexedDB?: IDBFactory }).indexedDB
      if (!factory) {
        resolve(null)
        return
      }
      const request = factory.open(DB_NAME, DB_VERSION)
      request.onupgradeneeded = () => {
        const db = request.result
        if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE, { keyPath: 'key' })
      }
      request.onsuccess = () => resolve(request.result)
      request.onerror = () => resolve(null)
      request.onblocked = () => resolve(null)
    } catch {
      resolve(null)
    }
  })
  return dbPromise
}

function cacheKey(record: Pick<VulnRecord, 'id' | 'modified'>, target: string): string {
  return `${target}\u0000${record.id}\u0000${record.modified ?? ''}`
}

async function readCachedTranslation(key: string): Promise<CachedTranslation | null> {
  const db = await openDb()
  if (!db) return null
  return new Promise((resolve) => {
    try {
      const request = db.transaction(STORE, 'readonly').objectStore(STORE).get(key)
      request.onsuccess = () => {
        const value = request.result as CachedTranslation | undefined
        resolve(value && typeof value.title === 'string' && Array.isArray(value.blocks) ? value : null)
      }
      request.onerror = () => resolve(null)
    } catch {
      resolve(null)
    }
  })
}

async function writeCachedTranslation(value: CachedTranslation): Promise<void> {
  const db = await openDb()
  if (!db) return
  try {
    const transaction = db.transaction(STORE, 'readwrite')
    transaction.objectStore(STORE).put(value)
  } catch {
    /* best effort */
  }
}

const memoryCache = new Map<string, CachedTranslation>()

/** Read a cached translation for this advisory/locale, if any. */
export async function getCachedTranslation(
  record: Pick<VulnRecord, 'id' | 'modified'>,
  locale: string,
): Promise<TranslatedResult | null> {
  const target = translationTargetFor(locale)
  if (!target) return null
  const key = cacheKey(record, target)
  const memory = memoryCache.get(key)
  if (memory) return { title: memory.title, blocks: memory.blocks, cached: true }
  const stored = await readCachedTranslation(key)
  if (!stored) return null
  memoryCache.set(key, stored)
  return { title: stored.title, blocks: stored.blocks, cached: true }
}

/* -------------------------------------------------------------------------- */
/* Translation                                                                 */
/* -------------------------------------------------------------------------- */

export interface TranslatedResult {
  title: string
  blocks: TranslatedBlock[]
  cached: boolean
}

export interface TranslationOptions {
  locale: string
  signal?: AbortSignal
  onStage?: (stage: 'downloading' | 'translating') => void
  onProgress?: (completed: number, total: number) => void
}

export class TranslationError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options)
    this.name = 'TranslationError'
  }
}

function throwIfAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) throw new TranslationError('translation cancelled')
}

async function translateChunks(session: TranslatorSession, chunks: readonly string[], options: TranslationOptions): Promise<string> {
  const pieces: string[] = []
  let completed = 0
  for (const chunk of chunks) {
    throwIfAborted(options.signal)
    try {
      pieces.push(await session.translate(chunk))
    } catch (error) {
      throw new TranslationError('chunk translation failed', { cause: error })
    }
    completed += 1
    options.onProgress?.(completed, chunks.length)
  }
  return pieces.join('\n')
}

async function translateTextBlock(
  session: TranslatorSession,
  content: string,
  options: TranslationOptions,
): Promise<string> {
  const chunks = splitTranslationChunks(content)
  if (chunks.length === 0) return ''
  return translateChunks(session, chunks, options)
}

/**
 * Translate one advisory's title/summary and details into `locale`.
 *
 * The result is cached in memory and IndexedDB keyed by advisory id, modified
 * timestamp and target language, so reopening a drawer is instant and works
 * without the model.
 */
export async function translateAdvisory(record: VulnRecord, options: TranslationOptions): Promise<TranslatedResult> {
  const target = translationTargetFor(options.locale)
  if (!target) throw new TranslationError(`locale ${options.locale} has no translation target`)

  // Cached translations are usable even when the browser no longer exposes the
  // translation API (e.g. after a browser downgrade).
  const key = cacheKey(record, target)
  const memory = memoryCache.get(key)
  if (memory) return { title: memory.title, blocks: memory.blocks, cached: true }

  const api = getTranslatorApi()
  if (!api) throw new TranslationError('translation API unavailable')

  const availability = await translationAvailability(options.locale)
  if (availability === 'unsupported' || availability === 'unavailable') {
    throw new TranslationError('translation unavailable for this language pair')
  }
  throwIfAborted(options.signal)
  options.onStage?.(availability === 'available' ? 'translating' : 'downloading')

  let session: TranslatorSession
  try {
    session = await sessionFor(target)
  } catch (error) {
    throw new TranslationError('could not create the on-device translator', { cause: error })
  }
  options.onStage?.('translating')
  throwIfAborted(options.signal)

  const summary = (record.summary ?? '').trim()
  const title = summary ? await translateTextBlock(session, summary, options) : record.id

  const parsed = parseDetailBlocks((record.details ?? '').trim())
  const blocks: TranslatedBlock[] = []
  const totalTextBlocks = parsed.filter((block) => block.type === 'text').length
  let translatedBlocks = 0
  for (const block of parsed) {
    throwIfAborted(options.signal)
    if (block.type === 'code') {
      blocks.push(block)
      continue
    }
    const translated = await translateTextBlock(session, block.content, {
      ...options,
      onProgress: (completed, total) => {
        const base = translatedBlocks
        options.onProgress?.(base + completed, totalTextBlocks)
        void total
      },
    })
    translatedBlocks += 1
    if (translated.trim()) blocks.push({ type: 'text', content: translated })
  }

  const value: CachedTranslation = { key, title, blocks, translatedAt: new Date().toISOString() }
  memoryCache.set(key, value)
  void writeCachedTranslation(value)
  options.onProgress?.(Math.max(totalTextBlocks, 1), Math.max(totalTextBlocks, 1))
  return { title, blocks, cached: false }
}

/** Test-only helper: clear module-level caches. */
export function resetTranslationCachesForTests(): void {
  availabilityCache.clear()
  for (const session of sessions.values()) {
    void session.then((instance) => instance.destroy()).catch(() => {})
  }
  sessions.clear()
  memoryCache.clear()
  dbPromise = null
}
