/**
 * Two-level cache for the offline vulnerability database.
 *
 * 1. An in-memory `Map` for the current page session (fast path, survives
 *    repeated scans with the same database generation).
 * 2. An IndexedDB object store for cross-session persistence, so the scanner
 *    can still match a BOM while offline.
 *
 * Every entry is keyed by the database `generatedAt` timestamp; entries from an
 * older generation are never used ("skip stale data") and are pruned when a
 * newer database is loaded.  All IndexedDB access is best-effort: private-mode
 * browsers, quota errors, or a missing implementation (Node tests) simply
 * degrade to the in-memory cache.
 */

import type { VulnDbMeta, VulnShard } from '@/types/vuln'
import { shardCacheKey } from './bucket'

export interface CachedShard {
  generatedAt: string
  shard: VulnShard
}

export interface CachedMeta {
  generatedAt: string
  meta: VulnDbMeta
}

const DB_NAME = 'pigbom-vuln-db'
const DB_VERSION = 1
const SHARD_STORE = 'shards'
const META_STORE = 'meta'

const memoryShards = new Map<string, CachedShard>()
const memoryMeta = new Map<string, CachedMeta>()

let dbPromise: Promise<IDBDatabase | null> | null = null

function indexedDbFactory(): IDBFactory | null {
  try {
    const candidate = (globalThis as { indexedDB?: IDBFactory }).indexedDB
    return candidate ?? null
  } catch {
    return null
  }
}

function openDb(): Promise<IDBDatabase | null> {
  if (dbPromise) return dbPromise
  const factory = indexedDbFactory()
  if (!factory) {
    dbPromise = Promise.resolve(null)
    return dbPromise
  }
  dbPromise = new Promise<IDBDatabase | null>((resolve) => {
    let settled = false
    const done = (value: IDBDatabase | null): void => {
      if (settled) return
      settled = true
      resolve(value)
    }
    try {
      const request = factory.open(DB_NAME, DB_VERSION)
      request.onupgradeneeded = () => {
        const db = request.result
        try {
          if (!db.objectStoreNames.contains(SHARD_STORE)) db.createObjectStore(SHARD_STORE)
          if (!db.objectStoreNames.contains(META_STORE)) db.createObjectStore(META_STORE)
        } catch {
          /* ignore upgrade errors */
        }
      }
      request.onsuccess = () => done(request.result)
      request.onerror = () => done(null)
      request.onblocked = () => done(null)
      // Safety net: IndexedDB can hang forever in odd browser states.
      setTimeout(() => done(null), 5_000)
    } catch {
      done(null)
    }
  })
  return dbPromise
}

function requestToPromise<T>(request: IDBRequest<T>): Promise<T | null> {
  return new Promise((resolve) => {
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => resolve(null)
  })
}

/** Read one shard entry from persistent storage. */
export async function idbGetShard(ecosystem: string, bucket: number, generatedAt: string): Promise<CachedShard | null> {
  const key = shardCacheKey(ecosystem, bucket, generatedAt)
  const memory = memoryShards.get(key)
  if (memory && memory.generatedAt === generatedAt) return memory
  const db = await openDb()
  if (!db) return null
  try {
    const tx = db.transaction(SHARD_STORE, 'readonly')
    const value = await requestToPromise(tx.objectStore(SHARD_STORE).get(key) as IDBRequest<CachedShard | undefined>)
    if (!value || value.generatedAt !== generatedAt || !value.shard) return null
    memoryShards.set(key, value)
    return value
  } catch {
    return null
  }
}

/** Persist one shard entry (best effort). */
export async function idbPutShard(ecosystem: string, bucket: number, entry: CachedShard): Promise<void> {
  const key = shardCacheKey(ecosystem as never, bucket, entry.generatedAt)
  memoryShards.set(key, entry)
  const db = await openDb()
  if (!db) return
  try {
    const tx = db.transaction(SHARD_STORE, 'readwrite')
    tx.objectStore(SHARD_STORE).put(entry, key)
  } catch {
    /* quota / private mode: ignore */
  }
}

/** Read the cached metadata document for a given database URL. */
export async function idbGetMeta(dataUrl: string, generatedAt?: string): Promise<VulnDbMeta | null> {
  const cached = memoryMeta.get(dataUrl)
  if (cached && (!generatedAt || cached.generatedAt === generatedAt)) return cached.meta
  const db = await openDb()
  if (!db) return null
  try {
    const tx = db.transaction(META_STORE, 'readonly')
    const value = await requestToPromise(tx.objectStore(META_STORE).get(dataUrl) as IDBRequest<CachedMeta | undefined>)
    if (!value || !value.meta) return null
    if (generatedAt && value.generatedAt !== generatedAt) return null
    memoryMeta.set(dataUrl, value)
    return value.meta
  } catch {
    return null
  }
}

/** Persist metadata for offline use (best effort). */
export async function idbPutMeta(dataUrl: string, meta: VulnDbMeta): Promise<void> {
  const entry: CachedMeta = { generatedAt: meta.generatedAt, meta }
  memoryMeta.set(dataUrl, entry)
  const db = await openDb()
  if (!db) return
  try {
    const tx = db.transaction(META_STORE, 'readwrite')
    tx.objectStore(META_STORE).put(entry, dataUrl)
  } catch {
    /* ignore */
  }
}

/**
 * Delete shard entries that belong to older database generations.
 * Called after a fresh `meta.json` was loaded; failures are ignored.
 */
export async function pruneStaleShards(generatedAt: string): Promise<void> {
  for (const [key, value] of memoryShards) {
    if (value.generatedAt !== generatedAt) memoryShards.delete(key)
  }
  const db = await openDb()
  if (!db) return
  try {
    const tx = db.transaction(SHARD_STORE, 'readwrite')
    const store = tx.objectStore(SHARD_STORE)
    const request = store.openCursor()
    request.onsuccess = () => {
      const cursor = request.result
      if (!cursor) return
      const value = cursor.value as CachedShard | undefined
      if (value && value.generatedAt !== generatedAt) cursor.delete()
      cursor.continue()
    }
  } catch {
    /* ignore */
  }
}

/** Read a shard from the in-memory cache only. */
export function getMemoryShard(ecosystem: string, bucket: number, generatedAt: string): CachedShard | null {
  const value = memoryShards.get(shardCacheKey(ecosystem, bucket, generatedAt))
  return value && value.generatedAt === generatedAt ? value : null
}

/** Store a shard in the in-memory cache (also used by tests). */
export function setMemoryShard(ecosystem: string, bucket: number, entry: CachedShard): void {
  memoryShards.set(shardCacheKey(ecosystem as never, bucket, entry.generatedAt), entry)
}

/** Reset all caches (test helper; not used by the application). */
export function __resetVulnCaches(): void {
  memoryShards.clear()
  memoryMeta.clear()
  dbPromise = null
}
