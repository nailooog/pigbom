/**
 * Parser worker pool.
 *
 * Parsing runs off the main thread whenever the environment supports dedicated
 * workers (all browsers). The pool is created lazily and capped at
 * `min(4, hardwareConcurrency)`. In Node/vitest — where no `Worker` global
 * exists — an inline pool runs the same pure parsers on the current thread.
 *
 * Manifest buffers are transferred (zero-copy) to workers; callers must not
 * reuse a `CandidateFile.bytes` view after handing it to the pool.
 */

import type { ParseTaskPayload, ParseTaskResult } from '../internal-types'
import { parseManifestBytes } from '../parse'
import type { WorkerRequest, WorkerResponse } from './protocol'

export interface ParserPool {
  /** Parse a batch of manifest files; results are returned in input order. */
  parse(files: ParseTaskPayload[], signal?: AbortSignal): Promise<ParseTaskResult[]>
  /** Terminate all workers and release resources. */
  dispose(): void
}

const MAX_WORKERS = 4

function desiredWorkerCount(): number {
  const hardware =
    typeof navigator !== 'undefined' && typeof navigator.hardwareConcurrency === 'number'
      ? navigator.hardwareConcurrency
      : 2
  return Math.max(1, Math.min(MAX_WORKERS, Math.floor(hardware / 2) || 1))
}

/** Inline pool used in Node and as a safety fallback. */
class InlineParserPool implements ParserPool {
  async parse(files: ParseTaskPayload[], signal?: AbortSignal): Promise<ParseTaskResult[]> {
    const results: ParseTaskResult[] = []
    for (const file of files) {
      if (signal?.aborted) throw new Error('Scan cancelled')
      const bytes = new Uint8Array(file.buffer, file.byteOffset, file.byteLength)
      results.push(parseManifestBytes(file.path, bytes))
      // Yield periodically so progress/abort callbacks can run between files.
      await new Promise<void>((resolve) => {
        setTimeout(resolve, 0)
      })
    }
    return results
  }

  dispose(): void {
    // Nothing to release.
  }
}

interface PendingRequest {
  resolve: (results: ParseTaskResult[]) => void
  reject: (error: Error) => void
}

interface WorkerSlot {
  worker: Worker
  pending: Map<number, PendingRequest>
  alive: boolean
}

interface ParseGroup {
  slot: WorkerSlot
  indexes: number[]
  payloads: ParseTaskPayload[]
}

class WorkerParserPool implements ParserPool {
  private readonly slots: WorkerSlot[] = []
  private nextRequestId = 1
  private disposed = false

  private ensureWorkers(count: number): WorkerSlot[] {
    const live = this.slots.filter((slot) => slot.alive)
    const wanted = Math.max(1, Math.min(count, desiredWorkerCount()))
    while (live.length < wanted) {
      // Vite statically rewrites this constructor so the worker is bundled.
      const worker = new Worker(new URL('./scan.worker.ts', import.meta.url), { type: 'module' })
      const slot: WorkerSlot = { worker, pending: new Map(), alive: true }
      worker.onmessage = (event: MessageEvent<WorkerResponse>) => {
        const response = event.data
        if (!response || response.type !== 'parsed') return
        const pending = slot.pending.get(response.id)
        if (!pending) return
        slot.pending.delete(response.id)
        pending.resolve(response.results)
      }
      worker.onerror = () => {
        slot.alive = false
        for (const pending of slot.pending.values()) {
          pending.reject(new Error('parser worker crashed'))
        }
        slot.pending.clear()
      }
      worker.onmessageerror = () => {
        slot.alive = false
        for (const pending of slot.pending.values()) {
          pending.reject(new Error('parser worker message could not be deserialized'))
        }
        slot.pending.clear()
      }
      this.slots.push(slot)
      live.push(slot)
    }
    return live
  }

  async parse(files: ParseTaskPayload[], signal?: AbortSignal): Promise<ParseTaskResult[]> {
    if (this.disposed) throw new Error('parser pool has been disposed')
    if (files.length === 0) return []
    if (signal?.aborted) throw new Error('Scan cancelled')
    const workers = this.ensureWorkers(files.length)
    const groups: ParseGroup[] = workers.map((slot) => ({ slot, indexes: [], payloads: [] }))
    files.forEach((file, index) => {
      const target = groups[index % groups.length]
      if (!target) return
      target.indexes.push(index)
      target.payloads.push(file)
    })
    const merged: ParseTaskResult[] = new Array(files.length)
    // Aborting must reject in-flight worker requests immediately instead of
    // waiting for the current parse batch to finish; the caller disposes the
    // pool and terminates the workers right after.
    const abortPending = () => {
      for (const slot of this.slots) {
        for (const pending of slot.pending.values()) pending.reject(new Error('Scan cancelled'))
        slot.pending.clear()
      }
    }
    if (signal) signal.addEventListener('abort', abortPending, { once: true })
    try {
      await Promise.all(
        groups
          .filter((group) => group.payloads.length > 0)
          .map(async (group) => {
            const id = this.nextRequestId
            this.nextRequestId += 1
            const request: WorkerRequest = { type: 'parse', id, files: group.payloads }
            const transfer = collectTransfers(group.payloads)
            const promise = new Promise<ParseTaskResult[]>((resolve, reject) => {
              group.slot.pending.set(id, { resolve, reject })
            })
            group.slot.worker.postMessage(request, transfer)
            const results = await promise
            group.indexes.forEach((fileIndex, position) => {
              const file = files[fileIndex] as ParseTaskPayload
              const result = results[position]
              merged[fileIndex] = result ?? { path: file.path, error: 'parser worker returned no result' }
            })
          }),
      )
    } finally {
      if (signal) signal.removeEventListener('abort', abortPending)
    }
    return merged
  }

  dispose(): void {
    this.disposed = true
    for (const slot of this.slots) {
      if (!slot.alive) continue
      slot.alive = false
      for (const pending of slot.pending.values()) {
        pending.reject(new Error('parser pool disposed'))
      }
      slot.pending.clear()
      try {
        slot.worker.terminate()
      } catch {
        // Worker may already be gone; nothing to do.
      }
    }
    this.slots.length = 0
  }
}

function collectTransfers(files: readonly ParseTaskPayload[]): Transferable[] {
  const transfer: Transferable[] = []
  const seen = new Set<ArrayBuffer>()
  for (const file of files) {
    if (file.buffer instanceof ArrayBuffer && !seen.has(file.buffer)) {
      seen.add(file.buffer)
      transfer.push(file.buffer)
    }
  }
  return transfer
}

/** Create the parser pool for the current environment. */
export function createParserPool(): ParserPool {
  if (typeof Worker !== 'undefined') {
    try {
      return new WorkerParserPool()
    } catch {
      return new InlineParserPool()
    }
  }
  return new InlineParserPool()
}
