/**
 * Thin parser worker shell.
 *
 * All heavy lifting lives in `src/core/parse.ts`, which is also imported
 * directly in environments without `Worker` (Node/vitest) and by the inline
 * fallback pool.
 */

import type { ParseTaskPayload, ParseTaskResult } from '../internal-types'
import { parseManifestBytes } from '../parse'
import type { WorkerRequest, WorkerResponse } from './protocol'

interface DedicatedWorkerScope {
  onmessage: ((event: MessageEvent<WorkerRequest>) => void) | null
  postMessage: (message: WorkerResponse) => void
}

const scope = globalThis as unknown as DedicatedWorkerScope

function parseTask(file: ParseTaskPayload): ParseTaskResult {
  try {
    const bytes = new Uint8Array(file.buffer, file.byteOffset, file.byteLength)
    return parseManifestBytes(file.path, bytes)
  } catch (error) {
    return { path: file.path, error: error instanceof Error ? error.message : String(error) }
  }
}

scope.onmessage = (event: MessageEvent<WorkerRequest>): void => {
  const request = event.data
  if (!request || request.type !== 'parse') return
  const results: ParseTaskResult[] = request.files.map(parseTask)
  scope.postMessage({ type: 'parsed', id: request.id, results })
}
