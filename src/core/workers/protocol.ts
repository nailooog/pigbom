/**
 * Worker protocol between the scan orchestrator and parser workers.
 *
 * Manifests are decoded and parsed inside the worker; only plain parsed
 * manifests (structured-clone friendly) travel back.
 */

import type { ParseTaskPayload, ParseTaskResult } from '../internal-types'

export interface ParseRequest {
  type: 'parse'
  id: number
  files: ParseTaskPayload[]
}

export interface ParseResponse {
  type: 'parsed'
  id: number
  results: ParseTaskResult[]
}

export type WorkerRequest = ParseRequest
export type WorkerResponse = ParseResponse
