/**
 * Resolution and normalization of `ScanOptions` limits.
 */

import type { ScanOptions } from '@/types'
import { DEFAULT_MAX_BYTES, DEFAULT_MAX_COMPONENTS, DEFAULT_MAX_FILES } from './constants'

export interface ResolvedLimits {
  maxFiles: number
  maxBytes: number
  maxComponents: number
  includeDev: boolean
  scanInstalledTrees: boolean
}

function positiveInt(value: number | undefined, fallback: number, label: string): number {
  if (value === undefined) return fallback
  if (!Number.isFinite(value) || value < 1) {
    throw new RangeError(`ScanOptions.${label} must be a positive finite number`)
  }
  return Math.floor(value)
}

function booleanOption(value: boolean | undefined, fallback: boolean): boolean {
  return typeof value === 'boolean' ? value : fallback
}

/** Apply defaults and validate caller-provided options. */
export function resolveLimits(options: ScanOptions | undefined): ResolvedLimits {
  return {
    maxFiles: positiveInt(options?.maxFiles, DEFAULT_MAX_FILES, 'maxFiles'),
    maxBytes: positiveInt(options?.maxBytes, DEFAULT_MAX_BYTES, 'maxBytes'),
    maxComponents: positiveInt(options?.maxComponents, DEFAULT_MAX_COMPONENTS, 'maxComponents'),
    includeDev: booleanOption(options?.includeDev, true),
    scanInstalledTrees: booleanOption(options?.scanInstalledTrees, true),
  }
}
