/**
 * Typed errors surfaced by the scan engine.
 *
 * The UI switches on `code` to render actionable messages (wrong file type,
 * encrypted archive, cancelled scan, ...), so every failure that is the user's
 * problem rather than a bug must be a `ScanError`.
 */

export type ScanErrorCode =
  /** Archive/input format not supported (rar, bzip2, 7z, ...). */
  | 'unsupported-format'
  /** Archive is structurally damaged / cannot be parsed. */
  | 'corrupt-archive'
  /** Archive is password protected; entry contents are unavailable. */
  | 'encrypted-archive'
  /** A hard limit was hit before any usable output could be produced. */
  | 'limits-exceeded'
  /** The caller aborted the scan through `ScanOptions.signal`. */
  | 'cancelled'
  /** No input files were supplied. */
  | 'no-input'
  /** Reading an input file failed. */
  | 'read-failed'
  /** Unexpected engine failure. */
  | 'internal'

export interface ScanErrorOptions {
  cause?: unknown
  /** Extra machine-readable context (path, limit, ...). */
  details?: Record<string, unknown>
}

export class ScanError extends Error {
  readonly code: ScanErrorCode
  readonly details?: Record<string, unknown>

  constructor(code: ScanErrorCode, message: string, options: ScanErrorOptions = {}) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause })
    this.name = 'ScanError'
    this.code = code
    this.details = options.details
  }
}

export function isScanError(value: unknown): value is ScanError {
  return value instanceof ScanError
}

/** Error returned when the caller aborts a scan; also matches `AbortError` consumers. */
export function cancellationError(): ScanError {
  return new ScanError('cancelled', 'Scan cancelled')
}

/**
 * Normalize any thrown value into a `ScanError`. Already typed errors pass
 * through untouched so callers can keep the original code.
 */
export function toScanError(value: unknown, fallback: ScanErrorCode = 'internal'): ScanError {
  if (isScanError(value)) return value
  if (value instanceof Error) {
    return new ScanError(fallback, value.message || 'Scan failed', { cause: value })
  }
  return new ScanError(fallback, String(value) || 'Scan failed')
}

/** Throw a cancellation error when the signal has been aborted. */
export function throwIfAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) throw cancellationError()
}
