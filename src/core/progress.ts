/**
 * Throttled progress reporting for the scan pipeline.
 *
 * The UI callback is invoked at most once per `PROGRESS_THROTTLE_MS` (50 ms)
 * and always receives a final `done` event; expensive consumers therefore
 * cannot slow down extraction/parsing.
 */

import type { ScanPhase, ScanProgress } from '@/types'
import { PROGRESS_THROTTLE_MS } from './constants'

export interface ProgressReporterOptions {
  onProgress?: (progress: ScanProgress) => void
  /** Injectable clock (tests). */
  now?: () => number
}

export class ProgressReporter {
  private readonly onProgress?: (progress: ScanProgress) => void
  private readonly now: () => number
  private lastEmit = Number.NEGATIVE_INFINITY
  private phase: ScanPhase = 'reading'
  private progress: ScanProgress = {
    phase: 'reading',
    filesRead: 0,
    bytesRead: 0,
    manifests: 0,
    components: 0,
  }
  private closed = false

  constructor(options: ProgressReporterOptions = {}) {
    this.onProgress = options.onProgress
    this.now = options.now ?? (() => Date.now())
  }

  /** Switch phase; the transition is emitted immediately (throttled). */
  setPhase(phase: ScanPhase): void {
    if (this.phase === phase) return
    this.phase = phase
    this.progress.phase = phase
    this.emit(false)
  }

  /** Merge counters into the current progress snapshot. */
  update(update: Partial<ScanProgress>): void {
    this.progress = { ...this.progress, ...update, phase: update.phase ?? this.phase }
    this.emit(false)
  }

  /** Emit the terminal `done` progress event. */
  finish(): void {
    if (this.closed) return
    this.closed = true
    this.phase = 'done'
    this.progress = { ...this.progress, phase: 'done', pct: 1 }
    this.emit(true)
  }

  private emit(force: boolean): void {
    if (!this.onProgress) return
    const timestamp = this.now()
    if (!force && timestamp - this.lastEmit < PROGRESS_THROTTLE_MS) return
    this.lastEmit = timestamp
    try {
      this.onProgress({ ...this.progress })
    } catch {
      // A throwing progress callback must never break a scan.
    }
  }
}
