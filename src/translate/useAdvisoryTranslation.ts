/**
 * React hook that drives on-device translation for one advisory.
 *
 * - cached translations render immediately (even without a model),
 * - a browser that already has the language pair translates automatically,
 * - a browser that can download the pair shows an explicit action instead of
 *   silently downloading a model.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { VulnRecord } from '@/types'
import { useI18n } from '@/i18n'
import {
  getCachedTranslation,
  isTranslationSupported,
  translateAdvisory,
  translationAvailability,
  type TranslatedBlock,
} from './client'
import { translationTargetFor } from './languages'

export type TranslationStatus =
  | 'idle'
  | 'unsupported'
  | 'unavailable'
  | 'downloadable'
  | 'downloading'
  | 'translating'
  | 'done'
  | 'error'

export interface AdvisoryTranslation {
  status: TranslationStatus
  /** Translated summary/title, when available. */
  title: string | null
  /** Translated details blocks (code blocks are preserved verbatim). */
  blocks: TranslatedBlock[] | null
  translated: boolean
  showingTranslated: boolean
  supported: boolean
  progress: { done: number; total: number } | null
  start: () => void
  showOriginal: () => void
  showTranslation: () => void
  retry: () => void
}

interface State {
  status: TranslationStatus
  title: string | null
  blocks: TranslatedBlock[] | null
  showingTranslated: boolean
  progress: { done: number; total: number } | null
}

const EMPTY: State = {
  status: 'idle',
  title: null,
  blocks: null,
  showingTranslated: false,
  progress: null,
}

export function useAdvisoryTranslation(record: VulnRecord | null): AdvisoryTranslation {
  const { locale } = useI18n()
  const target = useMemo(() => translationTargetFor(locale), [locale])
  const supported = target !== null && isTranslationSupported()
  const [state, setState] = useState<State>(EMPTY)
  const abortRef = useRef<AbortController | null>(null)
  const runIdRef = useRef(0)

  const recordId = record?.id ?? null
  const recordModified = record?.modified ?? ''

  const runTranslation = useCallback(
    async (auto: boolean) => {
      if (!record || !target) return
      const runId = runIdRef.current + 1
      runIdRef.current = runId
      abortRef.current?.abort()
      const controller = new AbortController()
      abortRef.current = controller
      setState((previous) => ({
        ...previous,
        status: 'translating',
        progress: null,
        showingTranslated: false,
      }))
      try {
        const result = await translateAdvisory(record, {
          locale,
          signal: controller.signal,
          onStage: (stage) => {
            if (runIdRef.current !== runId) return
            setState((previous) => ({ ...previous, status: stage === 'downloading' ? 'downloading' : 'translating' }))
          },
          onProgress: (done, total) => {
            if (runIdRef.current !== runId) return
            setState((previous) => ({ ...previous, progress: { done, total } }))
          },
        })
        if (runIdRef.current !== runId) return
        setState({
          status: 'done',
          title: result.title,
          blocks: result.blocks,
          showingTranslated: true,
          progress: null,
        })
      } catch {
        if (controller.signal.aborted || runIdRef.current !== runId) return
        setState((previous) => ({ ...previous, status: auto ? 'downloadable' : 'error', progress: null }))
      }
    },
    [locale, record, target],
  )

  useEffect(() => {
    runIdRef.current += 1
    abortRef.current?.abort()
    setState(EMPTY)
    if (!record || !target || !supported) {
      setState({ ...EMPTY, status: supported ? 'idle' : 'unsupported' })
      return
    }
    let cancelled = false
    const prepare = async (): Promise<void> => {
      const cached = await getCachedTranslation(record, locale)
      if (cancelled) return
      if (cached) {
        setState({
          status: 'done',
          title: cached.title,
          blocks: cached.blocks,
          showingTranslated: true,
          progress: null,
        })
        return
      }
      const availability = await translationAvailability(locale)
      if (cancelled) return
      if (availability === 'available') {
        void runTranslation(true)
        return
      }
      if (availability === 'downloadable' || availability === 'downloading') {
        setState((previous) => ({ ...previous, status: 'downloadable' }))
        return
      }
      setState((previous) => ({ ...previous, status: availability === 'unavailable' ? 'unavailable' : 'unsupported' }))
    }
    void prepare()
    return () => {
      cancelled = true
      runIdRef.current += 1
      abortRef.current?.abort()
    }
  }, [locale, recordId, recordModified, runTranslation, supported, target, record])

  const start = useCallback(() => {
    void runTranslation(false)
  }, [runTranslation])
  const retry = start
  const showOriginal = useCallback(() => {
    setState((previous) => ({ ...previous, showingTranslated: false }))
  }, [])
  const showTranslation = useCallback(() => {
    setState((previous) => ({ ...previous, showingTranslated: previous.title !== null }))
  }, [])

  return {
    status: state.status,
    title: state.title,
    blocks: state.blocks,
    translated: state.title !== null,
    showingTranslated: state.showingTranslated,
    supported,
    progress: state.progress,
    start,
    showOriginal,
    showTranslation,
    retry,
  }
}
