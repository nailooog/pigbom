import { create } from 'zustand'
import type {
  BomDocument,
  Ecosystem,
  ScanProgress,
  Severity,
  VulnDbMeta,
  VulnMatch,
  VulnQueryProgress,
} from '@/types'
import type {
  ComponentFilters,
  ComponentSort,
  ComponentSortKey,
  ExpansionState,
  ScopeFilter,
  SortDirection,
  VulnFilters,
} from '@/utils/derive'
import {
  DEFAULT_EXPANSION,
  EMPTY_COMPONENT_FILTERS,
  EMPTY_VULN_FILTERS,
  isNodeExpanded,
  type TreeNodeKind,
} from '@/utils/derive'

/* -------------------------------------------------------------------------- */
/* Types                                                                      */
/* -------------------------------------------------------------------------- */

export type ScanStatus = 'idle' | 'scanning' | 'done' | 'error'
export type VulnStatus = 'idle' | 'loading' | 'done' | 'error'
export type MetaStatus = 'idle' | 'loading' | 'done' | 'error'
export type WorkspaceTab = 'components' | 'vulns'
export type ViewMode = 'tree' | 'table'

export type DrawerState =
  | { kind: 'none' }
  | { kind: 'component'; ref: string }
  | { kind: 'vulnerability'; id: string; fromComponentRef?: string }

export interface ToastItem {
  id: number
  message: string
  tone: 'default' | 'error'
}

export interface ScanState {
  status: ScanStatus
  progress: ScanProgress | null
  doc: BomDocument | null
  error: string | null
  /** Machine-readable scan failure code (from `ScanError.code`). */
  errorCode: string | null
  startedAt: number | null
  finishedAt: number | null
  /** Display name of the upload, when available (in memory only). */
  inputName: string | null
}

export interface VulnState {
  status: VulnStatus
  progress: VulnQueryProgress | null
  matches: VulnMatch[]
  meta: VulnDbMeta | null
  error: string | null
  warnings: string[]
}

export interface MetaState {
  status: MetaStatus
  data: VulnDbMeta | null
  error: string | null
}

export interface UiState {
  tab: WorkspaceTab
  view: ViewMode
  componentFilters: ComponentFilters
  vulnFilters: VulnFilters
  sort: ComponentSort | null
  expansion: ExpansionState
  vulnExpanded: Record<string, boolean>
  drawer: DrawerState
  exportOpen: boolean
  toasts: ToastItem[]
}

export interface AppState {
  scan: ScanState
  vuln: VulnState
  meta: MetaState
  ui: UiState

  startScan: (files: File[]) => Promise<void>
  retryScan: () => Promise<void>
  cancelScan: () => void
  runVulnerabilityQuery: () => Promise<void>
  loadMeta: () => Promise<void>
  /** DEV-only `?demo=1` fixture loader. */
  loadDemo: () => Promise<void>

  setTab: (tab: WorkspaceTab) => void
  setView: (view: ViewMode) => void
  setComponentFilter: <K extends keyof ComponentFilters>(key: K, value: ComponentFilters[K]) => void
  setComponentScope: (scope: ScopeFilter) => void
  toggleComponentEcosystem: (ecosystem: Ecosystem) => void
  setVulnFilter: <K extends keyof VulnFilters>(key: K, value: VulnFilters[K]) => void
  toggleVulnEcosystem: (ecosystem: Ecosystem) => void
  toggleVulnSeverity: (severity: Severity) => void
  resetComponentFilters: () => void
  resetVulnFilters: () => void
  toggleSort: (key: ComponentSortKey) => void
  setSort: (sort: ComponentSort | null) => void
  toggleExpansion: (kind: TreeNodeKind, key: string) => void
  expandAll: () => void
  collapseAll: () => void
  toggleVulnGroup: (id: string) => void
  openComponent: (ref: string) => void
  openVulnerability: (id: string, fromComponentRef?: string) => void
  closeDrawer: () => void
  setExportOpen: (open: boolean) => void
  pushToast: (message: string, tone?: ToastItem['tone']) => void
  dismissToast: (id: number) => void
}

/* -------------------------------------------------------------------------- */
/* Initial state                                                              */
/* -------------------------------------------------------------------------- */

function emptyScanState(): ScanState {
  return {
    status: 'idle',
    progress: null,
    doc: null,
    error: null,
    errorCode: null,
    startedAt: null,
    finishedAt: null,
    inputName: null,
  }
}

function emptyVulnState(): VulnState {
  return { status: 'idle', progress: null, matches: [], meta: null, error: null, warnings: [] }
}

function emptyUiState(): UiState {
  return {
    tab: 'components',
    view: 'tree',
    componentFilters: EMPTY_COMPONENT_FILTERS,
    vulnFilters: EMPTY_VULN_FILTERS,
    sort: null,
    expansion: DEFAULT_EXPANSION,
    vulnExpanded: {},
    drawer: { kind: 'none' },
    exportOpen: false,
    toasts: [],
  }
}

/* -------------------------------------------------------------------------- */
/* Module-level controller/handles (intentionally outside React state)        */
/* -------------------------------------------------------------------------- */

let scanController: AbortController | null = null
let vulnController: AbortController | null = null
let metaController: AbortController | null = null
let lastFiles: File[] = []
let toastSequence = 0

function isAbortError(error: unknown): boolean {
  return (
    (error instanceof DOMException && error.name === 'AbortError') ||
    (error instanceof Error && error.name === 'AbortError')
  )
}

export function errorMessageOf(error: unknown): string {
  if (error instanceof Error) return error.message
  if (typeof error === 'string') return error
  return ''
}

function nextSort(key: ComponentSortKey, sort: ComponentSort | null): ComponentSort {
  if (!sort || sort.key !== key) return { key, direction: 'asc' }
  const direction: SortDirection = sort.direction === 'asc' ? 'desc' : 'asc'
  return { key, direction }
}

/* -------------------------------------------------------------------------- */
/* Store                                                                      */
/* -------------------------------------------------------------------------- */

export const useAppStore = create<AppState>()((set, get) => ({
  scan: emptyScanState(),
  vuln: emptyVulnState(),
  meta: { status: 'idle', data: null, error: null },
  ui: emptyUiState(),

  startScan: async (files) => {
    if (files.length === 0) return
    lastFiles = files
    scanController?.abort()
    vulnController?.abort()
    const controller = new AbortController()
    scanController = controller
    const inputName = files.length === 1 ? (files[0]?.name ?? null) : null

    set((state) => ({
      scan: {
        ...emptyScanState(),
        status: 'scanning',
        startedAt: Date.now(),
        inputName,
      },
      vuln: emptyVulnState(),
      ui: {
        ...state.ui,
        tab: 'components',
        view: 'tree',
        componentFilters: EMPTY_COMPONENT_FILTERS,
        vulnFilters: EMPTY_VULN_FILTERS,
        sort: null,
        expansion: DEFAULT_EXPANSION,
        vulnExpanded: {},
        drawer: { kind: 'none' },
        exportOpen: false,
      },
    }))

    try {
      const { scanFiles } = await import('@/core')
      let lastEmit = 0
      let lastPhase: ScanProgress['phase'] | null = null
      const doc = await scanFiles(files, {
        signal: controller.signal,
        onProgress: (progress) => {
          if (controller.signal.aborted) return
          const now = Date.now()
          if (now - lastEmit < 80 && progress.phase === lastPhase) return
          lastEmit = now
          lastPhase = progress.phase
          set((state) => (state.scan.status === 'scanning' ? { scan: { ...state.scan, progress } } : {}))
        },
      })
      if (controller.signal.aborted) return
      set((state) => ({
        scan: { ...state.scan, status: 'done', progress: null, doc, finishedAt: Date.now(), error: null },
      }))
      void get().runVulnerabilityQuery()
    } catch (error) {
      const code = error instanceof Error && 'code' in error ? String((error as Error & { code: unknown }).code) : null
      if (controller.signal.aborted || isAbortError(error) || code === 'cancelled') {
        set((state) => (state.scan.status === 'scanning'
          ? { scan: { ...state.scan, status: 'idle', progress: null } }
          : {}))
        return
      }
      set((state) => ({
        scan: {
          ...state.scan,
          status: 'error',
          progress: null,
          doc: null,
          error: errorMessageOf(error),
          errorCode: code,
          finishedAt: Date.now(),
        },
      }))
    }
  },

  retryScan: async () => {
    if (lastFiles.length === 0) return
    await get().startScan(lastFiles)
  },

  cancelScan: () => {
    scanController?.abort()
    scanController = null
    set((state) => (state.scan.status === 'scanning'
      ? { scan: { ...state.scan, status: 'idle', progress: null } }
      : {}))
  },

  runVulnerabilityQuery: async () => {
    const doc = get().scan.doc
    if (!doc) return
    vulnController?.abort()
    const controller = new AbortController()
    vulnController = controller
    set((state) => ({ vuln: { ...state.vuln, status: 'loading', progress: null, matches: [], error: null, warnings: [] } }))

    try {
      const { queryVulnerabilities } = await import('@/vuln')
      let lastProgress = 0
      let lastPartial = 0
      const result = await queryVulnerabilities(doc.components, {
        signal: controller.signal,
        onProgress: (progress) => {
          if (controller.signal.aborted) return
          const now = Date.now()
          if (now - lastProgress < 80) return
          lastProgress = now
          set((state) => (state.vuln.status === 'loading' ? { vuln: { ...state.vuln, progress } } : {}))
        },
        onPartial: (matches) => {
          if (controller.signal.aborted) return
          const now = Date.now()
          if (now - lastPartial < 120) return
          lastPartial = now
          set((state) => (state.vuln.status === 'loading' ? { vuln: { ...state.vuln, matches } } : {}))
        },
      })
      if (controller.signal.aborted) return
      if (result.warnings.some((warning) => warning.startsWith('VULN_DB_UNAVAILABLE'))) {
        set((state) => ({
          vuln: {
            status: 'error',
            progress: null,
            matches: result.matches,
            meta: result.meta ?? state.vuln.meta,
            error: null,
            warnings: result.warnings,
          },
        }))
        return
      }
      set((state) => ({
        vuln: {
          status: 'done',
          progress: null,
          matches: result.matches,
          meta: result.meta ?? state.vuln.meta,
          error: null,
          warnings: result.warnings,
        },
      }))
      if (result.meta) {
        set({ meta: { status: 'done', data: result.meta, error: null } })
      }
    } catch (error) {
      if (controller.signal.aborted || isAbortError(error)) return
      set((state) => ({ vuln: { ...state.vuln, status: 'error', progress: null, error: errorMessageOf(error) } }))
    }
  },

  loadMeta: async () => {
    metaController?.abort()
    const controller = new AbortController()
    metaController = controller
    set((state) => ({ meta: { ...state.meta, status: 'loading', error: null } }))
    try {
      const { loadVulnMeta } = await import('@/vuln')
      const data = await loadVulnMeta(undefined, controller.signal)
      if (controller.signal.aborted) return
      set({ meta: { status: 'done', data, error: null } })
    } catch (error) {
      if (controller.signal.aborted || isAbortError(error)) return
      set({ meta: { status: 'error', data: null, error: errorMessageOf(error) } })
    }
  },

  loadDemo: async () => {
    if (!import.meta.env.DEV) return
    try {
      const demo = await import('@/utils/demo')
      const doc = demo.createDemoDocument()
      const result = demo.createDemoVulnResult()
      scanController?.abort()
      vulnController?.abort()
      set((state) => ({
        scan: {
          status: 'done',
          progress: null,
          doc,
          error: null,
          errorCode: null,
          startedAt: Date.now() - doc.stats.durationMs,
          finishedAt: Date.now(),
          inputName: doc.source.name,
        },
        vuln: { status: 'done', progress: null, matches: result.matches, meta: result.meta, error: null, warnings: [] },
        meta: { status: 'done', data: result.meta, error: null },
        ui: {
          ...emptyUiState(),
          toasts: state.ui.toasts,
        },
      }))
    } catch (error) {
      set((state) => ({ scan: { ...state.scan, status: 'error', error: errorMessageOf(error) } }))
    }
  },

  setTab: (tab) => set((state) => ({ ui: { ...state.ui, tab } })),
  setView: (view) => set((state) => ({ ui: { ...state.ui, view } })),

  setComponentFilter: (key, value) =>
    set((state) => ({
      ui: { ...state.ui, componentFilters: { ...state.ui.componentFilters, [key]: value } },
    })),

  setComponentScope: (scope) =>
    set((state) => ({ ui: { ...state.ui, componentFilters: { ...state.ui.componentFilters, scope } } })),

  toggleComponentEcosystem: (ecosystem) =>
    set((state) => {
      const current = state.ui.componentFilters.ecosystems
      const ecosystems = current.includes(ecosystem)
        ? current.filter((entry) => entry !== ecosystem)
        : [...current, ecosystem]
      return { ui: { ...state.ui, componentFilters: { ...state.ui.componentFilters, ecosystems } } }
    }),

  setVulnFilter: (key, value) =>
    set((state) => ({ ui: { ...state.ui, vulnFilters: { ...state.ui.vulnFilters, [key]: value } } })),

  toggleVulnEcosystem: (ecosystem) =>
    set((state) => {
      const current = state.ui.vulnFilters.ecosystems
      const ecosystems = current.includes(ecosystem)
        ? current.filter((entry) => entry !== ecosystem)
        : [...current, ecosystem]
      return { ui: { ...state.ui, vulnFilters: { ...state.ui.vulnFilters, ecosystems } } }
    }),

  toggleVulnSeverity: (severity) =>
    set((state) => {
      const current = state.ui.vulnFilters.severities
      const severities = current.includes(severity)
        ? current.filter((entry) => entry !== severity)
        : [...current, severity]
      return { ui: { ...state.ui, vulnFilters: { ...state.ui.vulnFilters, severities } } }
    }),

  resetComponentFilters: () =>
    set((state) => ({ ui: { ...state.ui, componentFilters: EMPTY_COMPONENT_FILTERS } })),

  resetVulnFilters: () => set((state) => ({ ui: { ...state.ui, vulnFilters: EMPTY_VULN_FILTERS } })),

  toggleSort: (key) => set((state) => ({ ui: { ...state.ui, sort: nextSort(key, state.ui.sort) } })),
  setSort: (sort) => set((state) => ({ ui: { ...state.ui, sort } })),

  toggleExpansion: (kind, key) =>
    set((state) => {
      const expanded = isNodeExpanded(state.ui.expansion, kind, key)
      return {
        ui: {
          ...state.ui,
          expansion: {
            mode: state.ui.expansion.mode,
            overrides: { ...state.ui.expansion.overrides, [key]: !expanded },
          },
        },
      }
    }),

  expandAll: () =>
    set((state) => ({ ui: { ...state.ui, expansion: { mode: 'all', overrides: {} as Record<string, boolean> } } })),

  collapseAll: () =>
    set((state) => ({ ui: { ...state.ui, expansion: { mode: 'none', overrides: {} } } })),

  toggleVulnGroup: (id) =>
    set((state) => ({
      ui: { ...state.ui, vulnExpanded: { ...state.ui.vulnExpanded, [id]: !state.ui.vulnExpanded[id] } },
    })),

  openComponent: (ref) => set((state) => ({ ui: { ...state.ui, drawer: { kind: 'component', ref } } })),
  openVulnerability: (id, fromComponentRef) =>
    set((state) => ({ ui: { ...state.ui, drawer: { kind: 'vulnerability', id, fromComponentRef } } })),
  closeDrawer: () => set((state) => ({ ui: { ...state.ui, drawer: { kind: 'none' } } })),
  setExportOpen: (open) => set((state) => ({ ui: { ...state.ui, exportOpen: open } })),

  pushToast: (message, tone = 'default') => {
    toastSequence += 1
    const id = toastSequence
    set((state) => ({ ui: { ...state.ui, toasts: [...state.ui.toasts, { id, message, tone }] } }))
    window.setTimeout(() => get().dismissToast(id), 3800)
  },

  dismissToast: (id) =>
    set((state) => ({ ui: { ...state.ui, toasts: state.ui.toasts.filter((toast) => toast.id !== id) } })),
}))

/* -------------------------------------------------------------------------- */
/* Convenience hooks                                                          */
/* -------------------------------------------------------------------------- */

export function useScanDoc(): BomDocument | null {
  return useAppStore((state) => state.scan.doc)
}

export function hasDocument(): boolean {
  return useAppStore.getState().scan.doc !== null
}

// HMR safety: these modules hold React context/store singletons. A hot swap
// would orphan the existing provider, so reload the page instead.
if (import.meta.hot) {
  import.meta.hot.accept(() => {
    window.location.reload()
  })
}
