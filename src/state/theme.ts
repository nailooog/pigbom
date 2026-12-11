import { create } from 'zustand'

export type ThemeMode = 'light' | 'dark' | 'system'
export type ResolvedTheme = 'light' | 'dark'

const THEME_MODE_KEY = 'pigbom.themeMode'
const THEME_RESOLVED_KEY = 'pigbom.theme'

const THEME_COLORS: Record<ResolvedTheme, string> = {
  light: '#f7f6f3',
  dark: '#0e0f12',
}

export interface ThemeState {
  mode: ThemeMode
  resolved: ResolvedTheme
  setMode: (mode: ThemeMode) => void
}

function prefersDark(): boolean {
  try {
    return window.matchMedia('(prefers-color-scheme: dark)').matches
  } catch {
    return false
  }
}

export function resolveTheme(mode: ThemeMode): ResolvedTheme {
  if (mode === 'system') return prefersDark() ? 'dark' : 'light'
  return mode
}

function readStoredMode(): ThemeMode {
  try {
    const storedMode = window.localStorage.getItem(THEME_MODE_KEY)
    if (storedMode === 'light' || storedMode === 'dark' || storedMode === 'system') return storedMode
    // index.html persists the resolved theme for flash-free boots; treat it as a
    // manual choice when no explicit mode preference exists.
    const storedResolved = window.localStorage.getItem(THEME_RESOLVED_KEY)
    if (storedResolved === 'light' || storedResolved === 'dark') return storedResolved
  } catch {
    /* Preferences are optional. */
  }
  return 'system'
}

function applyTheme(resolved: ResolvedTheme, mode: ThemeMode): void {
  const root = document.documentElement
  root.dataset['theme'] = resolved
  root.style.colorScheme = resolved
  const themeColor = THEME_COLORS[resolved]
  for (const meta of document.querySelectorAll('meta[name="theme-color"]')) {
    meta.setAttribute('content', themeColor)
  }
  try {
    window.localStorage.setItem(THEME_RESOLVED_KEY, resolved)
    window.localStorage.setItem(THEME_MODE_KEY, mode)
  } catch {
    /* Preferences are optional. */
  }
}

export const useThemeStore = create<ThemeState>()((set, get) => ({
  mode: 'system',
  resolved: prefersDark() ? 'dark' : 'light',
  setMode: (mode) => {
    const resolved = resolveTheme(mode)
    applyTheme(resolved, mode)
    set({ mode, resolved })
  },
}))

let mediaQuery: MediaQueryList | null = null

/** Called once at boot: reads the stored preference and subscribes to the OS theme. */
export function initTheme(): void {
  const mode = readStoredMode()
  const resolved = resolveTheme(mode)
  applyTheme(resolved, mode)
  useThemeStore.setState({ mode, resolved })

  if (mediaQuery) return
  try {
    mediaQuery = window.matchMedia('(prefers-color-scheme: dark)')
    mediaQuery.addEventListener('change', () => {
      const current = useThemeStore.getState()
      if (current.mode !== 'system') return
      const nextResolved = prefersDark() ? 'dark' : 'light'
      applyTheme(nextResolved, 'system')
      useThemeStore.setState({ resolved: nextResolved })
    })
  } catch {
    mediaQuery = null
  }
}

/** Cycle light → dark → system for the compact header toggle. */
export function nextThemeMode(mode: ThemeMode): ThemeMode {
  if (mode === 'light') return 'dark'
  if (mode === 'dark') return 'system'
  return 'light'
}

export function currentThemeMode(): ThemeMode {
  return useThemeStore.getState().mode
}

export function setThemeMode(mode: ThemeMode): void {
  useThemeStore.getState().setMode(mode)
}

// HMR safety: these modules hold React context/store singletons. A hot swap
// would orphan the existing provider, so reload the page instead.
if (import.meta.hot) {
  import.meta.hot.accept(() => {
    window.location.reload()
  })
}
