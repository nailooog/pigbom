import { useSyncExternalStore } from 'react'

export type RoutePath = '/' | '/bom' | '/sources'

export interface Route {
  path: RoutePath
  /** Raw hash without the leading '#'. */
  hash: string
}

function subscribe(callback: () => void): () => void {
  window.addEventListener('hashchange', callback)
  return () => window.removeEventListener('hashchange', callback)
}

function getSnapshot(): string {
  return window.location.hash
}

export function normalizeRoute(hash: string): Route {
  const raw = hash.startsWith('#') ? hash.slice(1) : hash
  const pathPart = raw.split('?')[0] ?? ''
  if (pathPart === '/bom' || pathPart === '/sources') return { path: pathPart, hash: raw }
  return { path: '/', hash: raw }
}

export function useRoute(): Route {
  const hash = useSyncExternalStore(subscribe, getSnapshot, getSnapshot)
  return normalizeRoute(hash)
}

export function navigate(path: string): void {
  const target = `#${path}`
  if (window.location.hash === target) return
  window.location.hash = target
}

/** Set the hash without creating a history entry (used for redirects). */
export function replaceRoute(path: string): void {
  const target = `#${path}`
  if (window.location.hash === target) return
  window.history.replaceState(null, '', target)
  window.dispatchEvent(new HashChangeEvent('hashchange'))
}

export function isExternalHref(href: string): boolean {
  return /^(https?:|mailto:)/.test(href)
}

// HMR safety: these modules hold React context/store singletons. A hot swap
// would orphan the existing provider, so reload the page instead.
if (import.meta.hot) {
  import.meta.hot.accept(() => {
    window.location.reload()
  })
}
