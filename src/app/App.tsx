import { useEffect } from 'react'
import type { ReactNode } from 'react'
import { useI18n } from '@/i18n'
import { useAppStore } from '@/state/app-store'
import { replaceRoute, useRoute } from '@/app/router'
import { Header } from '@/components/layout/Header'
import { Footer } from '@/components/layout/Footer'
import { DrawerHost } from '@/components/drawers/DrawerHost'
import { ExportDialog } from '@/components/export/ExportDialog'
import { ToastHost } from '@/components/ui/ToastHost'
import { HomePage } from './pages/HomePage'
import { SourcesPage } from './pages/SourcesPage'
import { WorkspacePage } from './pages/WorkspacePage'

export function App() {
  const { t } = useI18n()
  const route = useRoute()
  const doc = useAppStore((state) => state.scan.doc)
  const loadMeta = useAppStore((state) => state.loadMeta)
  const loadDemo = useAppStore((state) => state.loadDemo)

  useEffect(() => {
    void loadMeta()
  }, [loadMeta])

  useEffect(() => {
    if (!import.meta.env.DEV) return
    const params = new URLSearchParams(window.location.search)
    if (params.get('demo') !== '1') return
    void (async () => {
      const startOnHome = window.location.hash === '' || window.location.hash === '#/'
      await loadDemo()
      if (startOnHome) window.location.hash = '#/bom'
    })()
  }, [loadDemo])

  useEffect(() => {
    if (route.path === '/bom' && !doc) replaceRoute('/')
  }, [route.path, doc])

  let page: ReactNode
  if (route.path === '/sources') page = <SourcesPage />
  else if (route.path === '/bom' && doc) page = <WorkspacePage />
  else page = <HomePage />

  // The workspace is an app-like bounded viewport: its virtualized lists must
  // never grow the document, otherwise the virtualizers measure a viewport as
  // tall as every row and render the entire dataset.
  const boundedLayout = route.path === '/bom' && doc !== null

  return (
    <div className="app" data-layout={boundedLayout ? 'workspace' : undefined}>
      <a className="skip-link" href="#main">
        {t('a11y.skipToContent')}
      </a>
      <Header />
      <main id="main" className="app-main">
        {page}
      </main>
      <Footer />
      <DrawerHost />
      <ExportDialog />
      <ToastHost />
    </div>
  )
}
