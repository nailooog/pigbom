import { useDeferredValue, useMemo } from 'react'
import { useI18n } from '@/i18n'
import { useAppStore } from '@/state/app-store'
import type { BomDocument, Ecosystem } from '@/types'
import type { ComponentGraph } from '@/utils/derive'
import {
  filterComponents,
  hasActiveComponentFilters,
  sortComponents,
} from '@/utils/derive'
import { Button, EmptyState } from '@/components/ui/primitives'
import { ComponentsToolbar } from './ComponentsToolbar'
import { TreeView } from './TreeView'
import { TableView } from './TableView'

export interface ComponentsViewProps {
  doc: BomDocument
  graph: ComponentGraph
  ecosystems: readonly { ecosystem: Ecosystem; count: number }[]
}

export function ComponentsView({ doc, graph, ecosystems }: ComponentsViewProps) {
  const { t, locale } = useI18n()
  const filters = useAppStore((state) => state.ui.componentFilters)
  const view = useAppStore((state) => state.ui.view)
  const sort = useAppStore((state) => state.ui.sort)
  const resetFilters = useAppStore((state) => state.resetComponentFilters)

  const deferredSearch = useDeferredValue(filters.search)
  const effectiveFilters = useMemo(
    () => (deferredSearch === filters.search ? filters : { ...filters, search: deferredSearch }),
    [filters, deferredSearch],
  )

  const filtered = useMemo(() => filterComponents(doc, graph, effectiveFilters), [doc, graph, effectiveFilters])
  const sorted = useMemo(
    () => (view === 'table' && sort ? sortComponents(filtered, sort, graph, locale) : filtered),
    [view, sort, filtered, graph, locale],
  )
  const activeFilters = hasActiveComponentFilters(effectiveFilters)

  return (
    <div className="components-view">
      <ComponentsToolbar ecosystems={ecosystems} total={doc.components.length} filtered={filtered.length} />
      {filtered.length === 0 ? (
        <div className="list-area list-area--empty">
          <EmptyState
            mark={activeFilters ? 'search' : 'package'}
            title={activeFilters ? t('components.empty.title') : t('components.empty.initial.title')}
            body={activeFilters ? t('components.empty.body') : t('components.empty.initial.body')}
            action={
              activeFilters ? (
                <Button variant="ghost" onClick={resetFilters}>
                  {t('components.filter.reset')}
                </Button>
              ) : undefined
            }
          />
        </div>
      ) : view === 'tree' ? (
        <TreeView doc={doc} graph={graph} filters={effectiveFilters} />
      ) : (
        <TableView graph={graph} components={sorted} />
      )}
    </div>
  )
}
