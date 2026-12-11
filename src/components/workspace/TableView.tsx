import { memo, useCallback, useEffect, useMemo, useRef } from 'react'
import type { KeyboardEvent } from 'react'
import { useVirtualizer } from '@tanstack/react-virtual'
import { useI18n } from '@/i18n'
import { PackageIcon } from '@/icons'
import { useAppStore } from '@/state/app-store'
import type { BomComponent } from '@/types'
import type { ComponentGraph, ComponentSortKey } from '@/utils/derive'
import { countSeverities } from '@/utils/derive'
import { componentDisplayName, componentLicenseLabels, ecosystemLabel } from '@/utils/ecosystems'
import { basename } from '@/utils/format'
import { useMediaQuery } from '@/utils/cx'
import { cx } from '@/utils/cx'
import { IconSlot, SeverityBadges } from '@/components/ui/primitives'
import { ArrowDownIcon, ArrowUpIcon, ChevronUpDownIcon } from '@/components/ui/icons'

const ROW_HEIGHT = 44
const CARD_HEIGHT = 106

interface Column {
  key: ComponentSortKey
  labelKey: string
  className: string
}

const COLUMNS: readonly Column[] = [
  { key: 'package', labelKey: 'components.table.package', className: 'cell-package' },
  { key: 'version', labelKey: 'components.table.version', className: 'cell-version' },
  { key: 'ecosystem', labelKey: 'components.table.ecosystem', className: 'cell-ecosystem' },
  { key: 'scope', labelKey: 'components.table.scope', className: 'cell-scope' },
  { key: 'type', labelKey: 'components.table.type', className: 'cell-type' },
  { key: 'licenses', labelKey: 'components.table.licenses', className: 'cell-licenses' },
  { key: 'vulnerabilities', labelKey: 'components.table.vulnerabilities', className: 'cell-vulnerabilities' },
  { key: 'manifest', labelKey: 'components.table.manifest', className: 'cell-manifest' },
]

function scopeKey(component: BomComponent): string {
  return `scope.${component.scope}`
}

function vulnCount(graph: ComponentGraph, component: BomComponent): number {
  return graph.matchesByRef.get(component.ref)?.length ?? 0
}

interface RowProps {
  component: BomComponent
  graph: ComponentGraph
  onOpen: (ref: string) => void
  compact: boolean
}

const ComponentRow = memo(function ComponentRow({ component, graph, onOpen, compact }: RowProps) {
  const { t } = useI18n()
  const name = componentDisplayName(component)
  const licenses = componentLicenseLabels(component)
  const counts = useMemo(() => countSeverities(graph.matchesByRef.get(component.ref) ?? []), [component.ref, graph])
  const vulnerable = vulnCount(graph, component) > 0
  const manifest = basename(component.source.manifest)

  const onKeyDown = useCallback(
    (event: KeyboardEvent<HTMLDivElement>) => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault()
        onOpen(component.ref)
      }
    },
    [component.ref, onOpen],
  )

  const handleOpen = useCallback(() => onOpen(component.ref), [component.ref, onOpen])

  if (compact) {
    return (
      <div
        className="comp-card"
        role="button"
        tabIndex={0}
        onClick={handleOpen}
        onKeyDown={onKeyDown}
        data-testid="component-row"
        data-ref={component.ref}
      >
        <div className="comp-card__top">
          <span className="comp-pkg-icon">
            <IconSlot>
              <PackageIcon name={component.name} ecosystem={component.type} size={18} />
            </IconSlot>
          </span>
          <span className="comp-card__name" title={name}>
            {name}
          </span>
          {vulnerable ? <SeverityBadges counts={counts} mutedDash={false} max={2} /> : null}
        </div>
        <div className="comp-card__meta">
          <span className="mono comp-card__version" title={component.version}>
            {component.version.length > 0 ? component.version : t('components.badge.unresolved')}
          </span>
          <span className="tag">{ecosystemLabel(component.type)}</span>
          <span className="tag tag--scope">{t(scopeKey(component))}</span>
          <span className="tag">{component.direct ? t('components.direct') : t('components.transitive')}</span>
        </div>
        <div className="comp-card__foot">
          {licenses.length > 0 ? <span className="comp-card__licenses">{licenses.join(' · ')}</span> : <span />}
          <span className="comp-card__manifest mono" title={component.source.manifest}>
            {manifest}
          </span>
        </div>
      </div>
    )
  }

  return (
    <div
      className={cx('comp-row', vulnerable && 'comp-row--vulnerable')}
      role="row"
      tabIndex={0}
      onClick={handleOpen}
      onKeyDown={onKeyDown}
      data-testid="component-row"
      data-ref={component.ref}
    >
      <span className="cell cell-package" role="gridcell">
        <span className="comp-pkg-icon">
          <IconSlot>
            <PackageIcon name={component.name} ecosystem={component.type} size={18} />
          </IconSlot>
        </span>
        <span className="comp-pkg-name" title={name}>
          {name}
        </span>
      </span>
      <span className="cell cell-version" role="gridcell">
        {component.version.length > 0 ? (
          <span className="mono" title={component.version}>
            {component.version}
          </span>
        ) : (
          <span className="badge badge--unresolved">{t('components.badge.unresolved')}</span>
        )}
      </span>
      <span className="cell cell-ecosystem" role="gridcell">
        <span className="tag">{ecosystemLabel(component.type)}</span>
      </span>
      <span className="cell cell-scope" role="gridcell">
        <span className="tag tag--scope">{t(scopeKey(component))}</span>
      </span>
      <span className="cell cell-type" role="gridcell">
        {component.direct ? t('components.direct') : t('components.transitive')}
      </span>
      <span className="cell cell-licenses" role="gridcell" title={licenses.join(', ')}>
        {licenses.length > 0 ? licenses.join(', ') : <span className="muted-dash">—</span>}
      </span>
      <span className="cell cell-vulnerabilities" role="gridcell">
        {vulnerable ? <SeverityBadges counts={counts} mutedDash={false} max={2} /> : <span className="muted-dash">—</span>}
      </span>
      <span className="cell cell-manifest mono" role="gridcell" title={component.source.manifest}>
        {manifest}
      </span>
    </div>
  )
})

export interface TableViewProps {
  graph: ComponentGraph
  components: readonly BomComponent[]
}

export function TableView({ graph, components }: TableViewProps) {
  const { t } = useI18n()
  const sort = useAppStore((state) => state.ui.sort)
  const toggleSort = useAppStore((state) => state.toggleSort)
  const openComponent = useAppStore((state) => state.openComponent)
  const compact = useMediaQuery('(max-width: 760px)')
  const scrollRef = useRef<HTMLDivElement>(null)
  const tableLabel = t('components.view.table')

  const virtualizer = useVirtualizer({
    count: components.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => (compact ? CARD_HEIGHT : ROW_HEIGHT),
    overscan: 12,
    getItemKey: (index) => components[index]?.ref ?? index,
  })

  useEffect(() => {
    virtualizer.measure()
  }, [compact, virtualizer])

  const activeSort = sort
  const onOpen = useCallback((ref: string) => openComponent(ref), [openComponent])

  return (
    <div className={cx('list-scroll', 'comp-table-scroll')} ref={scrollRef} data-testid="component-table">
      <div
        className={cx('comp-table', compact && 'comp-table--compact')}
        role={compact ? 'list' : 'table'}
        aria-label={tableLabel}
      >
        {compact ? null : (
          <div className="comp-head" role="rowgroup">
            <div className="comp-head__row" role="row">
              {COLUMNS.map((column) => {
                const active = activeSort?.key === column.key
                const ariaSort = active ? (activeSort.direction === 'asc' ? 'ascending' : 'descending') : 'none'
                return (
                  <div
                    key={column.key}
                    className={cx('comp-head__cell', column.className)}
                    role="columnheader"
                    aria-sort={column.key === 'vulnerabilities' ? undefined : ariaSort}
                  >
                    <button
                      type="button"
                      className="comp-head__btn"
                      onClick={() => toggleSort(column.key)}
                      aria-label={t('a11y.sortBy', { column: t(column.labelKey) })}
                      data-active={active || undefined}
                    >
                      <span>{t(column.labelKey)}</span>
                      {active ? (
                        activeSort.direction === 'asc' ? (
                          <ArrowUpIcon size={12} />
                        ) : (
                          <ArrowDownIcon size={12} />
                        )
                      ) : (
                        <ChevronUpDownIcon size={12} className="comp-head__sort-idle" />
                      )}
                    </button>
                  </div>
                )
              })}
            </div>
          </div>
        )}
        <div
          className="list-canvas"
          role={compact ? 'presentation' : 'rowgroup'}
          style={{ height: `${virtualizer.getTotalSize()}px` }}
        >
          {virtualizer.getVirtualItems().map((item) => {
            const component = components[item.index]
            if (!component) return null
            return (
              <div
                key={component.ref}
                className="virtual-row comp-virtual-row"
                style={{ transform: `translateY(${item.start}px)`, height: `${item.size}px` }}
                role={compact ? 'listitem' : 'presentation'}
              >
                <ComponentRow component={component} graph={graph} onOpen={onOpen} compact={compact} />
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )
}
