import { memo, useCallback, useMemo, useRef } from 'react'
import { useVirtualizer } from '@tanstack/react-virtual'
import { useI18n } from '@/i18n'
import { EcosystemIcon, PackageIcon } from '@/icons'
import { useAppStore } from '@/state/app-store'
import type { BomDocument } from '@/types'
import type { ComponentFilters, ComponentGraph, TreeNodeKind, TreeRow } from '@/utils/derive'
import { buildTreeRows, countSeverities } from '@/utils/derive'
import { cx } from '@/utils/cx'
import { IconSlot, SeverityBadges } from '@/components/ui/primitives'
import { ChevronRightIcon, FolderIcon, ShieldIcon } from '@/components/ui/icons'

const ROW_HEIGHT = 38

interface TreeRowProps {
  row: TreeRow
  graph: ComponentGraph
  onToggle: (kind: TreeNodeKind, stateKey: string) => void
  onOpen: (ref: string) => void
}

const TreeRowItem = memo(function TreeRowItem({ row, graph, onToggle, onOpen }: TreeRowProps) {
  const { t, formatNumber } = useI18n()
  const component = row.component
  const counts = useMemo(
    () => (component ? countSeverities(graph.matchesByRef.get(component.ref) ?? []) : null),
    [component, graph],
  )
  const hasVulns = counts
    ? counts.critical + counts.high + counts.medium + counts.low + counts.info + counts.unknown > 0
    : false

  const activate = useCallback(() => {
    if (row.kind === 'component' && component) onOpen(component.ref)
    else if (row.expandable) onToggle(row.kind, row.stateKey)
  }, [component, onOpen, onToggle, row.expandable, row.kind, row.stateKey])

  const onKeyDown = useCallback(
    (event: React.KeyboardEvent<HTMLDivElement>) => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault()
        activate()
        return
      }
      if (event.key === 'ArrowRight' && row.expandable && !row.expanded) {
        event.preventDefault()
        onToggle(row.kind, row.stateKey)
      } else if (event.key === 'ArrowLeft' && row.expandable && row.expanded) {
        event.preventDefault()
        onToggle(row.kind, row.stateKey)
      }
    },
    [activate, onToggle, row.expandable, row.expanded, row.kind, row.stateKey],
  )

  return (
    <div
      className={cx('tree-row', `tree-row--${row.kind}`, row.shared && 'tree-row--shared')}
      style={{ '--depth': row.depth } as React.CSSProperties}
      role="treeitem"
      aria-level={row.depth + 1}
      aria-expanded={row.expandable ? row.expanded : undefined}
      aria-label={row.kind === 'component' ? t('a11y.viewDetails', { name: row.label }) : row.label}
      tabIndex={0}
      onClick={activate}
      onKeyDown={onKeyDown}
      data-testid={row.kind === 'component' ? 'component-row' : undefined}
      data-ref={component?.ref}
    >
      <span className="tree-row__lead">
        <span className="tree-row__chevron-slot">
          {row.expandable ? (
            <button
              type="button"
              className="tree-row__chevron"
              data-expanded={row.expanded || undefined}
              aria-label={
                row.expanded
                  ? t('a11y.treeCollapse', { name: row.label })
                  : t('a11y.treeExpand', { name: row.label })
              }
              tabIndex={-1}
              onClick={(event) => {
                event.stopPropagation()
                onToggle(row.kind, row.stateKey)
              }}
            >
              <ChevronRightIcon size={13} />
            </button>
          ) : null}
        </span>

        <span className={cx('tree-row__icon', row.kind === 'ecosystem' && 'tree-row__icon--eco')}>
          {row.kind === 'project' ? (
            <FolderIcon size={15} />
          ) : row.kind === 'ecosystem' && row.ecosystem ? (
            <IconSlot>
              <EcosystemIcon ecosystem={row.ecosystem} size={14} />
            </IconSlot>
          ) : (
            <IconSlot>
              <PackageIcon name={row.label} ecosystem={component?.type} size={17} />
            </IconSlot>
          )}
        </span>

        <span className="tree-row__label" title={row.label}>
          {row.label}
        </span>

        {component ? (
          component.version.length > 0 ? (
            <span className="tree-row__version mono">{component.version}</span>
          ) : (
            <span className="badge badge--unresolved">{t('components.badge.unresolved')}</span>
          )
        ) : null}
        {component?.dev ? <span className="badge">{t('components.badge.dev')}</span> : null}
        {component?.optional ? <span className="badge">{t('components.badge.optional')}</span> : null}
        {component?.installed ? <span className="badge">{t('components.badge.installed')}</span> : null}
        {row.shared ? (
          <span className="badge badge--shared" title={t('components.shared')}>
            {`×${formatNumber(row.sharedCount)}`}
          </span>
        ) : null}
      </span>

      <span className="tree-row__trail">
        {row.kind === 'component' && hasVulns && counts ? <SeverityBadges counts={counts} max={3} /> : null}
        {row.kind !== 'component' && row.vulnCount > 0 ? (
          <span className="tree-row__vulncount" title={t('vulns.overview.advisories', { count: row.vulnCount })}>
            <ShieldIcon size={12} />
            <span>{formatNumber(row.vulnCount)}</span>
          </span>
        ) : null}
      </span>
    </div>
  )
})

export interface TreeViewProps {
  doc: BomDocument
  graph: ComponentGraph
  filters: ComponentFilters
}

export function TreeView({ doc, graph, filters }: TreeViewProps) {
  const { t } = useI18n()
  const expansion = useAppStore((state) => state.ui.expansion)
  const toggleExpansion = useAppStore((state) => state.toggleExpansion)
  const openComponent = useAppStore((state) => state.openComponent)
  const scrollRef = useRef<HTMLDivElement>(null)

  const rows = useMemo(() => buildTreeRows(doc, graph, expansion, filters), [doc, graph, expansion, filters])

  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 14,
    getItemKey: (index) => rows[index]?.key ?? index,
  })

  const handleToggle = useCallback(
    (kind: TreeNodeKind, stateKey: string) => toggleExpansion(kind, stateKey),
    [toggleExpansion],
  )
  const handleOpen = useCallback((ref: string) => openComponent(ref), [openComponent])

  return (
    <div
      className="list-scroll"
      ref={scrollRef}
      role="tree"
      aria-label={t('a11y.dependencies')}
      data-testid="component-tree"
    >
      <div className="list-canvas" style={{ height: `${virtualizer.getTotalSize()}px` }}>
        {virtualizer.getVirtualItems().map((item) => {
          const row = rows[item.index]
          if (!row) return null
          return (
            <div
              key={row.key}
              className="virtual-row"
              style={{ transform: `translateY(${item.start}px)`, height: `${item.size}px` }}
            >
              <TreeRowItem row={row} graph={graph} onToggle={handleToggle} onOpen={handleOpen} />
            </div>
          )
        })}
      </div>
    </div>
  )
}
