import { memo, useCallback, useEffect, useMemo, useRef } from 'react'
import type { KeyboardEvent } from 'react'
import { useVirtualizer } from '@tanstack/react-virtual'
import { useI18n } from '@/i18n'
import { useAppStore } from '@/state/app-store'
import type { Ecosystem, Severity, VulnMatch } from '@/types'
import { SEVERITY_ORDER } from '@/types'
import type { ComponentGraph, VulnGroup } from '@/utils/derive'
import {
  buildVulnGroups,
  groupFixedVersions,
  hasActiveVulnFilters,
} from '@/utils/derive'
import { ecosystemLabel } from '@/utils/ecosystems'
import { cx } from '@/utils/cx'
import { useMediaQuery } from '@/utils/cx'
import {
  Button,
  CheckboxItem,
  EmptyState,
  PressToggle,
  ProgressBar,
  SearchInput,
  Skeleton,
  Spinner,
} from '@/components/ui/primitives'
import { Popover } from '@/components/ui/Popover'
import {
  AlertTriangleIcon,
  ArrowRightIcon,
  CheckIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  FilterIcon,
  PackageBoxIcon,
} from '@/components/ui/icons'
import { SeverityOverview } from './SeverityOverview'

const SEVERITY_LABEL_KEYS: Record<Severity, string> = {
  critical: 'severity.critical',
  high: 'severity.high',
  medium: 'severity.medium',
  low: 'severity.low',
  info: 'severity.info',
  unknown: 'severity.unknown',
}

type VulnListItem =
  | { key: string; type: 'group'; group: VulnGroup }
  | { key: string; type: 'package'; group: VulnGroup; match: VulnMatch }

function VulnEcosystemFilter({ ecosystems }: { ecosystems: readonly { ecosystem: Ecosystem; count: number }[] }) {
  const { t } = useI18n()
  const selected = useAppStore((state) => state.ui.vulnFilters.ecosystems)
  const toggleEcosystem = useAppStore((state) => state.toggleVulnEcosystem)
  const setFilter = useAppStore((state) => state.setVulnFilter)

  return (
    <Popover
      trigger={({ open, toggle, controls }) => (
        <button
          type="button"
          className="filter-btn"
          data-active={selected.length > 0 || undefined}
          aria-expanded={open}
          aria-controls={controls}
          aria-label={t('components.ecosystem')}
          onClick={toggle}
        >
          <FilterIcon size={14} />
          <span className="filter-btn__label">{t('components.ecosystem')}</span>
          {selected.length > 0 ? (
            <span className="filter-btn__count">{selected.length}</span>
          ) : (
            <ChevronDownIcon size={12} className="filter-btn__chevron" />
          )}
        </button>
      )}
    >
      {() => (
        <div className="filter-panel" role="group" aria-label={t('components.ecosystem')}>
          <p className="filter-panel__title">{t('components.ecosystem')}</p>
          <button
            type="button"
            className={cx('filter-panel__all', selected.length === 0 && 'filter-panel__all--active')}
            onClick={() => setFilter('ecosystems', [])}
          >
            <span>{t('components.ecosystem.all')}</span>
            {selected.length === 0 ? <CheckIcon size={13} /> : null}
          </button>
          <div className="filter-panel__scroll">
            {ecosystems.map((entry) => (
              <CheckboxItem
                key={entry.ecosystem}
                checked={selected.includes(entry.ecosystem)}
                onChange={() => toggleEcosystem(entry.ecosystem)}
                label={ecosystemLabel(entry.ecosystem)}
                count={entry.count}
              />
            ))}
          </div>
        </div>
      )}
    </Popover>
  )
}

interface VulnGroupRowProps {
  group: VulnGroup
  expanded: boolean
  onToggleGroup: (id: string) => void
  onOpenVuln: (id: string) => void
}

const VulnGroupRow = memo(function VulnGroupRow({ group, expanded, onToggleGroup, onOpenVuln }: VulnGroupRowProps) {
  const { t, formatNumber, formatDate } = useI18n()
  const fixedVersions = groupFixedVersions(group)
  const aliases = group.aliases.slice(0, 2)
  const published = group.published ? formatDate(group.published) : ''

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault()
      onOpenVuln(group.id)
    }
  }

  const summary = group.vuln.summary ?? group.vuln.details ?? ''

  return (
    <div className="vuln-row" role="group" data-testid="vuln-row" data-advisory={group.id}>
      <button
        type="button"
        className="vuln-row__expand"
        aria-expanded={expanded}
        aria-label={t('a11y.togglePackages')}
        onClick={() => onToggleGroup(group.id)}
      >
        <ChevronRightIcon size={13} />
      </button>

      <div
        className="vuln-row__main"
        role="button"
        tabIndex={0}
        onClick={() => onOpenVuln(group.id)}
        onKeyDown={onKeyDown}
      >
        <span className={cx('sev-pill', `sev-pill--${group.severity}`)}>
          <span className="sev-dot" aria-hidden="true" />
          <span>{t(SEVERITY_LABEL_KEYS[group.severity])}</span>
        </span>

        <span className="vuln-row__body">
          <span className="vuln-row__title" title={summary || group.id}>
            {summary || group.id}
          </span>
          <span className="vuln-row__head">
            <span className="vuln-row__id mono">{group.id}</span>
            {aliases.map((alias) => (
              <span key={alias} className="vuln-row__alias mono">
                {alias}
              </span>
            ))}
            {group.score !== undefined ? (
              <span className="vuln-row__score">{`CVSS ${group.score.toFixed(1)}`}</span>
            ) : null}
          </span>
          <span className="vuln-row__meta">
            <span>{t('vulns.group.count', { count: group.matches.length })}</span>
            <span>{group.ecosystems.map((ecosystem) => ecosystemLabel(ecosystem)).join(' · ')}</span>
            <span>{fixedVersions.length > 0 ? t('vulns.fixed', { version: fixedVersions.join(', ') }) : t('vulns.noFix')}</span>
            {published.length > 0 ? <span>{t('vulns.published', { date: published })}</span> : null}
          </span>
        </span>

        <span className="vuln-row__open" aria-hidden="true">
          <ArrowRightIcon size={14} />
        </span>
      </div>
    </div>
  )
})

interface VulnPackageRowProps {
  match: VulnMatch
  onOpenComponent: (ref: string) => void
}

const VulnPackageRow = memo(function VulnPackageRow({ match, onOpenComponent }: VulnPackageRowProps) {
  const { t } = useI18n()
  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault()
      onOpenComponent(match.ref)
    }
  }
  return (
    <div
      className="vuln-pkg"
      role="button"
      tabIndex={0}
      onClick={() => onOpenComponent(match.ref)}
      onKeyDown={onKeyDown}
      data-ref={match.ref}
    >
      <span className="vuln-pkg__icon" aria-hidden="true">
        <PackageBoxIcon size={13} />
      </span>
      <span className="vuln-pkg__name">{match.componentName}</span>
      <span className="vuln-pkg__version mono">{match.componentVersion}</span>
      <span className="tag">{ecosystemLabel(match.ecosystem)}</span>
      <span className="vuln-pkg__type">
        {match.direct ? t('components.direct') : t('components.transitive')}
      </span>
      <span className="vuln-pkg__fixed">
        {match.fixedVersion ? t('vulns.fixed', { version: match.fixedVersion }) : t('vulns.noFix')}
      </span>
      <span className="vuln-pkg__open" aria-hidden="true">
        <ChevronRightIcon size={13} />
      </span>
    </div>
  )
})

export interface VulnerabilitiesViewProps {
  graph: ComponentGraph
}

export function VulnerabilitiesView({ graph }: VulnerabilitiesViewProps) {
  const { t, formatNumber } = useI18n()
  const status = useAppStore((state) => state.vuln.status)
  const progress = useAppStore((state) => state.vuln.progress)
  const errorText = useAppStore((state) => state.vuln.error)
  const runQuery = useAppStore((state) => state.runVulnerabilityQuery)
  const filters = useAppStore((state) => state.ui.vulnFilters)
  const setFilter = useAppStore((state) => state.setVulnFilter)
  const toggleSeverity = useAppStore((state) => state.toggleVulnSeverity)
  const resetFilters = useAppStore((state) => state.resetVulnFilters)
  const expanded = useAppStore((state) => state.ui.vulnExpanded)
  const toggleVulnGroup = useAppStore((state) => state.toggleVulnGroup)
  const openVulnerability = useAppStore((state) => state.openVulnerability)
  const openComponent = useAppStore((state) => state.openComponent)
  const scrollRef = useRef<HTMLDivElement>(null)
  const isMobile = useMediaQuery('(max-width: 760px)')

  const matches = graph.uniqueMatches
  const overview = useMemo(
    () => buildVulnGroups(matches, { search: '', severities: [], ecosystems: [], directOnly: false }),
    [matches],
  )
  const filtered = useMemo(() => buildVulnGroups(matches, filters), [matches, filters])
  const activeFilters = hasActiveVulnFilters(filters)
  const loading = status === 'idle' || status === 'loading'
  const failed = status === 'error'

  const vulnEcosystems = useMemo(() => {
    const counts = new Map<Ecosystem, number>()
    for (const match of matches) counts.set(match.ecosystem, (counts.get(match.ecosystem) ?? 0) + 1)
    return [...counts.entries()]
      .map(([ecosystem, count]) => ({ ecosystem, count }))
      .sort((left, right) => ecosystemLabel(left.ecosystem).localeCompare(ecosystemLabel(right.ecosystem)))
  }, [matches])

  const items = useMemo(() => {
    const list: VulnListItem[] = []
    for (const group of filtered.groups) {
      list.push({ key: `g:${group.id}`, type: 'group', group })
      if (expanded[group.id]) {
        for (const match of group.matches) {
          list.push({ key: `p:${group.id}:${match.ref}`, type: 'package', group, match })
        }
      }
    }
    return list
  }, [filtered.groups, expanded])

  const virtualizer = useVirtualizer({
    count: items.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: (index) => {
      const item = items[index]
      if (!item || item.type === 'package') return 42
      return isMobile ? 150 : 102
    },
    overscan: 10,
    getItemKey: (index) => items[index]?.key ?? index,
  })

  useEffect(() => {
    virtualizer.measure()
  }, [isMobile, virtualizer])

  const handleOpenVuln = useCallback((id: string) => openVulnerability(id), [openVulnerability])
  const handleOpenComponent = useCallback((ref: string) => openComponent(ref), [openComponent])
  const handleToggleGroup = useCallback((id: string) => toggleVulnGroup(id), [toggleVulnGroup])

  const progressValue =
    progress && progress.total > 0 ? Math.min(1, progress.loaded / progress.total) : undefined

  return (
    <div className="vulns-view">
      {loading ? (
        <div className="vuln-progress" data-testid="vuln-progress" role="status">
          <span className="vuln-progress__spinner" aria-hidden="true">
            <Spinner size={14} />
          </span>
          <span className="vuln-progress__text">
            {progress
              ? t('vulns.loading.progress', { loaded: progress.loaded, total: progress.total })
              : t('vulns.loading')}
          </span>
          <ProgressBar value={progressValue} label={t('a11y.vulnProgress')} className="vuln-progress__bar" />
        </div>
      ) : null}

      {failed ? (
        <div className="vuln-notice" role="alert">
          <span className="vuln-notice__mark" aria-hidden="true">
            <AlertTriangleIcon size={17} />
          </span>
          <div className="vuln-notice__body">
            <p className="vuln-notice__title">{t('vulns.unavailable')}</p>
            <p className="vuln-notice__text">{t('vulns.unavailable.body')}</p>
            {errorText ? <p className="vuln-notice__detail mono">{errorText}</p> : null}
          </div>
          <Button variant="secondary" size="sm" onClick={() => void runQuery()}>
            {t('common.retry')}
          </Button>
        </div>
      ) : (
        <>
          {overview.advisories > 0 ? (
            <SeverityOverview
              counts={overview.severityCounts}
              advisories={overview.advisories}
              packages={overview.affectedPackages}
              selected={filters.severities}
              onToggleSeverity={toggleSeverity}
            />
          ) : null}

          <div className="vuln-toolbar">
            <SearchInput
              value={filters.search}
              onChange={(value) => setFilter('search', value)}
              ariaLabel={t('vulns.search')}
              placeholder={t('vulns.search')}
              testId="vuln-search"
              className="vuln-toolbar__search"
            />
            <div className="toolbar__filters">
              <VulnEcosystemFilter ecosystems={vulnEcosystems} />
              <PressToggle
                pressed={filters.directOnly}
                onToggle={() => setFilter('directOnly', !filters.directOnly)}
              >
                {t('vulns.filter.direct')}
              </PressToggle>
              {activeFilters ? (
                <Button variant="ghost" size="sm" onClick={resetFilters}>
                  {t('components.filter.reset')}
                </Button>
              ) : null}
            </div>
            <p className="vuln-toolbar__count">
              {t('components.count', {
                filtered: formatNumber(filtered.matches),
                total: formatNumber(overview.matches),
              })}
            </p>
          </div>

          {matches.length === 0 && status === 'done' ? (
            <div className="list-area list-area--empty">
              <EmptyState mark="shield" title={t('vulns.empty.title')} body={t('vulns.empty.body')} />
            </div>
          ) : filtered.groups.length === 0 && !loading ? (
            <div className="list-area list-area--empty">
              <EmptyState mark="search" title={t('vulns.empty.title')} body={t('vulns.empty.filtered')} />
            </div>
          ) : (
            <div className="list-scroll vuln-scroll" ref={scrollRef} data-testid="vuln-list">
              <div className="list-canvas" style={{ height: `${virtualizer.getTotalSize()}px` }}>
                {virtualizer.getVirtualItems().map((virtualRow) => {
                  const item = items[virtualRow.index]
                  if (!item) return null
                  return (
                    <div
                      key={item.key}
                      ref={virtualizer.measureElement}
                      data-index={virtualRow.index}
                      className="virtual-row vuln-virtual-row"
                      style={{ transform: `translateY(${virtualRow.start}px)` }}
                    >
                      {item.type === 'group' ? (
                        <VulnGroupRow
                          group={item.group}
                          expanded={expanded[item.group.id] === true}
                          onToggleGroup={handleToggleGroup}
                          onOpenVuln={handleOpenVuln}
                        />
                      ) : (
                        <VulnPackageRow match={item.match} onOpenComponent={handleOpenComponent} />
                      )}
                    </div>
                  )
                })}
              </div>
              {loading && matches.length === 0 ? (
                <div className="vuln-skeletons" aria-hidden="true">
                  {[0, 1, 2].map((index) => (
                    <div key={index} className="vuln-skeleton-row">
                      <Skeleton width={52} height={20} radius={5} />
                      <div className="vuln-skeleton-row__body">
                        <Skeleton width="38%" height={12} />
                        <Skeleton width="68%" height={12} />
                      </div>
                    </div>
                  ))}
                </div>
              ) : null}
            </div>
          )}
        </>
      )}
    </div>
  )
}
