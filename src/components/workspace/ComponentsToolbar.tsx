import { useI18n } from '@/i18n'
import { useAppStore } from '@/state/app-store'
import type { Ecosystem } from '@/types'
import type { ComponentFilters, ScopeFilter } from '@/utils/derive'
import { hasActiveComponentFilters } from '@/utils/derive'
import { ecosystemLabel } from '@/utils/ecosystems'
import type { ViewMode } from '@/state/app-store'
import { cx } from '@/utils/cx'
import {
  Button,
  CheckboxItem,
  PressToggle,
  SearchInput,
  Segmented,
} from '@/components/ui/primitives'
import { Popover } from '@/components/ui/Popover'
import {
  CheckIcon,
  ChevronDownIcon,
  FilterIcon,
  LayersIcon,
  MinusIcon,
  PlusIcon,
  RowsIcon,
} from '@/components/ui/icons'

const VIEW_OPTIONS: readonly { value: ViewMode; key: string; icon: typeof LayersIcon; testId: string }[] = [
  { value: 'tree', key: 'components.view.tree', icon: LayersIcon, testId: 'view-tree' },
  { value: 'table', key: 'components.view.table', icon: RowsIcon, testId: 'view-table' },
]

function EcosystemFilter({ ecosystems }: { ecosystems: readonly { ecosystem: Ecosystem; count: number }[] }) {
  const { t } = useI18n()
  const selected = useAppStore((state) => state.ui.componentFilters.ecosystems)
  const toggleEcosystem = useAppStore((state) => state.toggleComponentEcosystem)
  const setFilter = useAppStore((state) => state.setComponentFilter)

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

const SCOPE_OPTIONS: readonly { value: ScopeFilter; key: string }[] = [
  { value: 'all', key: 'components.scope.all' },
  { value: 'production', key: 'components.scope.production' },
  { value: 'development', key: 'components.scope.development' },
  { value: 'optional', key: 'components.scope.optional' },
]

function ScopeFilter() {
  const { t } = useI18n()
  const scope = useAppStore((state) => state.ui.componentFilters.scope)
  const setScope = useAppStore((state) => state.setComponentScope)

  return (
    <Popover
      trigger={({ open, toggle, controls }) => (
        <button
          type="button"
          className="filter-btn"
          data-active={scope !== 'all' || undefined}
          aria-expanded={open}
          aria-controls={controls}
          aria-label={t('components.scope')}
          onClick={toggle}
        >
          <span className="filter-btn__label">
            {scope === 'all'
              ? t('components.scope')
              : t(SCOPE_OPTIONS.find((option) => option.value === scope)?.key ?? 'components.scope')}
          </span>
          <ChevronDownIcon size={12} className="filter-btn__chevron" />
        </button>
      )}
    >
      {({ close }) => (
        <div className="filter-panel" role="group" aria-label={t('components.scope')}>
          <p className="filter-panel__title">{t('components.scope')}</p>
          {SCOPE_OPTIONS.map((option) => {
            const active = scope === option.value
            return (
              <button
                key={option.value}
                type="button"
                className={cx('filter-panel__option', active && 'filter-panel__option--active')}
                aria-pressed={active}
                onClick={() => {
                  setScope(option.value)
                  close()
                }}
              >
                <span>{t(option.key)}</span>
                {active ? <CheckIcon size={13} /> : null}
              </button>
            )
          })}
        </div>
      )}
    </Popover>
  )
}

export interface ComponentsToolbarProps {
  ecosystems: readonly { ecosystem: Ecosystem; count: number }[]
  total: number
  filtered: number
}

export function ComponentsToolbar({ ecosystems, total, filtered }: ComponentsToolbarProps) {
  const { t, formatNumber } = useI18n()
  const filters = useAppStore((state) => state.ui.componentFilters)
  const view = useAppStore((state) => state.ui.view)
  const setFilter = useAppStore((state) => state.setComponentFilter)
  const setView = useAppStore((state) => state.setView)
  const resetFilters = useAppStore((state) => state.resetComponentFilters)
  const expandAll = useAppStore((state) => state.expandAll)
  const collapseAll = useAppStore((state) => state.collapseAll)
  const active = hasActiveComponentFilters(filters as ComponentFilters)

  return (
    <div className="toolbar">
      <div className="toolbar__row">
        <SearchInput
          value={filters.search}
          onChange={(value) => setFilter('search', value)}
          ariaLabel={t('components.search')}
          placeholder={t('components.search')}
          testId="search-input"
          className="toolbar__search"
        />

        <Segmented
          value={view}
          onChange={setView}
          ariaLabel={t('components.view')}
          options={VIEW_OPTIONS.map((option) => {
            const Icon = option.icon
            return {
              value: option.value,
              label: (
                <>
                  <Icon size={13} />
                  <span>{t(option.key)}</span>
                </>
              ),
              testId: option.testId,
            }
          })}
        />

        <div className="toolbar__filters">
          <EcosystemFilter ecosystems={ecosystems} />
          <ScopeFilter />
          <PressToggle pressed={filters.directOnly} onToggle={() => setFilter('directOnly', !filters.directOnly)}>
            {t('components.filter.direct')}
          </PressToggle>
          <PressToggle
            pressed={filters.vulnerableOnly}
            onToggle={() => setFilter('vulnerableOnly', !filters.vulnerableOnly)}
          >
            {t('components.filter.vulnerable')}
          </PressToggle>
          {active ? (
            <Button variant="ghost" size="sm" onClick={resetFilters} className="toolbar__reset">
              {t('components.filter.reset')}
            </Button>
          ) : null}
        </div>
      </div>

      <div className="toolbar__row toolbar__row--meta">
        <p className="toolbar__count">
          {t('components.count', { filtered: formatNumber(filtered), total: formatNumber(total) })}
        </p>
        {view === 'tree' && !active ? (
          <div className="toolbar__tree-actions">
            <Button variant="ghost" size="sm" icon={<PlusIcon size={13} />} onClick={expandAll}>
              {t('components.expandAll')}
            </Button>
            <Button variant="ghost" size="sm" icon={<MinusIcon size={13} />} onClick={collapseAll}>
              {t('components.collapseAll')}
            </Button>
          </div>
        ) : null}
      </div>
    </div>
  )
}
