import { useEffect, useMemo } from 'react'
import { useI18n } from '@/i18n'
import { EcosystemIcon } from '@/icons'
import { useAppStore } from '@/state/app-store'
import { ecosystemLabel } from '@/utils/ecosystems'
import { safeHttpUrl } from '@/utils/url'
import { Button, EmptyState, IconSlot, Skeleton } from '@/components/ui/primitives'
import { DatabaseIcon, ExternalLinkIcon, RefreshIcon, ClockIcon } from '@/components/ui/icons'

export function SourcesPage() {
  const { t, formatNumber, formatDate } = useI18n()
  const status = useAppStore((state) => state.meta.status)
  const meta = useAppStore((state) => state.meta.data)
  const loadMeta = useAppStore((state) => state.loadMeta)

  useEffect(() => {
    if (status === 'idle') void loadMeta()
  }, [status, loadMeta])

  const coverage = useMemo(() => {
    if (!meta) return []
    return Object.entries(meta.ecosystems)
      .map(([ecosystem, data]) => ({
        ecosystem: ecosystem as keyof typeof meta.ecosystems,
        records: data?.records ?? 0,
        packages: data?.packages ?? 0,
      }))
      .sort((left, right) => right.records - left.records)
  }, [meta])

  const totalPackages = useMemo(
    () => coverage.reduce((sum, entry) => sum + entry.packages, 0),
    [coverage],
  )
  const maxRecords = coverage[0]?.records ?? 0

  const loading = status === 'idle' || status === 'loading'
  const unavailable = status === 'error' || (status === 'done' && !meta)

  return (
    <div className="sources container">
      <header className="sources__header">
        <div>
          <h1 className="sources__title">{t('sources.title')}</h1>
          <p className="sources__subtitle">{t('sources.subtitle')}</p>
        </div>
        <div className="sources__actions">
          {meta?.generatedAt ? (
            <span className="sources__sync">
              <ClockIcon size={13} />
              <span>{t('sources.sync', { date: formatDate(meta.generatedAt) })}</span>
            </span>
          ) : (
            <span className="sources__sync sources__sync--muted" data-testid="db-status">
              {loading ? <Skeleton width={140} height={12} /> : t('sources.sync.none')}
            </span>
          )}
          <Button
            variant="secondary"
            size="sm"
            icon={<RefreshIcon size={14} />}
            onClick={() => void loadMeta()}
            disabled={loading}
          >
            {t('common.refresh')}
          </Button>
        </div>
      </header>

      {loading ? (
        <div className="sources__loading" aria-live="polite">
          <div className="sources__stats">
            {[0, 1, 2, 3].map((index) => (
              <div key={index} className="sources-stat">
                <Skeleton width={72} height={10} />
                <Skeleton width={96} height={26} radius={6} />
              </div>
            ))}
          </div>
          <Skeleton width="100%" height={180} radius={14} />
          <Skeleton width="100%" height={220} radius={14} />
          <p className="sources__loading-text">{t('sources.loading')}</p>
        </div>
      ) : unavailable || !meta ? (
        <div className="sources__empty">
          <EmptyState
            mark="database"
            title={t('sources.empty.title')}
            body={t('sources.empty.body')}
            action={
              <Button variant="secondary" onClick={() => void loadMeta()}>
                {t('common.retry')}
              </Button>
            }
          />
        </div>
      ) : (
        <>
          <div className="sources__stats">
            <div className="sources-stat">
              <p className="sources-stat__label">{t('sources.stats.records')}</p>
              <p className="sources-stat__value">{formatNumber(meta.totalRecords)}</p>
            </div>
            <div className="sources-stat">
              <p className="sources-stat__label">{t('sources.stats.packages')}</p>
              <p className="sources-stat__value">{formatNumber(totalPackages)}</p>
            </div>
            <div className="sources-stat">
              <p className="sources-stat__label">{t('sources.stats.ecosystems')}</p>
              <p className="sources-stat__value">{formatNumber(coverage.length)}</p>
            </div>
            <div className="sources-stat">
              <p className="sources-stat__label">{t('sources.stats.sources')}</p>
              <p className="sources-stat__value">{formatNumber(meta.sources.length)}</p>
            </div>
          </div>

          <section className="sources__section">
            <div className="sources__section-head">
              <h2 className="sources__section-title">{t('sources.coverage')}</h2>
              <span className="sources__section-mark" aria-hidden="true">
                <DatabaseIcon size={15} />
              </span>
            </div>
            <div className="data-table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">{t('sources.coverage.ecosystem')}</th>
                    <th scope="col" className="num">
                      {t('sources.coverage.records')}
                    </th>
                    <th scope="col" className="num">
                      {t('sources.coverage.packages')}
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {coverage.map((entry) => (
                    <tr key={entry.ecosystem}>
                      <td>
                        <span className="data-eco">
                          <IconSlot className="data-eco__icon">
                            {entry.ecosystem ? <EcosystemIcon ecosystem={entry.ecosystem} size={14} /> : null}
                          </IconSlot>
                          <span>{entry.ecosystem ? ecosystemLabel(entry.ecosystem) : '—'}</span>
                        </span>
                      </td>
                      <td className="num">
                        <span className="coverage-cell">
                          <span className="coverage-bar" aria-hidden="true">
                            <span
                              className="coverage-bar__fill"
                              style={{ width: `${maxRecords > 0 ? Math.max(2, (entry.records / maxRecords) * 100) : 0}%` }}
                            />
                          </span>
                          <span className="mono">{formatNumber(entry.records)}</span>
                        </span>
                      </td>
                      <td className="num mono">{formatNumber(entry.packages)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="sources__section">
            <div className="sources__section-head">
              <h2 className="sources__section-title">{t('sources.stats.sources')}</h2>
            </div>
            <div className="data-table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">{t('sources.table.source')}</th>
                    <th scope="col">{t('sources.table.license')}</th>
                    <th scope="col">{t('sources.table.updated')}</th>
                    <th scope="col" className="num">
                      {t('sources.table.records')}
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {meta.sources.map((source) => {
                    const sourceUrl = safeHttpUrl(source.url)
                    return (
                    <tr key={source.id}>
                      <td>
                        {sourceUrl ? (
                          <a className="data-link" href={sourceUrl} target="_blank" rel="noopener noreferrer">
                            <span>{source.name}</span>
                            <ExternalLinkIcon size={12} />
                            <span className="visually-hidden">{t('a11y.opensInNewTab')}</span>
                          </a>
                        ) : (
                          <span className="data-link data-link--plain">{source.name}</span>
                        )}
                      </td>
                      <td className="muted">{source.license ?? '—'}</td>
                      <td className="muted">{source.updatedAt ? formatDate(source.updatedAt) : '—'}</td>
                      <td className="num mono">{formatNumber(source.records)}</td>
                    </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  )
}
