import { useI18n } from '@/i18n'
import type { BomDocument } from '@/types'
import type { VulnStatus } from '@/state/app-store'
import type { WorkspaceStats } from '@/utils/derive'
import { ecosystemLabel } from '@/utils/ecosystems'
import { SEVERITY_ORDER } from '@/types'
import { ArrowRightIcon, ShieldCheckIcon } from '@/components/ui/icons'
import { Skeleton } from '@/components/ui/primitives'

export interface SummaryBarProps {
  doc: BomDocument
  stats: WorkspaceStats
  vulnStatus: VulnStatus
  onJumpToVulnerabilities: () => void
}

const SEVERITY_CLASS: Record<string, string> = {
  critical: 'sev-critical',
  high: 'sev-high',
  medium: 'sev-medium',
  low: 'sev-low',
  info: 'sev-info',
  unknown: 'sev-unknown',
}

export function SummaryBar({ stats, vulnStatus, onJumpToVulnerabilities }: SummaryBarProps) {
  const { t, formatNumber } = useI18n()
  const loading = vulnStatus === 'idle' || vulnStatus === 'loading'
  const failed = vulnStatus === 'error'
  const total = stats.vulnerabilityMatches
  const visibleEcosystems = stats.ecosystems.slice(0, 4)
  const hiddenEcosystems = stats.ecosystems.length - visibleEcosystems.length

  return (
    <section className="summary-bar" aria-label={t('workspace.summary.components')}>
      <div className="summary-bar__block summary-bar__block--components">
        <p className="summary-bar__label">{t('workspace.summary.components')}</p>
        <p className="summary-bar__value">{formatNumber(stats.components)}</p>
        <p className="summary-bar__meta">
          <span>{`${t('workspace.summary.direct')} ${formatNumber(stats.direct)}`}</span>
          <span>{`${t('workspace.summary.transitive')} ${formatNumber(stats.transitive)}`}</span>
        </p>
      </div>

      <div className="summary-bar__block summary-bar__block--ecosystems">
        <p className="summary-bar__label">{t('workspace.summary.ecosystems')}</p>
        <div className="summary-ecos">
          {visibleEcosystems.map((entry) => (
            <span key={entry.ecosystem} className="summary-eco">
              <span className="summary-eco__name">{ecosystemLabel(entry.ecosystem)}</span>
              <span className="summary-eco__count">{formatNumber(entry.count)}</span>
            </span>
          ))}
          {hiddenEcosystems > 0 ? (
            <span className="summary-eco summary-eco--muted">{`+${formatNumber(hiddenEcosystems)}`}</span>
          ) : null}
        </div>
      </div>

      <button
        type="button"
        className="summary-bar__block summary-bar__block--vulns"
        onClick={onJumpToVulnerabilities}
        data-testid="vuln-summary"
        aria-label={t('workspace.summary.view')}
      >
        <span className="summary-bar__label">{t('workspace.summary.vulnerabilities')}</span>
        {loading ? (
          <span className="summary-loading">
            <Skeleton width={96} height={16} radius={5} />
            <span className="summary-loading__text">{t('workspace.summary.checking')}</span>
          </span>
        ) : failed ? (
          <span className="summary-bar__unavailable">{t('workspace.summary.unavailable')}</span>
        ) : total === 0 ? (
          <span className="summary-clean">
            <ShieldCheckIcon size={16} />
            <span>{t('workspace.summary.clean')}</span>
          </span>
        ) : (
          <span className="summary-sev">
            {SEVERITY_ORDER.map((severity) => {
              const count = stats.severityCounts[severity]
              if (count === 0) return null
              return (
                <span key={severity} className={`summary-sev__chip ${SEVERITY_CLASS[severity] ?? ''}`}>
                  <span className="sev-dot" aria-hidden="true" />
                  <span>{formatNumber(count)}</span>
                </span>
              )
            })}
          </span>
        )}
        <span className="summary-bar__foot">
          <span>{loading || failed ? '' : t('vulns.overview.advisories', { count: stats.advisories })}</span>
          <span className="summary-bar__arrow" aria-hidden="true">
            <ArrowRightIcon size={15} />
          </span>
        </span>
      </button>
    </section>
  )
}
