import { useI18n } from '@/i18n'
import type { Severity } from '@/types'
import type { SeverityCounts } from '@/utils/derive'
import { SEVERITY_ORDER } from '@/types'
import { cx } from '@/utils/cx'

const SEVERITY_LABEL_KEYS: Record<Severity, string> = {
  critical: 'severity.critical',
  high: 'severity.high',
  medium: 'severity.medium',
  low: 'severity.low',
  info: 'severity.info',
  unknown: 'severity.unknown',
}

export interface SeverityOverviewProps {
  counts: SeverityCounts
  advisories: number
  packages: number
  selected: readonly Severity[]
  onToggleSeverity: (severity: Severity) => void
}

export function SeverityOverview({ counts, advisories, packages, selected, onToggleSeverity }: SeverityOverviewProps) {
  const { t, formatNumber } = useI18n()
  const segments = SEVERITY_ORDER.map((severity) => ({ severity, count: counts[severity] })).filter(
    (entry) => entry.count > 0,
  )
  const total = segments.reduce((sum, entry) => sum + entry.count, 0)
  let cursor = 0

  return (
    <div className="severity-overview">
      <div className="severity-overview__summary">
        <p className="severity-overview__label">{t('workspace.summary.vulnerabilities')}</p>
        <p className="severity-overview__value">{formatNumber(advisories)}</p>
        <p className="severity-overview__meta">{t('vulns.overview.packages', { count: packages })}</p>
      </div>

      <div className="severity-overview__chart">
        <svg
          className="severity-bar"
          viewBox="0 0 100 8"
          preserveAspectRatio="none"
          role="img"
          aria-label={t('vulns.overview.advisories', { count: advisories })}
        >
          {segments.map((entry) => {
            const width = total > 0 ? (entry.count / total) * 100 : 0
            const x = cursor
            cursor += width
            return (
              <rect
                key={entry.severity}
                x={x}
                y={0}
                width={Math.max(width - 0.35, 0.35)}
                height={8}
                rx={4}
                fill={`var(--sev-${entry.severity})`}
              />
            )
          })}
        </svg>

        <div className="severity-legend">
          {SEVERITY_ORDER.map((severity) => {
            const count = counts[severity]
            const active = selected.includes(severity)
            const disabled = count === 0
            return (
              <button
                key={severity}
                type="button"
                className={cx(
                  'severity-legend__item',
                  `sev-${severity}`,
                  active && 'severity-legend__item--active',
                  disabled && 'severity-legend__item--empty',
                )}
                aria-pressed={active}
                disabled={disabled}
                onClick={() => onToggleSeverity(severity)}
                data-testid={`severity-${severity}`}
              >
                <span className="sev-dot" aria-hidden="true" />
                <span className="severity-legend__label">{t(SEVERITY_LABEL_KEYS[severity])}</span>
                <span className="severity-legend__count">{formatNumber(count)}</span>
              </button>
            )
          })}
        </div>
      </div>
    </div>
  )
}
