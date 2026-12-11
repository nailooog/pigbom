import { useI18n } from '@/i18n'
import { EcosystemIcon } from '@/icons'
import { ECOSYSTEM_ORDER, HOME_ECOSYSTEMS, ecosystemLabel } from '@/utils/ecosystems'
import { useMediaQuery } from '@/utils/cx'
import { IconSlot } from '@/components/ui/primitives'

/**
 * Quiet supported-ecosystem row: icon (from the brand icon set) plus registry
 * name so the line reads well even before the icon package is populated.
 */
export function EcosystemsRow() {
  const { t, formatNumber } = useI18n()
  const compact = useMediaQuery('(max-width: 640px)')
  const visible = compact ? HOME_ECOSYSTEMS.slice(0, 6) : HOME_ECOSYSTEMS
  const supportedCount = ECOSYSTEM_ORDER.filter((ecosystem) => ecosystem !== 'other').length
  const hiddenCount = supportedCount - visible.length

  return (
    <div className="ecosystems">
      <p className="ecosystems__label">{t('home.ecosystems')}</p>
      <ul className="ecosystems__list">
        {visible.map((ecosystem) => (
          <li key={ecosystem} className="ecosystems__item">
            <IconSlot className="ecosystems__icon">
              <EcosystemIcon ecosystem={ecosystem} size={15} />
            </IconSlot>
            <span className="ecosystems__name">{ecosystemLabel(ecosystem)}</span>
          </li>
        ))}
        <li className="ecosystems__item ecosystems__item--muted">
          {t('home.ecosystems.more', { count: formatNumber(hiddenCount) })}
        </li>
      </ul>
    </div>
  )
}
