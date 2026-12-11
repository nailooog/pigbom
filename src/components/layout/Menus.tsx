import { useI18n } from '@/i18n'
import type { LocaleDescriptor } from '@/i18n'
import { cx } from '@/utils/cx'
import { CheckIcon, ChevronDownIcon, GlobeIcon } from '@/components/ui/icons'
import { Popover } from '@/components/ui/Popover'

export interface LanguageMenuProps {
  locales: readonly LocaleDescriptor[]
  locale: string
  setLocale: (code: string) => Promise<void>
  compact?: boolean
}

export function LanguageMenu({ locales, locale, setLocale, compact = false }: LanguageMenuProps) {
  const { t } = useI18n()
  const current = locales.find((entry) => entry.code === locale)
  const shortCode = locale.split('-')[0]?.toUpperCase() ?? locale.toUpperCase()

  return (
    <Popover
      align="end"
      panelClassName="popover__panel--languages"
      trigger={({ open, toggle, controls }) => (
        <button
          type="button"
          className={cx('lang-btn', compact && 'lang-btn--compact')}
          aria-label={`${t('a11y.language')} ${shortCode}`}
          title={t('a11y.language')}
          aria-expanded={open}
          aria-controls={controls}
          data-testid={compact ? undefined : 'language-select'}
          onClick={toggle}
        >
          <GlobeIcon size={16} />
          {compact ? null : <span className="lang-btn__code">{shortCode}</span>}
          <ChevronDownIcon size={12} className="lang-btn__chevron" />
        </button>
      )}
    >
      {({ close }) => (
        <div className="menu menu--languages" role="menu" aria-label={t('a11y.language')}>
          <p className="menu__heading">{current?.name ?? t('a11y.language')}</p>
          <div className="menu__scroll">
            {locales.map((entry) => (
              <button
                key={entry.code}
                type="button"
                role="menuitemradio"
                lang={entry.code}
                dir={entry.dir}
                aria-checked={entry.code === locale}
                className={cx('menu__item', entry.code === locale && 'menu__item--active')}
                onClick={() => {
                  void setLocale(entry.code)
                  close()
                }}
              >
                <span className="menu__label">{entry.name}</span>
                {entry.code === locale ? (
                  <span className="menu__check">
                    <CheckIcon size={13} />
                  </span>
                ) : null}
              </button>
            ))}
          </div>
        </div>
      )}
    </Popover>
  )
}
