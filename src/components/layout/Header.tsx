import { useEffect, useState } from 'react'
import { useI18n } from '@/i18n'
import { BrandLockup } from '@/icons'
import { useAppStore } from '@/state/app-store'
import { nextThemeMode, useThemeStore } from '@/state/theme'
import type { ThemeMode } from '@/state/theme'
import { cx } from '@/utils/cx'
import { useRoute } from '@/app/router'
import { MenuIcon, CloseIcon, CheckIcon, SunIcon, MoonIcon, MonitorIcon } from '@/components/ui/icons'
import { Spinner } from '@/components/ui/primitives'
import { LanguageMenu } from './Menus'

const MOBILE_THEMES: readonly { mode: ThemeMode; key: string; icon: typeof SunIcon }[] = [
  { mode: 'light', key: 'header.theme.light', icon: SunIcon },
  { mode: 'dark', key: 'header.theme.dark', icon: MoonIcon },
  { mode: 'system', key: 'header.theme.system', icon: MonitorIcon },
]

export function Header() {
  const { t, locale, setLocale, locales } = useI18n()
  const route = useRoute()
  const doc = useAppStore((state) => state.scan.doc)
  const scanning = useAppStore((state) => state.scan.status === 'scanning')
  const themeMode = useThemeStore((state) => state.mode)
  const setThemeMode = useThemeStore((state) => state.setMode)
  const [mobileOpen, setMobileOpen] = useState(false)

  useEffect(() => {
    setMobileOpen(false)
  }, [route.path, locale])

  return (
    <header className="site-header">
      <div className="site-header__inner container">
        <a className="brand" href="#/" aria-label="Pig BOM">
          <BrandLockup size={27} title="" />
        </a>

        <nav className="site-nav" aria-label={t('a11y.navigation')}>
          <a
            href="#/"
            className="site-nav__link"
            data-active={route.path === '/' || undefined}
          >
            {t('nav.scan')}
          </a>
          {doc ? (
            <a href="#/bom" className="site-nav__link" data-active={route.path === '/bom' || undefined}>
              {t('nav.workspace')}
            </a>
          ) : null}
          <a
            href="#/sources"
            className="site-nav__link"
            data-active={route.path === '/sources' || undefined}
          >
            {t('nav.sources')}
          </a>
        </nav>

        <div className="site-header__actions">
          {scanning ? (
            <a className="scan-chip" href="#/" title={t('header.scanning')}>
              <Spinner size={12} />
              <span className="scan-chip__label">{t('header.scanning')}</span>
            </a>
          ) : null}
          <div className="desktop-lang">
            <LanguageMenu locales={locales} locale={locale} setLocale={setLocale} />
          </div>
          <button
            type="button"
            className="icon-btn"
            aria-label={`${t('a11y.theme')}: ${t(`header.theme.${themeMode}`)}`}
            title={`${t('a11y.theme')}: ${t(`header.theme.${themeMode}`)}`}
            data-testid="theme-toggle"
            onClick={() => setThemeMode(nextThemeMode(themeMode))}
          >
            {themeMode === 'light' ? <SunIcon size={17} /> : themeMode === 'dark' ? <MoonIcon size={17} /> : <MonitorIcon size={17} />}
          </button>
          <button
            type="button"
            className={cx('icon-btn', 'mobile-menu-btn')}
            aria-label={mobileOpen ? t('a11y.closeMenu') : t('a11y.openMenu')}
            aria-expanded={mobileOpen}
            onClick={() => setMobileOpen((value) => !value)}
          >
            {mobileOpen ? <CloseIcon size={18} /> : <MenuIcon size={18} />}
          </button>
        </div>
      </div>

      {mobileOpen ? (
        <div className="mobile-menu">
          <div className="container mobile-menu__inner">
            <nav className="mobile-menu__nav" aria-label={t('a11y.navigation')}>
              <a href="#/" className="mobile-menu__link" data-active={route.path === '/' || undefined}>
                {t('nav.scan')}
              </a>
              {doc ? (
                <a href="#/bom" className="mobile-menu__link" data-active={route.path === '/bom' || undefined}>
                  {t('nav.workspace')}
                </a>
              ) : null}
              <a href="#/sources" className="mobile-menu__link" data-active={route.path === '/sources' || undefined}>
                {t('nav.sources')}
              </a>
            </nav>

            <div className="mobile-menu__section">
              <p className="mobile-menu__heading">{t('a11y.theme')}</p>
              <div className="mobile-menu__themes">
                {MOBILE_THEMES.map((entry) => {
                  const Icon = entry.icon
                  const active = themeMode === entry.mode
                  return (
                    <button
                      key={entry.mode}
                      type="button"
                      className="mobile-menu__theme"
                      data-active={active || undefined}
                      aria-pressed={active}
                      onClick={() => setThemeMode(entry.mode)}
                    >
                      <Icon size={15} />
                      <span>{t(entry.key)}</span>
                    </button>
                  )
                })}
              </div>
            </div>

            <div className="mobile-menu__section">
              <p className="mobile-menu__heading">{t('a11y.language')}</p>
              <div className="mobile-menu__languages">
                {locales.map((entry) => (
                  <button
                    key={entry.code}
                    type="button"
                    lang={entry.code}
                    dir={entry.dir}
                    className="mobile-menu__language"
                    data-active={entry.code === locale || undefined}
                    aria-pressed={entry.code === locale}
                    data-testid={`language-option-${entry.code}`}
                    onClick={() => {
                      void setLocale(entry.code)
                      setMobileOpen(false)
                    }}
                  >
                    <span>{entry.name}</span>
                    {entry.code === locale ? <CheckIcon size={13} /> : null}
                  </button>
                ))}
              </div>
            </div>
          </div>
        </div>
      ) : null}
    </header>
  )
}
