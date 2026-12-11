import { useI18n } from '@/i18n'
import { useAppStore } from '@/state/app-store'

export function Footer() {
  const { t, formatDate } = useI18n()
  const metaStatus = useAppStore((state) => state.meta.status)
  const meta = useAppStore((state) => state.meta.data)
  const syncedAt = meta?.generatedAt ? formatDate(meta.generatedAt) : ''

  return (
    <footer className="site-footer">
      <div className="container site-footer__inner">
        <p className="site-footer__brand">
          <span className="site-footer__dot" aria-hidden="true" />
          <span className="site-footer__name">Pig BOM</span>
          <span className="site-footer__privacy">{t('footer.privacy')}</span>
        </p>
        <nav className="site-footer__nav" aria-label={t('a11y.navigation')}>
          <a href="#/sources">{t('footer.sources')}</a>
        </nav>
        <p className="site-footer__db" data-testid="db-status" data-status={metaStatus}>
          {metaStatus === 'done' && syncedAt.length > 0 ? t('footer.synced', { date: syncedAt }) : null}
        </p>
      </div>
    </footer>
  )
}
