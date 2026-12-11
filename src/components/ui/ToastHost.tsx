import { useI18n } from '@/i18n'
import { useAppStore } from '@/state/app-store'
import { cx } from '@/utils/cx'
import { CloseIcon } from './icons'

export function ToastHost() {
  const { t } = useI18n()
  const toasts = useAppStore((state) => state.ui.toasts)
  const dismissToast = useAppStore((state) => state.dismissToast)

  return (
    <div className="toast-host" role="status" aria-live="polite" aria-label={t('a11y.notifications')}>
      {toasts.map((toast) => (
        <div key={toast.id} className={cx('toast', toast.tone === 'error' && 'toast--error')}>
          <span className="toast__message">{toast.message}</span>
          <button
            type="button"
            className="toast__close"
            aria-label={t('a11y.dismiss')}
            onClick={() => dismissToast(toast.id)}
          >
            <CloseIcon size={13} />
          </button>
        </div>
      ))}
    </div>
  )
}
