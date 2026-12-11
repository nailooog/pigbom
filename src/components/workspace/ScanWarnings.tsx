import { useEffect, useState } from 'react'
import { useI18n } from '@/i18n'
import { ChevronRightIcon, CloseIcon, AlertTriangleIcon } from '@/components/ui/icons'
import { IconButton } from '@/components/ui/primitives'

export interface ScanWarningsProps {
  warnings: readonly string[]
}

/**
 * Quiet, dismissible strip that surfaces non-fatal scan warnings (skipped
 * files, caps, unparsed manifests) so a truncated scan is never silent.
 */
export function ScanWarnings({ warnings }: ScanWarningsProps) {
  const { t } = useI18n()
  const [open, setOpen] = useState(false)
  const [dismissed, setDismissed] = useState(false)

  useEffect(() => {
    setOpen(false)
    setDismissed(false)
  }, [warnings])

  if (warnings.length === 0 || dismissed) return null

  return (
    <div className="scan-warnings" role="status" data-testid="scan-warnings">
      <span className="scan-warnings__icon" aria-hidden="true">
        <AlertTriangleIcon size={15} />
      </span>
      <div className="scan-warnings__body">
        <button
          type="button"
          className="scan-warnings__toggle"
          aria-expanded={open}
          onClick={() => setOpen((value) => !value)}
        >
          <span className="scan-warnings__title">{t('workspace.warnings', { count: warnings.length })}</span>
          <span className="scan-warnings__hint">{t('workspace.warnings.hint')}</span>
          <ChevronRightIcon size={13} className="scan-warnings__chevron" />
        </button>
        {open ? (
          <ul className="scan-warnings__list">
            {warnings.map((warning) => (
              <li key={warning} className="mono">
                {warning}
              </li>
            ))}
          </ul>
        ) : null}
      </div>
      <IconButton label={t('a11y.dismiss')} size="sm" onClick={() => setDismissed(true)}>
        <CloseIcon size={13} />
      </IconButton>
    </div>
  )
}
