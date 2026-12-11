import type { RefObject } from 'react'
import { useI18n } from '@/i18n'
import { useAppStore } from '@/state/app-store'
import type { ScanProgress } from '@/types'
import { cx } from '@/utils/cx'
import { truncateMiddle } from '@/utils/format'
import { AlertTriangleIcon, SpinnerIcon } from '@/components/ui/icons'
import { Button, ProgressBar } from '@/components/ui/primitives'

const PHASE_KEYS: Record<ScanProgress['phase'], string> = {
  reading: 'scan.phase.reading',
  extracting: 'scan.phase.extracting',
  parsing: 'scan.phase.parsing',
  resolving: 'scan.phase.resolving',
  building: 'scan.phase.building',
  done: 'scan.phase.done',
}

export function ScanProgressCard() {
  const { t, formatNumber } = useI18n()
  const progress = useAppStore((state) => state.scan.progress)
  const cancelScan = useAppStore((state) => state.cancelScan)
  const pushToast = useAppStore((state) => state.pushToast)
  const phaseLabel = progress ? t(PHASE_KEYS[progress.phase]) : t('scan.starting')
  const pct = progress?.pct !== undefined ? Math.round(progress.pct * 100) : undefined

  return (
    <div className="scan-card" data-testid="scan-progress">
      <div className="scan-card__head">
        <span className="scan-card__spinner" aria-hidden="true">
          <SpinnerIcon size={16} className="spin" />
        </span>
        <span className="scan-card__title">{t('scan.title')}</span>
        {pct !== undefined ? <span className="scan-card__pct">{`${formatNumber(pct)}%`}</span> : null}
      </div>
      <p className="scan-card__phase">{phaseLabel}</p>
      <ProgressBar value={progress?.pct} label={t('a11y.scanProgress')} />
      <ul className="scan-card__stats">
        <li>{t('scan.files', { count: progress?.filesRead ?? 0 })}</li>
        <li>{t('scan.manifests', { count: progress?.manifests ?? 0 })}</li>
        <li>{t('scan.components', { count: progress?.components ?? 0 })}</li>
      </ul>
      <p className="scan-card__file mono">{progress?.file ? truncateMiddle(progress.file, 96) : ''}</p>
      <div className="scan-card__actions">
        <Button
          variant="ghost"
          size="sm"
          onClick={() => {
            cancelScan()
            pushToast(t('toast.scanCancelled'))
          }}
          data-testid="scan-cancel"
        >
          {t('scan.cancel')}
        </Button>
      </div>
    </div>
  )
}

const ERROR_BODY_KEYS: Record<string, string> = {
  'unsupported-format': 'scan.error.unsupported',
  'corrupt-archive': 'scan.error.corrupt',
  'encrypted-archive': 'scan.error.encrypted',
  'limits-exceeded': 'scan.error.limits',
  'no-input': 'scan.error.noInput',
  'read-failed': 'scan.error.read',
  internal: 'scan.error.internal',
}

export interface ScanErrorCardProps {
  onRetry: () => void
  onPickFiles: () => void
}

export function ScanErrorCard({ onRetry, onPickFiles }: ScanErrorCardProps) {
  const { t } = useI18n()
  const error = useAppStore((state) => state.scan.error)
  const errorCode = useAppStore((state) => state.scan.errorCode)
  const bodyKey = errorCode !== null ? ERROR_BODY_KEYS[errorCode] : undefined
  const body = bodyKey ? t(bodyKey) : t('home.error.body')

  return (
    <div className={cx('scan-card', 'scan-card--error')} data-testid="scan-error" role="alert">
      <div className="scan-card__head">
        <span className="scan-card__error-mark" aria-hidden="true">
          <AlertTriangleIcon size={17} />
        </span>
        <span className="scan-card__title">{t('home.error.title')}</span>
      </div>
      <p className="scan-card__body">{body}</p>
      {bodyKey === undefined && error !== null && error.length > 0 ? (
        <p className="scan-card__detail mono">{truncateMiddle(error, 180)}</p>
      ) : null}
      <div className="scan-card__actions scan-card__actions--start">
        <Button variant="primary" onClick={onRetry} data-testid="scan-retry">
          {t('home.error.retry')}
        </Button>
        <Button variant="ghost" onClick={onPickFiles}>
          {t('home.drop.files')}
        </Button>
      </div>
    </div>
  )
}

/** Silent file/folder inputs rendered once by the home page. */
export function UploadInputs({
  fileInputRef,
  folderInputRef,
  onFiles,
}: {
  fileInputRef: RefObject<HTMLInputElement | null>
  folderInputRef: RefObject<HTMLInputElement | null>
  onFiles: (files: FileList | null) => void
}) {
  return (
    <>
      <input
        ref={fileInputRef}
        type="file"
        multiple
        className="visually-hidden"
        data-testid="file-input"
        tabIndex={-1}
        aria-hidden="true"
        onChange={(event) => onFiles(event.target.files)}
      />
      <input
        ref={(node) => {
          folderInputRef.current = node
          if (node) {
            node.setAttribute('webkitdirectory', '')
            node.setAttribute('directory', '')
          }
        }}
        type="file"
        multiple
        className="visually-hidden"
        data-testid="folder-input"
        tabIndex={-1}
        aria-hidden="true"
        onChange={(event) => onFiles(event.target.files)}
      />
    </>
  )
}
