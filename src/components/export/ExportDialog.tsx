import { useEffect, useMemo, useState } from 'react'
import { useI18n } from '@/i18n'
import { useAppStore } from '@/state/app-store'
import type { ExportFormat } from '@/types'
import { exportFilenamePreview } from '@/utils/format'
import { downloadTextFile } from '@/utils/download'
import { Modal } from '@/components/ui/Overlay'
import { Button, IconButton, SwitchRow } from '@/components/ui/primitives'
import { CheckIcon, CloseIcon, DownloadIcon } from '@/components/ui/icons'

interface FormatOption {
  id: ExportFormat
  nameKey: string
  detailKey: string
  descKey: string
  extension: string
  testId: string
}

const FORMATS: readonly FormatOption[] = [
  {
    id: 'cyclonedx-json',
    nameKey: 'export.format.cyclonedx.name',
    detailKey: 'export.format.cyclonedx.detail',
    descKey: 'export.format.cyclonedx.desc',
    extension: 'cdx.json',
    testId: 'export-format-cyclonedx',
  },
  {
    id: 'spdx-json',
    nameKey: 'export.format.spdx.name',
    detailKey: 'export.format.spdx.detail',
    descKey: 'export.format.spdx.desc',
    extension: 'spdx.json',
    testId: 'export-format-spdx',
  },
  {
    id: 'csv',
    nameKey: 'export.format.csv.name',
    detailKey: 'export.format.csv.detail',
    descKey: 'export.format.csv.desc',
    extension: 'csv',
    testId: 'export-format-csv',
  },
  {
    id: 'json',
    nameKey: 'export.format.json.name',
    detailKey: 'export.format.json.detail',
    descKey: 'export.format.json.desc',
    extension: 'pigbom.json',
    testId: 'export-format-json',
  },
]

export function ExportDialog() {
  const { t, formatNumber } = useI18n()
  const open = useAppStore((state) => state.ui.exportOpen)
  const doc = useAppStore((state) => state.scan.doc)
  const setExportOpen = useAppStore((state) => state.setExportOpen)
  const pushToast = useAppStore((state) => state.pushToast)
  const [format, setFormat] = useState<ExportFormat>('cyclonedx-json')
  const [includeDev, setIncludeDev] = useState(true)
  const [preparing, setPreparing] = useState(false)
  const [openedAt, setOpenedAt] = useState(() => new Date())

  useEffect(() => {
    if (open) {
      setFormat('cyclonedx-json')
      setIncludeDev(true)
      setPreparing(false)
      setOpenedAt(new Date())
    }
  }, [open])

  const selected = useMemo(() => FORMATS.find((option) => option.id === format) ?? FORMATS[0], [format])
  const componentCount = useMemo(() => {
    if (!doc) return 0
    return includeDev ? doc.components.length : doc.components.filter((component) => !component.dev).length
  }, [doc, includeDev])

  const filename = useMemo(() => {
    if (!doc || !selected) return ''
    return exportFilenamePreview(doc.project.name, selected.id, openedAt)
  }, [doc, selected, openedAt])

  if (!open || !doc || !selected) return null

  const close = () => {
    if (preparing) return
    setExportOpen(false)
  }

  const handleDownload = async () => {
    if (preparing) return
    setPreparing(true)
    try {
      const { exportBom } = await import('@/core/export')
      const result = exportBom(doc, format, { includeDev })
      downloadTextFile(filename, result.content, result.mime)
      pushToast(t('toast.exportSuccess'))
      setExportOpen(false)
    } catch {
      pushToast(t('toast.exportError'), 'error')
      setPreparing(false)
    }
  }

  return (
    <Modal open onClose={close} ariaLabel={t('export.title')} testId="export-dialog">
      <div className="dialog">
        <header className="dialog__head">
          <div>
            <h2 className="dialog__title">{t('export.title')}</h2>
            <p className="dialog__subtitle">{t('export.subtitle')}</p>
          </div>
          <IconButton label={t('common.close')} onClick={close} disabled={preparing}>
            <CloseIcon size={16} />
          </IconButton>
        </header>

        <div className="format-grid" role="radiogroup" aria-label={t('export.title')}>
          {FORMATS.map((option) => {
            const active = option.id === format
            return (
              <button
                key={option.id}
                type="button"
                role="radio"
                aria-checked={active}
                className="format-card"
                data-active={active || undefined}
                onClick={() => setFormat(option.id)}
                data-testid={option.testId}
              >
                <span className="format-card__head">
                  <span className="format-card__name">{t(option.nameKey)}</span>
                  {active ? (
                    <span className="format-card__check" aria-hidden="true">
                      <CheckIcon size={12} />
                    </span>
                  ) : null}
                </span>
                <span className="format-card__detail">{t(option.detailKey)}</span>
                <span className="format-card__desc">{t(option.descKey)}</span>
              </button>
            )
          })}
        </div>

        <div className="dialog__options">
          <SwitchRow
            checked={includeDev}
            onChange={setIncludeDev}
            label={t('export.includeDev')}
            description={t('export.count', { count: componentCount })}
            testId="export-include-dev"
          />
        </div>

        <div className="dialog__filename">
          <span className="dialog__filename-label">{t('export.filename')}</span>
          <code className="code mono">{filename}</code>
        </div>

        <footer className="dialog__footer">
          <Button variant="ghost" onClick={close} disabled={preparing}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            icon={<DownloadIcon size={15} />}
            loading={preparing}
            onClick={() => void handleDownload()}
            data-testid="export-download"
          >
            {preparing ? t('export.preparing') : t('export.download')}
          </Button>
        </footer>
      </div>
    </Modal>
  )
}
