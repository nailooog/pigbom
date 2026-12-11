import { useCallback, useEffect, useRef, useState } from 'react'
import { useI18n } from '@/i18n'
import { useAppStore } from '@/state/app-store'
import { filesFromDataTransfer } from '@/utils/drop'
import { cx } from '@/utils/cx'
import { Button, Spinner } from '@/components/ui/primitives'
import { ArrowRightIcon, FolderIcon, LockIcon, UploadIcon, FileIcon } from '@/components/ui/icons'

function SampleButton() {
  const { t } = useI18n()
  const startScan = useAppStore((state) => state.startScan)
  const isScanning = useAppStore((state) => state.scan.status === 'scanning')
  const pushToast = useAppStore((state) => state.pushToast)
  const [availability, setAvailability] = useState<'checking' | 'ready' | 'missing'>('checking')
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    const controller = new AbortController()
    const url = `${import.meta.env.BASE_URL}samples/demo-project.zip`
    fetch(url, { method: 'HEAD', signal: controller.signal })
      .then((response) => setAvailability(response.ok ? 'ready' : 'missing'))
      .catch(() => setAvailability('missing'))
    return () => controller.abort()
  }, [])

  const handleSample = useCallback(async () => {
    if (loading || isScanning) return
    setLoading(true)
    try {
      const url = `${import.meta.env.BASE_URL}samples/demo-project.zip`
      const response = await fetch(url)
      if (!response.ok) throw new Error('Sample unavailable')
      const blob = await response.blob()
      const file = new File([blob], 'demo-project.zip', { type: 'application/zip' })
      await startScan([file])
    } catch {
      pushToast(t('toast.sampleError'), 'error')
    } finally {
      setLoading(false)
    }
  }, [loading, isScanning, pushToast, startScan, t])

  if (availability !== 'ready') return null

  return (
    <button
      type="button"
      className="sample-link"
      onClick={() => void handleSample()}
      disabled={loading || isScanning}
      data-testid="sample-scan"
    >
      {loading ? <Spinner size={13} /> : null}
      <span>{loading ? t('home.sample.loading') : t('home.sample')}</span>
      {loading ? null : <ArrowRightIcon size={14} />}
    </button>
  )
}

export interface DropzoneProps {
  onPickFiles: () => void
  onPickFolder: () => void
}

export function Dropzone({ onPickFiles, onPickFolder }: DropzoneProps) {
  const { t } = useI18n()
  const startScan = useAppStore((state) => state.startScan)
  const dragDepth = useRef(0)
  const [dragging, setDragging] = useState(false)

  const resetDrag = useCallback(() => {
    dragDepth.current = 0
    setDragging(false)
  }, [])

  useEffect(() => {
    const onWindowDragEnd = () => resetDrag()
    window.addEventListener('dragend', onWindowDragEnd)
    window.addEventListener('drop', onWindowDragEnd)
    return () => {
      window.removeEventListener('dragend', onWindowDragEnd)
      window.removeEventListener('drop', onWindowDragEnd)
    }
  }, [resetDrag])

  const handleDrop = useCallback(
    async (event: React.DragEvent<HTMLDivElement>) => {
      event.preventDefault()
      resetDrag()
      const files = await filesFromDataTransfer(event.dataTransfer)
      if (files.length > 0) await startScan(files)
    },
    [resetDrag, startScan],
  )

  return (
    <div
      className={cx('dropzone', dragging && 'dropzone--active')}
      data-testid="dropzone"
      data-active={dragging || undefined}
      onDragEnter={(event) => {
        event.preventDefault()
        dragDepth.current += 1
        setDragging(true)
      }}
      onDragOver={(event) => {
        event.preventDefault()
        event.dataTransfer.dropEffect = 'copy'
      }}
      onDragLeave={(event) => {
        event.preventDefault()
        dragDepth.current = Math.max(0, dragDepth.current - 1)
        if (dragDepth.current === 0) setDragging(false)
      }}
      onDrop={(event) => void handleDrop(event)}
    >
      <div className="dropzone__body">
        <span className="dropzone__glyph" aria-hidden="true">
          <UploadIcon size={22} />
        </span>
        <p className="dropzone__title">{dragging ? t('home.drop.active') : t('home.drop.title')}</p>
        <p className="dropzone__hint">{t('home.drop.hint')}</p>
        <div className="dropzone__actions">
          <Button variant="primary" size="lg" icon={<FileIcon size={15} />} onClick={onPickFiles} data-testid="choose-files">
            {t('home.drop.files')}
          </Button>
          <Button variant="secondary" size="lg" icon={<FolderIcon size={15} />} onClick={onPickFolder} data-testid="choose-folder">
            {t('home.drop.folder')}
          </Button>
        </div>
      </div>

      <div className="dropzone__footer">
        <span className="dropzone__privacy">
          <LockIcon size={13} />
          <span>{t('home.privacy')}</span>
        </span>
        <SampleButton />
      </div>
    </div>
  )
}
