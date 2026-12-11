import { useCallback, useEffect, useRef } from 'react'
import { useI18n } from '@/i18n'
import { BrandMark } from '@/icons'
import { useAppStore } from '@/state/app-store'
import { navigate } from '@/app/router'
import { Dropzone } from '@/components/home/Dropzone'
import { EcosystemsRow } from '@/components/home/EcosystemsRow'
import { ScanErrorCard, ScanProgressCard, UploadInputs } from '@/components/home/ScanCard'
import { IconSlot } from '@/components/ui/primitives'

export function HomePage() {
  const { t } = useI18n()
  const scanStatus = useAppStore((state) => state.scan.status)
  const startScan = useAppStore((state) => state.startScan)
  const retryScan = useAppStore((state) => state.retryScan)
  const fileInputRef = useRef<HTMLInputElement>(null)
  const folderInputRef = useRef<HTMLInputElement>(null)
  const previousStatus = useRef(scanStatus)

  useEffect(() => {
    if (previousStatus.current === 'scanning' && scanStatus === 'done') navigate('/bom')
    previousStatus.current = scanStatus
  }, [scanStatus])

  const handleFiles = useCallback(
    (files: FileList | null) => {
      if (!files || files.length === 0) return
      void startScan(Array.from(files))
      if (fileInputRef.current) fileInputRef.current.value = ''
      if (folderInputRef.current) folderInputRef.current.value = ''
    },
    [startScan],
  )

  const pickFiles = useCallback(() => fileInputRef.current?.click(), [])
  const pickFolder = useCallback(() => folderInputRef.current?.click(), [])

  return (
    <div className="home container" data-testid="home">
      <section className="home__hero">
        <div className="home__brand">
          <IconSlot size={56} className="home__mark">
            <BrandMark size={56} />
          </IconSlot>
          <p className="eyebrow">{t('home.eyebrow')}</p>
          <h1 className="home__title">{t('home.title')}</h1>
          <p className="home__subtitle">{t('home.subtitle')}</p>
        </div>

        <div className="home__panel">
          {scanStatus === 'scanning' ? (
            <ScanProgressCard />
          ) : scanStatus === 'error' ? (
            <ScanErrorCard onRetry={() => void retryScan()} onPickFiles={pickFiles} />
          ) : (
            <Dropzone onPickFiles={pickFiles} onPickFolder={pickFolder} />
          )}
        </div>

      </section>

      <EcosystemsRow />

      <UploadInputs fileInputRef={fileInputRef} folderInputRef={folderInputRef} onFiles={handleFiles} />
    </div>
  )
}
