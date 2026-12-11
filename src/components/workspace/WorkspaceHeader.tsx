import { useMemo } from 'react'
import { useI18n } from '@/i18n'
import type { BomDocument } from '@/types'
import type { WorkspaceStats } from '@/utils/derive'
import { durationParts, formatList } from '@/utils/format'
import { ecosystemLabel } from '@/utils/ecosystems'
import { Button } from '@/components/ui/primitives'
import { ArrowLeftIcon, DownloadIcon } from '@/components/ui/icons'

export interface WorkspaceHeaderProps {
  doc: BomDocument
  stats: WorkspaceStats
  onNewScan: () => void
  onExport: () => void
}

export function WorkspaceHeader({ doc, stats, onNewScan, onExport }: WorkspaceHeaderProps) {
  const { t, locale, formatNumber } = useI18n()

  const ecosystemNames = useMemo(() => {
    const names = stats.ecosystems.map((entry) => ecosystemLabel(entry.ecosystem))
    if (names.length <= 3) return formatList(names, locale)
    return `${formatList(names.slice(0, 3), locale)} +${formatNumber(names.length - 3)}`
  }, [stats.ecosystems, locale, formatNumber])

  const durationLabel = useMemo(() => {
    const parts = durationParts(stats.durationMs)
    return `${formatNumber(parts.value)} ${t(`units.${parts.unit}`)}`
  }, [stats.durationMs, formatNumber, t])

  return (
    <header className="workspace-header">
      <div className="workspace-header__main">
        <p className="workspace-header__eyebrow">{t('nav.workspace')}</p>
        <h1 className="workspace-header__title">{doc.project.name}</h1>
        <ul className="meta-list">
          <li>{t('workspace.meta.components', { count: stats.components })}</li>
          <li>{t('workspace.meta.manifests', { count: stats.manifests })}</li>
          {ecosystemNames.length > 0 ? <li>{ecosystemNames}</li> : null}
          <li>{t('workspace.meta.duration', { duration: durationLabel })}</li>
        </ul>
      </div>
      <div className="workspace-header__actions">
        <Button variant="ghost" icon={<ArrowLeftIcon size={15} />} onClick={onNewScan} data-testid="new-scan">
          {t('workspace.newScan')}
        </Button>
        <Button variant="primary" icon={<DownloadIcon size={15} />} onClick={onExport} data-testid="export-button">
          {t('workspace.export')}
        </Button>
      </div>
    </header>
  )
}
