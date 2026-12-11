import { useMemo } from 'react'
import { useI18n } from '@/i18n'
import { useAppStore } from '@/state/app-store'
import { navigate } from '@/app/router'
import { computeWorkspaceStats, getComponentGraph } from '@/utils/derive'
import { Segmented } from '@/components/ui/primitives'
import { WorkspaceHeader } from '@/components/workspace/WorkspaceHeader'
import { SummaryBar } from '@/components/workspace/SummaryBar'
import { ComponentsView } from '@/components/workspace/ComponentsView'
import { VulnerabilitiesView } from '@/components/workspace/VulnerabilitiesView'
import { ScanWarnings } from '@/components/workspace/ScanWarnings'

export function WorkspacePage() {
  const { t } = useI18n()
  const doc = useAppStore((state) => state.scan.doc)
  const matches = useAppStore((state) => state.vuln.matches)
  const vulnStatus = useAppStore((state) => state.vuln.status)
  const tab = useAppStore((state) => state.ui.tab)
  const setTab = useAppStore((state) => state.setTab)
  const setExportOpen = useAppStore((state) => state.setExportOpen)

  const graph = useMemo(() => (doc ? getComponentGraph(doc, matches) : null), [doc, matches])
  const stats = useMemo(() => (doc && graph ? computeWorkspaceStats(doc, graph) : null), [doc, graph])

  if (!doc || !graph || !stats) return null

  return (
    <div className="workspace container" data-testid="workspace">
      <WorkspaceHeader
        doc={doc}
        stats={stats}
        onNewScan={() => navigate('/')}
        onExport={() => setExportOpen(true)}
      />

      <ScanWarnings warnings={doc.warnings} />

      <SummaryBar doc={doc} stats={stats} vulnStatus={vulnStatus} onJumpToVulnerabilities={() => setTab('vulns')} />

      <section className="workspace-panel">
        <div className="workspace-panel__head">
          <Segmented
            value={tab}
            onChange={setTab}
            ariaLabel={t('nav.workspace')}
            options={[
              {
                value: 'components',
                label: t('workspace.tab.components'),
                count: stats.components,
                testId: 'tab-components',
              },
              {
                value: 'vulns',
                label: t('workspace.tab.vulnerabilities'),
                count: vulnStatus === 'done' ? stats.advisories : undefined,
                testId: 'tab-vulnerabilities',
              },
            ]}
          />
          {tab === 'vulns' && vulnStatus === 'done' ? (
            <p className="workspace-panel__meta">
              {t('vulns.overview.packages', { count: stats.affectedPackages })}
            </p>
          ) : null}
        </div>

        {tab === 'components' ? (
          <ComponentsView doc={doc} graph={graph} ecosystems={stats.ecosystems} />
        ) : (
          <VulnerabilitiesView graph={graph} />
        )}
      </section>
    </div>
  )
}
