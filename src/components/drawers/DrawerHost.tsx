import { useMemo } from 'react'
import { useAppStore } from '@/state/app-store'
import { getComponentGraph } from '@/utils/derive'
import { ComponentDrawer } from './ComponentDrawer'
import { VulnerabilityDrawer } from './VulnerabilityDrawer'

export function DrawerHost() {
  const doc = useAppStore((state) => state.scan.doc)
  const matches = useAppStore((state) => state.vuln.matches)
  const drawer = useAppStore((state) => state.ui.drawer)
  const closeDrawer = useAppStore((state) => state.closeDrawer)

  const graph = useMemo(() => (doc ? getComponentGraph(doc, matches) : null), [doc, matches])

  if (!graph) return null
  if (drawer.kind === 'component') {
    return <ComponentDrawer graph={graph} componentRef={drawer.ref} onClose={closeDrawer} />
  }
  if (drawer.kind === 'vulnerability') {
    return (
      <VulnerabilityDrawer
        graph={graph}
        advisoryId={drawer.id}
        fromComponentRef={drawer.fromComponentRef}
        onClose={closeDrawer}
      />
    )
  }
  return null
}
