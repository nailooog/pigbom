/**
 * Shared exporter filters: dev filtering, project-name override and the
 * consistent `BomDocument` copy used by every format.
 */

import type { BomComponent, BomDocument, BomEdge, BomStats } from '@/types'
import type { ExportOptions } from '@/types/api'

export interface ExportView {
  document: BomDocument
  components: BomComponent[]
  edges: BomEdge[]
  /** True when dev components were removed by the caller's options. */
  devFiltered: boolean
}

function recomputeStats(document: BomDocument, components: readonly BomComponent[]): BomStats {
  const ecosystems: BomStats['ecosystems'] = {}
  let direct = 0
  let dev = 0
  let optional = 0
  let unresolved = 0
  for (const component of components) {
    ecosystems[component.type] = (ecosystems[component.type] ?? 0) + 1
    if (component.direct) direct += 1
    if (component.dev) dev += 1
    if (component.optional) optional += 1
    if (component.version === '') unresolved += 1
  }
  return {
    ...document.stats,
    components: components.length,
    direct,
    transitive: components.length - direct,
    dev,
    optional,
    unresolved,
    ecosystems,
  }
}

/**
 * Produce the filtered view exporters write: optionally drop dev components and
 * their edges, and apply the project-name override. Returns the original
 * document untouched when no filtering is requested.
 */
export function createExportView(document: BomDocument, options: ExportOptions = {}): ExportView {
  const includeDev = options.includeDev !== false
  const projectNameOverride = options.projectName?.trim()
  if (includeDev && !projectNameOverride) {
    return {
      document,
      components: document.components,
      edges: document.edges,
      devFiltered: false,
    }
  }

  const components = includeDev
    ? document.components
    : document.components.filter((component) => !component.dev)
  const keptRefs = new Set(components.map((component) => component.ref))
  const edges = includeDev
    ? document.edges
    : document.edges.filter((edge) => keptRefs.has(edge.from) && keptRefs.has(edge.to))
  const withDeps = components.map((component) => {
    if (!component.dependencies) return component
    const dependencies = component.dependencies.filter((ref) => keptRefs.has(ref))
    return dependencies.length === component.dependencies.length ? component : { ...component, dependencies }
  })
  const project = projectNameOverride
    ? { ...document.project, name: projectNameOverride }
    : document.project
  const roots = project.roots.filter((ref) => keptRefs.has(ref))
  const filteredDocument: BomDocument = {
    ...document,
    project: { ...project, roots },
    components: withDeps,
    edges,
    stats: recomputeStats(document, withDeps),
  }
  return {
    document: filteredDocument,
    components: withDeps,
    edges,
    devFiltered: !includeDev,
  }
}
