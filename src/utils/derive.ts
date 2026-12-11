/**
 * Derived data for the workspace: search/sort/filter, the dependency tree and
 * vulnerability grouping. Everything here is pure and memoizable.
 */
import type {
  BomComponent,
  BomDocument,
  Ecosystem,
  PackageScope,
  Severity,
  VulnAffected,
  VulnMatch,
  VulnRange,
  VulnRecord,
} from '@/types'
import { SEVERITY_ORDER } from '@/types'
import { componentDisplayName, componentLicenseLabels, ecosystemLabel } from './ecosystems'
import { basename, includesNormalized, normalizeSearch } from './format'

/* -------------------------------------------------------------------------- */
/* Severity                                                                    */
/* -------------------------------------------------------------------------- */

export type SeverityCounts = Record<Severity, number>

const SEVERITY_RANK = new Map<Severity, number>(SEVERITY_ORDER.map((severity, index) => [severity, index]))

export function severityRank(severity: Severity): number {
  return SEVERITY_RANK.get(severity) ?? SEVERITY_ORDER.length
}

export function worstSeverity(severities: readonly Severity[]): Severity | undefined {
  let worst: Severity | undefined
  let worstRank = Number.POSITIVE_INFINITY
  for (const severity of severities) {
    const rank = severityRank(severity)
    if (rank < worstRank) {
      worst = severity
      worstRank = rank
    }
  }
  return worst
}

export function emptySeverityCounts(): SeverityCounts {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 }
}

export function countSeverities(matches: readonly VulnMatch[]): SeverityCounts {
  const counts = emptySeverityCounts()
  for (const match of matches) counts[match.severity] += 1
  return counts
}

/* -------------------------------------------------------------------------- */
/* Component graph                                                             */
/* -------------------------------------------------------------------------- */

export interface ComponentGraph {
  byRef: Map<string, BomComponent>
  children: Map<string, readonly string[]>
  dependents: Map<string, readonly string[]>
  matchesByRef: Map<string, readonly VulnMatch[]>
  worstSeverityByRef: Map<string, Severity>
  vulnCountByRef: Map<string, number>
  /** Advisories matching the whole document, deduplicated by ref + advisory. */
  uniqueMatches: readonly VulnMatch[]
}

export function buildComponentGraph(doc: BomDocument, matches: readonly VulnMatch[]): ComponentGraph {
  const byRef = new Map<string, BomComponent>()
  for (const component of doc.components) byRef.set(component.ref, component)

  const childSets = new Map<string, Set<string>>()
  const dependentSets = new Map<string, Set<string>>()
  for (const edge of doc.edges) {
    if (!byRef.has(edge.from) || !byRef.has(edge.to)) continue
    let childSet = childSets.get(edge.from)
    if (!childSet) {
      childSet = new Set()
      childSets.set(edge.from, childSet)
    }
    if (!childSet.has(edge.to)) {
      childSet.add(edge.to)
      let dependentSet = dependentSets.get(edge.to)
      if (!dependentSet) {
        dependentSet = new Set()
        dependentSets.set(edge.to, dependentSet)
      }
      dependentSet.add(edge.from)
    }
  }

  const matchesByRef = new Map<string, VulnMatch[]>()
  const seenMatchKeys = new Set<string>()
  const uniqueMatches: VulnMatch[] = []
  for (const match of matches) {
    const dedupeKey = `${match.ref}\u0000${match.vuln.id}`
    if (seenMatchKeys.has(dedupeKey)) continue
    seenMatchKeys.add(dedupeKey)
    const list = matchesByRef.get(match.ref)
    if (list) list.push(match)
    else matchesByRef.set(match.ref, [match])
    uniqueMatches.push(match)
  }

  const worstSeverityByRef = new Map<string, Severity>()
  const vulnCountByRef = new Map<string, number>()
  for (const [ref, refMatches] of matchesByRef) {
    vulnCountByRef.set(ref, refMatches.length)
    const worst = worstSeverity(refMatches.map((match) => match.severity))
    if (worst) worstSeverityByRef.set(ref, worst)
  }

  const children = new Map<string, readonly string[]>()
  for (const [ref, set] of childSets) children.set(ref, [...set])
  const dependents = new Map<string, readonly string[]>()
  for (const [ref, set] of dependentSets) dependents.set(ref, [...set])

  return { byRef, children, dependents, matchesByRef, worstSeverityByRef, vulnCountByRef, uniqueMatches }
}

/* -------------------------------------------------------------------------- */
/* Component filters                                                           */
/* -------------------------------------------------------------------------- */

export type ScopeFilter = 'all' | 'production' | 'development' | 'optional'

export interface ComponentFilters {
  search: string
  ecosystems: readonly Ecosystem[]
  scope: ScopeFilter
  directOnly: boolean
  vulnerableOnly: boolean
}

export const EMPTY_COMPONENT_FILTERS: ComponentFilters = {
  search: '',
  ecosystems: [],
  scope: 'all',
  directOnly: false,
  vulnerableOnly: false,
}

export function hasActiveComponentFilters(filters: ComponentFilters): boolean {
  return (
    filters.search.trim().length > 0 ||
    filters.ecosystems.length > 0 ||
    filters.scope !== 'all' ||
    filters.directOnly ||
    filters.vulnerableOnly
  )
}

function matchesScope(component: BomComponent, scope: ScopeFilter): boolean {
  const componentScope: PackageScope = component.scope
  switch (scope) {
    case 'production':
      return !component.dev && !component.optional && componentScope !== 'build' && componentScope !== 'test'
    case 'development':
      return component.dev || componentScope === 'dev' || componentScope === 'build' || componentScope === 'test'
    case 'optional':
      return component.optional || componentScope === 'optional'
    case 'all':
    default:
      return true
  }
}

export function componentSearchText(component: BomComponent): string {
  return [
    componentDisplayName(component),
    component.name,
    component.namespace ?? '',
    component.version,
    component.purl,
    component.source.manifest,
    component.source.raw ?? '',
    ecosystemLabel(component.type),
    componentLicenseLabels(component).join(' '),
    component.description ?? '',
  ]
    .join('\n')
    .toLowerCase()
}

export function matchesComponentFilters(
  component: BomComponent,
  graph: ComponentGraph,
  filters: ComponentFilters,
  normalizedSearch: string,
): boolean {
  if (filters.ecosystems.length > 0 && !filters.ecosystems.includes(component.type)) return false
  if (!matchesScope(component, filters.scope)) return false
  if (filters.directOnly && !component.direct) return false
  if (filters.vulnerableOnly && !graph.worstSeverityByRef.has(component.ref)) return false
  if (normalizedSearch.length > 0 && !includesNormalized(componentSearchText(component), normalizedSearch)) return false
  return true
}

export function filterComponents(
  doc: BomDocument,
  graph: ComponentGraph,
  filters: ComponentFilters,
): BomComponent[] {
  const normalizedSearch = normalizeSearch(filters.search)
  if (!hasActiveComponentFilters(filters)) return doc.components
  return doc.components.filter((component) => matchesComponentFilters(component, graph, filters, normalizedSearch))
}

/* -------------------------------------------------------------------------- */
/* Component sorting                                                           */
/* -------------------------------------------------------------------------- */

export type ComponentSortKey =
  | 'package'
  | 'version'
  | 'ecosystem'
  | 'scope'
  | 'type'
  | 'licenses'
  | 'vulnerabilities'
  | 'manifest'

export type SortDirection = 'asc' | 'desc'

export interface ComponentSort {
  key: ComponentSortKey
  direction: SortDirection
}

const SCOPE_ORDER: Record<PackageScope, number> = {
  required: 0,
  peer: 1,
  optional: 2,
  build: 3,
  test: 4,
  dev: 5,
  unknown: 6,
}

function compareStrings(a: string, b: string, collator: Intl.Collator): number {
  return collator.compare(a, b)
}

export function sortComponents(
  components: readonly BomComponent[],
  sort: ComponentSort,
  graph: ComponentGraph,
  locale: string,
): BomComponent[] {
  const collator = new Intl.Collator(locale, { numeric: true, sensitivity: 'base' })
  const direction = sort.direction === 'asc' ? 1 : -1
  const decorated = components.map((component) => {
    const matches = graph.matchesByRef.get(component.ref)
    const worst = matches ? worstSeverity(matches.map((match) => match.severity)) : undefined
    return { component, matches, worst }
  })
  decorated.sort((left, right) => {
    let result = 0
    switch (sort.key) {
      case 'package':
        result = compareStrings(
          componentDisplayName(left.component),
          componentDisplayName(right.component),
          collator,
        )
        break
      case 'version':
        result = compareStrings(left.component.version, right.component.version, collator)
        break
      case 'ecosystem':
        result = compareStrings(ecosystemLabel(left.component.type), ecosystemLabel(right.component.type), collator)
        break
      case 'scope':
        result = SCOPE_ORDER[left.component.scope] - SCOPE_ORDER[right.component.scope]
        break
      case 'type':
        result = Number(right.component.direct) - Number(left.component.direct)
        break
      case 'licenses':
        result = compareStrings(
          componentLicenseLabels(left.component).join(', '),
          componentLicenseLabels(right.component).join(', '),
          collator,
        )
        break
      case 'vulnerabilities': {
        const leftRank = left.worst ? severityRank(left.worst) : Number.POSITIVE_INFINITY
        const rightRank = right.worst ? severityRank(right.worst) : Number.POSITIVE_INFINITY
        result = leftRank - rightRank
        if (result === 0) result = (left.matches?.length ?? 0) - (right.matches?.length ?? 0)
        break
      }
      case 'manifest':
        result = compareStrings(
          basename(left.component.source.manifest),
          basename(right.component.source.manifest),
          collator,
        )
        break
      default:
        break
    }
    if (result === 0) {
      result = compareStrings(componentDisplayName(left.component), componentDisplayName(right.component), collator)
    }
    return result * direction
  })
  return decorated.map((entry) => entry.component)
}

/* -------------------------------------------------------------------------- */
/* Workspace statistics                                                        */
/* -------------------------------------------------------------------------- */

export interface WorkspaceStats {
  components: number
  direct: number
  transitive: number
  manifests: number
  ecosystems: { ecosystem: Ecosystem; count: number }[]
  vulnerableComponents: number
  severityCounts: SeverityCounts
  advisories: number
  affectedPackages: number
  vulnerabilityMatches: number
  durationMs: number
}

export function computeWorkspaceStats(doc: BomDocument, graph: ComponentGraph): WorkspaceStats {
  const counts = new Map<Ecosystem, number>()
  let direct = 0
  for (const component of doc.components) {
    if (component.direct) direct += 1
    counts.set(component.type, (counts.get(component.type) ?? 0) + 1)
  }
  const ecosystems = [...counts.entries()]
    .map(([ecosystem, count]) => ({ ecosystem, count }))
    .sort((left, right) => right.count - left.count)
  const severityCounts = countSeverities(graph.uniqueMatches)
  const advisories = new Set(graph.uniqueMatches.map((match) => match.vuln.id))
  const affectedRefs = new Set(graph.uniqueMatches.map((match) => match.ref))
  return {
    components: doc.components.length,
    direct,
    transitive: doc.components.length - direct,
    manifests: doc.manifests.length,
    ecosystems,
    vulnerableComponents: affectedRefs.size,
    severityCounts,
    advisories: advisories.size,
    affectedPackages: affectedRefs.size,
    vulnerabilityMatches: graph.uniqueMatches.length,
    durationMs: doc.stats.durationMs,
  }
}

/* -------------------------------------------------------------------------- */
/* Dependency tree                                                             */
/* -------------------------------------------------------------------------- */

export type ExpansionMode = 'default' | 'all' | 'none'

export interface ExpansionState {
  mode: ExpansionMode
  overrides: Record<string, boolean>
}

export const DEFAULT_EXPANSION: ExpansionState = { mode: 'default', overrides: {} }

export type TreeNodeKind = 'project' | 'ecosystem' | 'component'

export interface TreeRow {
  key: string
  /** Stable key used for expansion state (project / ecosystem / component ref). */
  stateKey: string
  kind: TreeNodeKind
  depth: number
  label: string
  ecosystem?: Ecosystem
  component?: BomComponent
  expandable: boolean
  expanded: boolean
  shared: boolean
  sharedCount: number
  severity?: Severity
  vulnCount: number
  direct: boolean
  /** Number of direct components listed under a root/ecosystem row. */
  groupCount: number
}

export const PROJECT_NODE_KEY = 'project'

export function projectExpansionKey(): string {
  return `project:${PROJECT_NODE_KEY}`
}

export function ecosystemExpansionKey(ecosystem: Ecosystem): string {
  return `ecosystem:${ecosystem}`
}

export function componentExpansionKey(ref: string): string {
  return `component:${ref}`
}

function defaultExpanded(kind: TreeNodeKind): boolean {
  return kind !== 'component'
}

export function isNodeExpanded(expansion: ExpansionState, kind: TreeNodeKind, key: string): boolean {
  const override = expansion.overrides[key]
  if (override !== undefined) return override
  if (expansion.mode === 'all') return true
  if (expansion.mode === 'none') return false
  return defaultExpanded(kind)
}

export function buildTreeRows(
  doc: BomDocument,
  graph: ComponentGraph,
  expansion: ExpansionState,
  filters: ComponentFilters,
): TreeRow[] {
  const rows: TreeRow[] = []
  const normalizedSearch = normalizeSearch(filters.search)
  const filtered = hasActiveComponentFilters(filters)

  const rootRefs: string[] = []
  const rootSeen = new Set<string>()
  for (const ref of doc.project.roots) {
    if (graph.byRef.has(ref) && !rootSeen.has(ref)) {
      rootSeen.add(ref)
      rootRefs.push(ref)
    }
  }
  const directRefs: string[] = []
  const directSeen = new Set<string>(rootSeen)
  for (const component of doc.components) {
    if (!component.direct || directSeen.has(component.ref)) continue
    directSeen.add(component.ref)
    directRefs.push(component.ref)
  }
  const topLevelRefs = [...rootRefs, ...directRefs]
  const topLevelSet = new Set(topLevelRefs)

  // Visible set + ancestor set (only computed when filtering so branches can be pruned).
  const visibleRefs = new Set<string>()
  const ancestorRefs = new Set<string>()
  if (filtered) {
    for (const component of doc.components) {
      if (matchesComponentFilters(component, graph, filters, normalizedSearch)) visibleRefs.add(component.ref)
    }
    const queue = [...visibleRefs]
    while (queue.length > 0) {
      const ref = queue.pop()
      if (ref === undefined) break
      for (const parent of graph.dependents.get(ref) ?? []) {
        if (visibleRefs.has(parent) || ancestorRefs.has(parent)) continue
        ancestorRefs.add(parent)
        queue.push(parent)
      }
    }
  }

  const isRenderable = (ref: string): boolean =>
    !filtered || visibleRefs.has(ref) || ancestorRefs.has(ref)
  const renderCounts = new Map<string, number>()
  const sharedCountFor = (ref: string): number => {
    const parents = graph.dependents.get(ref)?.length ?? 0
    return parents + (topLevelSet.has(ref) ? 1 : 0)
  }

  const projectRow: TreeRow = {
    key: projectExpansionKey(),
    stateKey: projectExpansionKey(),
    kind: 'project',
    depth: 0,
    label: doc.project.name,
    expandable: true,
    expanded: filtered ? true : isNodeExpanded(expansion, 'project', projectExpansionKey()),
    shared: false,
    sharedCount: 0,
    vulnCount: graph.uniqueMatches.length,
    direct: true,
    groupCount: topLevelRefs.length,
  }
  rows.push(projectRow)
  if (!projectRow.expanded) return rows

  const appendComponent = (ref: string, depth: number, path: ReadonlySet<string>): void => {
    if (path.size > 400) return
    const component = graph.byRef.get(ref)
    if (!component) return
    const occurrence = (renderCounts.get(ref) ?? 0) + 1
    renderCounts.set(ref, occurrence)
    const children = graph.children.get(ref) ?? []
    const duplicate = occurrence > 1
    const expandableChildren = duplicate ? [] : children.filter((child) => isRenderable(child) && !path.has(child))
    const nodeKey = componentExpansionKey(ref)
    const canExpand = expandableChildren.length > 0
    const expanded = canExpand
      ? filtered
        ? true
        : isNodeExpanded(expansion, 'component', nodeKey)
      : false
    const row: TreeRow = {
      key: `${nodeKey}#${occurrence}`,
      stateKey: nodeKey,
      kind: 'component',
      depth,
      label: componentDisplayName(component),
      ecosystem: component.type,
      component,
      expandable: canExpand,
      expanded,
      shared: duplicate,
      sharedCount: duplicate ? sharedCountFor(ref) : 0,
      severity: graph.worstSeverityByRef.get(ref),
      vulnCount: graph.vulnCountByRef.get(ref) ?? 0,
      direct: component.direct,
      groupCount: 0,
    }
    rows.push(row)
    if (!expanded) return
    const nextPath = new Set(path)
    nextPath.add(ref)
    for (const child of expandableChildren) appendComponent(child, depth + 1, nextPath)
  }

  const ecosystemGroups = new Map<Ecosystem, BomComponent[]>()
  for (const component of doc.components) {
    if (!component.direct) continue
    if (filtered && !isRenderable(component.ref)) continue
    const group = ecosystemGroups.get(component.type)
    if (group) group.push(component)
    else ecosystemGroups.set(component.type, [component])
  }
  const orderedEcosystems = [...ecosystemGroups.keys()].sort((left, right) =>
    ecosystemLabel(left).localeCompare(ecosystemLabel(right)),
  )

  for (const ecosystem of orderedEcosystems) {
    const group = ecosystemGroups.get(ecosystem) ?? []
    if (group.length === 0) continue
    const ecoKey = ecosystemExpansionKey(ecosystem)
    const path = new Set<string>()
    const expanded = filtered ? true : isNodeExpanded(expansion, 'ecosystem', ecoKey)
    rows.push({
      key: ecoKey,
      stateKey: ecoKey,
      kind: 'ecosystem',
      depth: 1,
      label: ecosystemLabel(ecosystem),
      ecosystem,
      expandable: group.length > 0,
      expanded,
      shared: false,
      sharedCount: 0,
      vulnCount: group.reduce((total, component) => total + (graph.vulnCountByRef.get(component.ref) ?? 0), 0),
      direct: true,
      groupCount: group.length,
    })
    if (!expanded) continue
    for (const component of group) appendComponent(component.ref, 2, path)
  }

  return rows
}

/* -------------------------------------------------------------------------- */
/* Vulnerabilities                                                             */
/* -------------------------------------------------------------------------- */

export interface VulnFilters {
  search: string
  severities: readonly Severity[]
  ecosystems: readonly Ecosystem[]
  directOnly: boolean
}

export const EMPTY_VULN_FILTERS: VulnFilters = {
  search: '',
  severities: [],
  ecosystems: [],
  directOnly: false,
}

export function hasActiveVulnFilters(filters: VulnFilters): boolean {
  return (
    filters.search.trim().length > 0 ||
    filters.severities.length > 0 ||
    filters.ecosystems.length > 0 ||
    filters.directOnly
  )
}

function vulnSearchText(match: VulnMatch): string {
  return [
    match.vuln.id,
    match.vuln.aliases.join(' '),
    match.vuln.summary ?? '',
    match.componentName,
    match.componentVersion,
    match.vuln.cvss?.vector ?? '',
    ecosystemLabel(match.ecosystem),
  ]
    .join('\n')
    .toLowerCase()
}

export interface VulnGroup {
  id: string
  vuln: VulnRecord
  severity: Severity
  matches: VulnMatch[]
  aliases: string[]
  ecosystems: Ecosystem[]
  fixedVersions: string[]
  score?: number
  published?: string
}

export interface VulnOverview {
  groups: VulnGroup[]
  severityCounts: SeverityCounts
  advisories: number
  affectedPackages: number
  matches: number
}

export function buildVulnGroups(matches: readonly VulnMatch[], filters: VulnFilters): VulnOverview {
  const normalizedSearch = normalizeSearch(filters.search)
  const severitySet = new Set(filters.severities)
  const ecosystemSet = new Set(filters.ecosystems)
  const selected = matches.filter((match) => {
    if (severitySet.size > 0 && !severitySet.has(match.severity)) return false
    if (ecosystemSet.size > 0 && !ecosystemSet.has(match.ecosystem)) return false
    if (filters.directOnly && !match.direct) return false
    if (normalizedSearch.length > 0 && !includesNormalized(vulnSearchText(match), normalizedSearch)) return false
    return true
  })

  const groups = new Map<string, VulnGroup>()
  for (const match of selected) {
    const existing = groups.get(match.vuln.id)
    if (existing) {
      existing.matches.push(match)
      existing.severity =
        severityRank(match.severity) < severityRank(existing.severity) ? match.severity : existing.severity
      if (!existing.ecosystems.includes(match.ecosystem)) existing.ecosystems.push(match.ecosystem)
      if (match.fixedVersion && !existing.fixedVersions.includes(match.fixedVersion)) {
        existing.fixedVersions.push(match.fixedVersion)
      }
    } else {
      groups.set(match.vuln.id, {
        id: match.vuln.id,
        vuln: match.vuln,
        severity: match.severity,
        matches: [match],
        aliases: [...new Set(match.vuln.aliases.filter((alias) => alias !== match.vuln.id))],
        ecosystems: [match.ecosystem],
        fixedVersions: match.fixedVersion ? [match.fixedVersion] : [],
        score: match.vuln.cvss?.score,
        published: match.vuln.published,
      })
    }
  }

  const grouped = [...groups.values()]
  grouped.sort((left, right) => {
    const rankDelta = severityRank(left.severity) - severityRank(right.severity)
    if (rankDelta !== 0) return rankDelta
    const leftScore = left.score ?? -1
    const rightScore = right.score ?? -1
    if (leftScore !== rightScore) return rightScore - leftScore
    const leftPublished = left.published ? Date.parse(left.published) : 0
    const rightPublished = right.published ? Date.parse(right.published) : 0
    if (leftPublished !== rightPublished) return rightPublished - leftPublished
    return left.id.localeCompare(right.id)
  })

  const severityCounts = countSeverities(selected)
  const affectedPackages = new Set(selected.map((match) => match.ref)).size
  return {
    groups: grouped,
    severityCounts,
    advisories: grouped.length,
    affectedPackages,
    matches: selected.length,
  }
}

export interface AffectedRangeRow {
  packageLabel: string
  ecosystem: Ecosystem
  ranges: string[]
  versions: string[]
}

function rangeSegments(range: VulnRange): string[] {
  if (range.type === 'GIT') return []
  const segments: string[] = []
  let introduced: string | undefined
  for (const event of range.events) {
    if (event.introduced !== undefined) {
      introduced = event.introduced
    } else if (event.fixed !== undefined) {
      segments.push(introduced && introduced !== '0' ? `>= ${introduced}, < ${event.fixed}` : `< ${event.fixed}`)
      introduced = undefined
    } else if (event.last_affected !== undefined) {
      segments.push(
        introduced && introduced !== '0' ? `${introduced} – ${event.last_affected}` : `<= ${event.last_affected}`,
      )
      introduced = undefined
    } else if (event.limit !== undefined) {
      segments.push(`< ${event.limit}`)
      introduced = undefined
    }
  }
  if (introduced !== undefined && introduced !== '0') segments.push(`>= ${introduced}`)
  return segments
}

function describeAffected(affected: VulnAffected): AffectedRangeRow {
  const ranges: string[] = []
  for (const range of affected.ranges ?? []) {
    for (const segment of rangeSegments(range)) if (!ranges.includes(segment)) ranges.push(segment)
  }
  return {
    packageLabel: affected.package.name,
    ecosystem: affected.package.ecosystem,
    ranges,
    versions: [...new Set(affected.versions ?? [])],
  }
}

export function describeVulnAffected(vuln: VulnRecord): AffectedRangeRow[] {
  return vuln.affected.map(describeAffected).filter((row) => row.ranges.length > 0 || row.versions.length > 0)
}

/** Primary advisory identifier shown on badges. */
export function vulnPrimaryId(vuln: VulnRecord): string {
  return vuln.id
}

/** All alternative identifiers except the primary one. */
export function vulnAliases(vuln: VulnRecord): string[] {
  return [...new Set(vuln.aliases)].filter((alias) => alias !== vuln.id)
}

/** Fixed versions across an advisory group, sorted for readability. */
export function groupFixedVersions(group: VulnGroup): string[] {
  return [...new Set(group.fixedVersions)].sort((left, right) => left.localeCompare(right, undefined, { numeric: true }))
}

type GraphCacheEntry = { matchesRef: readonly VulnMatch[]; graph: ComponentGraph }
const graphCache = new WeakMap<BomDocument, GraphCacheEntry>()

/** Memoized component graph: the same document + match array reuses one build. */
export function getComponentGraph(doc: BomDocument, matches: readonly VulnMatch[]): ComponentGraph {
  const cached = graphCache.get(doc)
  if (cached && cached.matchesRef === matches) return cached.graph
  const graph = buildComponentGraph(doc, matches)
  graphCache.set(doc, { matchesRef: matches, graph })
  return graph
}
