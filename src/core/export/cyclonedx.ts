/**
 * CycloneDX 1.5 JSON exporter.
 *
 * https://cyclonedx.org/docs/1.5/json/
 */

import type { BomComponent, BomDocument } from '@/types'
import type { ExportOptions } from '@/types/api'
import { CORE_VERSION, GENERATOR_NAME } from '../constants'
import type { ExportView } from './filter'
import { createExportView } from './filter'
import { cyclonedxHashAlg, hashToHex, uuidV4 } from './utils'

interface CdxHash {
  alg: string
  content: string
}

interface CdxLicense {
  license: {
    id?: string
    name?: string
    url?: string
  }
}

interface CdxExternalReference {
  type: string
  url: string
}

interface CdxComponent {
  type: 'library'
  'bom-ref': string
  group?: string
  name: string
  version?: string
  purl: string
  scope: 'required' | 'optional' | 'excluded'
  hashes?: CdxHash[]
  licenses?: CdxLicense[]
  externalReferences?: CdxExternalReference[]
  description?: string
}

interface CdxDependency {
  ref: string
  dependsOn: string[]
}

interface CdxDocument {
  bomFormat: 'CycloneDX'
  specVersion: '1.5'
  serialNumber: string
  version: 1
  metadata: {
    timestamp: string
    tools: Array<{ vendor: string; name: string; version: string }>
    component: {
      type: 'application'
      'bom-ref': string
      name: string
      version?: string
    }
  }
  components: CdxComponent[]
  dependencies: CdxDependency[]
}

function cyclonedxScope(component: BomComponent): 'required' | 'optional' | 'excluded' {
  if (component.scope === 'optional') return 'optional'
  if (component.scope === 'dev' || component.scope === 'test' || component.scope === 'build') {
    return 'excluded'
  }
  return 'required'
}

function mapHashes(component: BomComponent): CdxHash[] {
  const hashes: CdxHash[] = []
  for (const hash of component.hashes ?? []) {
    const alg = cyclonedxHashAlg(hash.alg)
    if (!alg) continue
    const hex = hashToHex(hash)
    if (!hex) continue
    hashes.push({ alg, content: hex })
  }
  return hashes
}

function mapLicenses(component: BomComponent): CdxLicense[] {
  const licenses: CdxLicense[] = []
  for (const license of component.licenses) {
    const entry: CdxLicense = { license: {} }
    if (license.id) entry.license.id = license.id
    else if (license.name) entry.license.name = license.name
    if (license.url) entry.license.url = license.url
    if (!entry.license.id && !entry.license.name) continue
    licenses.push(entry)
  }
  return licenses
}

function mapExternalReferences(component: BomComponent): CdxExternalReference[] {
  const references: CdxExternalReference[] = []
  if (component.registryUrl) references.push({ type: 'website', url: component.registryUrl })
  if (component.homepage && component.homepage !== component.registryUrl) {
    references.push({ type: 'vcs', url: component.homepage })
  }
  return references
}

/** Build the CycloneDX 1.5 document object (exposed for tests). */
export function buildCycloneDx(view: ExportView): CdxDocument {
  const document = view.document
  const projectRef = 'pigbom-project'
  const components: CdxComponent[] = view.components.map((component) => {
    const mapped: CdxComponent = {
      type: 'library',
      'bom-ref': component.ref,
      name: component.name,
      purl: component.purl,
      scope: cyclonedxScope(component),
    }
    if (component.namespace) mapped.group = component.namespace
    if (component.version) mapped.version = component.version
    const hashes = mapHashes(component)
    if (hashes.length > 0) mapped.hashes = hashes
    const licenses = mapLicenses(component)
    if (licenses.length > 0) mapped.licenses = licenses
    const references = mapExternalReferences(component)
    if (references.length > 0) mapped.externalReferences = references
    if (component.description) mapped.description = component.description
    return mapped
  })

  const childrenByRef = new Map<string, string[]>()
  for (const edge of view.edges) {
    const list = childrenByRef.get(edge.from)
    if (list) {
      if (!list.includes(edge.to)) list.push(edge.to)
    } else {
      childrenByRef.set(edge.from, [edge.to])
    }
  }
  const dependencies: CdxDependency[] = components.map((component) => {
    const ref = component['bom-ref']
    return { ref, dependsOn: childrenByRef.get(ref) ?? [] }
  })
  const roots = document.project.roots.filter((ref) => components.some((component) => component['bom-ref'] === ref))
  dependencies.push({ ref: projectRef, dependsOn: roots })

  const projectComponent: CdxDocument['metadata']['component'] = {
    type: 'application',
    'bom-ref': projectRef,
    name: document.project.name,
  }
  if (document.project.version) projectComponent.version = document.project.version

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${uuidV4()}`,
    version: 1,
    metadata: {
      timestamp: document.generatedAt,
      tools: [{ vendor: GENERATOR_NAME, name: GENERATOR_NAME, version: CORE_VERSION }],
      component: projectComponent,
    },
    components,
    dependencies,
  }
}

export interface CycloneDxOutput {
  content: string
  componentCount: number
}

/** Render CycloneDX 1.5 JSON applying the exporter options. */
export function toCycloneDx(document: BomDocument, options: ExportOptions = {}): CycloneDxOutput {
  const view = createExportView(document, options)
  const cdx = buildCycloneDx(view)
  const pretty = options.pretty !== false
  return {
    content: pretty ? JSON.stringify(cdx, null, 2) : JSON.stringify(cdx),
    componentCount: view.components.length,
  }
}
