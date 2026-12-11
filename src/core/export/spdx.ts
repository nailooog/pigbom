/**
 * SPDX 2.3 JSON exporter.
 *
 * https://spdx.github.io/spdx-spec/v2.3/
 */

import type { BomComponent, BomDocument, BomHash } from '@/types'
import type { ExportOptions } from '@/types/api'
import { CORE_VERSION, GENERATOR_NAME } from '../constants'
import { fullPackageName } from '../purl'
import { createExportView } from './filter'
import { hashToHex, spdxChecksumAlg, spdxIdFor, spdxLicenseExpression, uuidV4 } from './utils'

interface SpdxChecksum {
  algorithm: string
  checksumValue: string
}

interface SpdxExternalRef {
  referenceCategory: 'PACKAGE-MANAGER' | 'SECURITY' | 'OTHER'
  referenceType: string
  referenceLocator: string
}

interface SpdxPackage {
  SPDXID: string
  name: string
  versionInfo?: string
  downloadLocation: string
  filesAnalyzed: boolean
  licenseConcluded: string
  licenseDeclared: string
  copyrightText: string
  checksums?: SpdxChecksum[]
  externalRefs?: SpdxExternalRef[]
  supplier?: string
  primaryPackagePurpose?: string
}

interface SpdxRelationship {
  spdxElementId: string
  relationshipType: string
  relatedSpdxElement: string
}

interface SpdxDocument {
  spdxVersion: 'SPDX-2.3'
  dataLicense: 'CC0-1.0'
  SPDXID: 'SPDXRef-DOCUMENT'
  name: string
  documentNamespace: string
  creationInfo: {
    created: string
    creators: string[]
  }
  documentDescribes: string[]
  packages: SpdxPackage[]
  relationships: SpdxRelationship[]
}

function spdxChecksums(component: BomComponent): SpdxChecksum[] {
  const checksums: SpdxChecksum[] = []
  for (const hash of component.hashes ?? []) {
    const algorithm = spdxChecksumAlg(hash.alg)
    if (!algorithm) continue
    const value = hashToHex(hash as BomHash)
    if (!value) continue
    checksums.push({ algorithm, checksumValue: value })
  }
  return checksums
}

/** Build the SPDX 2.3 document object (exposed for tests). */
export function buildSpdx(document: BomDocument, options: ExportOptions = {}): SpdxDocument & {
  componentCount: number
} {
  const view = createExportView(document, options)
  const usedIds = new Set<string>()
  const projectId = 'SPDXRef-Project'
  usedIds.add(projectId)

  const projectPackage: SpdxPackage = {
    SPDXID: projectId,
    name: view.document.project.name,
    downloadLocation: 'NOASSERTION',
    filesAnalyzed: false,
    licenseConcluded: 'NOASSERTION',
    licenseDeclared: 'NOASSERTION',
    copyrightText: 'NOASSERTION',
    primaryPackagePurpose: 'APPLICATION',
  }
  if (view.document.project.version) projectPackage.versionInfo = view.document.project.version

  const idByRef = new Map<string, string>()
  const packages: SpdxPackage[] = [projectPackage]
  for (const component of view.components) {
    const spdxId = spdxIdFor(component.ref, usedIds)
    idByRef.set(component.ref, spdxId)
    const license = spdxLicenseExpression(component.licenses)
    const pkg: SpdxPackage = {
      SPDXID: spdxId,
      name: fullPackageName(component.type, component.namespace, component.name),
      downloadLocation: 'NOASSERTION',
      filesAnalyzed: false,
      licenseConcluded: license,
      licenseDeclared: license,
      copyrightText: 'NOASSERTION',
      externalRefs: [
        {
          referenceCategory: 'PACKAGE-MANAGER',
          referenceType: 'purl',
          referenceLocator: component.purl,
        },
      ],
    }
    if (component.version) pkg.versionInfo = component.version
    const checksums = spdxChecksums(component)
    if (checksums.length > 0) pkg.checksums = checksums
    packages.push(pkg)
  }

  const relationships: SpdxRelationship[] = []
  const roots = view.document.project.roots
    .map((ref) => idByRef.get(ref))
    .filter((id): id is string => id !== undefined)
  for (const rootId of roots) {
    relationships.push({
      spdxElementId: projectId,
      relationshipType: 'DEPENDS_ON',
      relatedSpdxElement: rootId,
    })
  }
  for (const edge of view.edges) {
    const from = idByRef.get(edge.from)
    const to = idByRef.get(edge.to)
    if (!from || !to) continue
    relationships.push({ spdxElementId: from, relationshipType: 'DEPENDS_ON', relatedSpdxElement: to })
  }

  const namespaceHost = 'https://pigbom.dev/spdx/'
  return {
    spdxVersion: 'SPDX-2.3',
    dataLicense: 'CC0-1.0',
    SPDXID: 'SPDXRef-DOCUMENT',
    name: view.document.project.name,
    documentNamespace: `${namespaceHost}${encodeURIComponent(view.document.project.name)}-${uuidV4()}`,
    creationInfo: {
      created: view.document.generatedAt,
      creators: [`Tool: ${GENERATOR_NAME}-${CORE_VERSION}`],
    },
    documentDescribes: [projectId],
    packages,
    relationships,
    componentCount: view.components.length,
  }
}

export interface SpdxOutput {
  content: string
  componentCount: number
}

/** Render SPDX 2.3 JSON applying the exporter options. */
export function toSpdxJson(document: BomDocument, options: ExportOptions = {}): SpdxOutput {
  const spdx = buildSpdx(document, options)
  const { componentCount, ...payload } = spdx
  const pretty = options.pretty !== false
  return {
    content: pretty ? JSON.stringify(payload, null, 2) : JSON.stringify(payload),
    componentCount,
  }
}
