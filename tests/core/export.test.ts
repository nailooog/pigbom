import { describe, expect, it } from 'vitest'
import { exportBom, exportFilename, slugifyProjectName, timestampFor } from '@/core/export'
import { buildDocument, makeManifest, makeRawComponent } from './doc-fixtures'

function sampleDocument() {
  return buildDocument(
    [
      makeManifest({
        path: 'package-lock.json',
        ecosystem: 'npm',
        name: 'demo-Project',
        version: '1.2.0',
        components: [
          makeRawComponent({
            type: 'npm',
            name: 'lodash',
            version: '4.17.21',
            direct: true,
            licenses: [{ id: 'MIT' }],
            integrity: 'sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==',
            manifest: 'package-lock.json',
            key: 'node_modules/lodash',
          }),
          makeRawComponent({
            type: 'npm',
            name: 'devtool',
            version: '2.0.0',
            direct: true,
            dev: true,
            manifest: 'package-lock.json',
            key: 'node_modules/devtool',
          }),
          makeRawComponent({
            type: 'pypi',
            name: 'Django',
            version: '4.2.0',
            licenses: [{ id: 'BSD-3-Clause' }],
            manifest: 'requirements.txt',
          }),
        ],
        edges: [{ fromKey: 'node_modules/lodash', toKey: 'node_modules/devtool' }],
      }),
    ],
    { documentId: 'bom_export_test' },
  )
}

describe('export filenames', () => {
  it('builds deterministic timestamped names', () => {
    const date = new Date(2024, 0, 2, 3, 4, 5)
    expect(timestampFor(date)).toBe('20240102-030405')
    expect(exportFilename('demo Project!', 'cyclonedx-json', date)).toBe(
      'pigbom-demo-project-20240102-030405.cdx.json',
    )
    expect(exportFilename('demo', 'spdx-json', date)).toBe('pigbom-demo-20240102-030405.spdx.json')
    expect(exportFilename('demo', 'csv', date)).toBe('pigbom-demo-20240102-030405.csv')
    expect(exportFilename('demo', 'json', date)).toBe('pigbom-demo-20240102-030405.json')
  })

  it('slugifies project names safely', () => {
    expect(slugifyProjectName('ACME Platform')).toBe('acme-platform')
    expect(slugifyProjectName('@scope/name')).toBe('scope-name')
    expect(slugifyProjectName('')).toBe('project')
    expect(slugifyProjectName('---')).toBe('project')
  })
})

describe('cyclonedx-json exporter', () => {
  it('produces a valid CycloneDX 1.5 document', () => {
    const document = sampleDocument()
    const result = exportBom(document, 'cyclonedx-json')
    expect(result.format).toBe('cyclonedx-json')
    expect(result.mime).toBe('application/json')
    expect(result.filename).toMatch(/^pigbom-demo-project-\d{8}-\d{6}\.cdx\.json$/)
    expect(result.componentCount).toBe(3)

    const cdx = JSON.parse(result.content) as Record<string, unknown>
    expect(cdx.bomFormat).toBe('CycloneDX')
    expect(cdx.specVersion).toBe('1.5')
    expect(cdx.serialNumber).toMatch(/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/)
    expect(cdx.version).toBe(1)
    const metadata = cdx.metadata as Record<string, unknown>
    expect((metadata.timestamp as string)).toBe(document.generatedAt)
    expect(((metadata.tools as Array<Record<string, unknown>>)[0] ?? {}).name).toBe('Pig BOM')
    expect((metadata.component as Record<string, unknown>).name).toBe('demo-Project')

    const components = cdx.components as Array<Record<string, unknown>>
    expect(components.length).toBe(3)
    const lodash = components.find((component) => component.name === 'lodash')
    expect(lodash?.purl).toBe('pkg:npm/lodash@4.17.21')
    expect(lodash?.['bom-ref']).toBe('pkg:npm/lodash@4.17.21')
    expect(lodash?.scope).toBe('required')
    expect(lodash?.licenses).toEqual([{ license: { id: 'MIT' } }])
    const hashes = lodash?.hashes as Array<{ alg: string; content: string }>
    expect(hashes[0]?.alg).toBe('SHA-512')
    expect(hashes[0]?.content).toMatch(/^[0-9a-f]{128}$/)

    const devtool = components.find((component) => component.name === 'devtool')
    expect(devtool?.scope).toBe('excluded')

    const dependencies = cdx.dependencies as Array<{ ref: string; dependsOn: string[] }>
    const projectDependency = dependencies.find((entry) => entry.ref === 'pigbom-project')
    expect(projectDependency?.dependsOn).toContain('pkg:npm/lodash@4.17.21')
    expect(dependencies.find((entry) => entry.ref === 'pkg:npm/lodash@4.17.21')?.dependsOn).toContain(
      'pkg:npm/devtool@2.0.0',
    )
  })

  it('supports compact output and dev filtering', () => {
    const document = sampleDocument()
    const result = exportBom(document, 'cyclonedx-json', { pretty: false, includeDev: false })
    expect(result.content.includes('\n')).toBe(false)
    expect(result.componentCount).toBe(2)
    const cdx = JSON.parse(result.content) as { components: Array<{ name: string }> }
    expect(cdx.components.map((component) => component.name)).not.toContain('devtool')
  })
})

describe('spdx-json exporter', () => {
  it('produces a valid SPDX 2.3 document', () => {
    const document = sampleDocument()
    const result = exportBom(document, 'spdx-json')
    expect(result.filename).toMatch(/\.spdx\.json$/)
    const spdx = JSON.parse(result.content) as Record<string, unknown>
    expect(spdx.spdxVersion).toBe('SPDX-2.3')
    expect(spdx.dataLicense).toBe('CC0-1.0')
    expect(spdx.SPDXID).toBe('SPDXRef-DOCUMENT')
    expect(spdx.documentNamespace).toMatch(/^https:\/\/pigbom\.dev\/spdx\//)
    const creationInfo = spdx.creationInfo as Record<string, unknown>
    expect(creationInfo.created).toBe(document.generatedAt)
    expect((creationInfo.creators as string[])[0]).toContain('Pig BOM')
    const packages = spdx.packages as Array<Record<string, unknown>>
    expect(packages.length).toBe(4) // project package + 3 components
    const ids = packages.map((pkg) => pkg.SPDXID as string)
    expect(new Set(ids).size).toBe(ids.length)
    expect(ids[0]).toBe('SPDXRef-Project')
    expect((spdx.documentDescribes as string[])[0]).toBe('SPDXRef-Project')

    const lodash = packages.find((pkg) => pkg.name === 'lodash')
    expect(lodash?.versionInfo).toBe('4.17.21')
    expect(lodash?.downloadLocation).toBe('NOASSERTION')
    expect(lodash?.licenseConcluded).toBe('MIT')
    const externalRefs = lodash?.externalRefs as Array<Record<string, string>>
    expect(externalRefs[0]?.referenceCategory).toBe('PACKAGE-MANAGER')
    expect(externalRefs[0]?.referenceType).toBe('purl')
    expect(externalRefs[0]?.referenceLocator).toBe('pkg:npm/lodash@4.17.21')

    const relationships = spdx.relationships as Array<Record<string, string>>
    expect(
      relationships.some(
        (relationship) =>
          relationship.spdxElementId === 'SPDXRef-Project' &&
          relationship.relationshipType === 'DEPENDS_ON' &&
          relationship.relatedSpdxElement === (lodash?.SPDXID as string),
      ),
    ).toBe(true)
  })
})

describe('csv exporter', () => {
  it('writes RFC 4180 rows with escaping', () => {
    const document = buildDocument([
      makeManifest({
        path: 'package.json',
        ecosystem: 'npm',
        components: [
          makeRawComponent({
            type: 'npm',
            name: 'weird,name',
            version: '1.0.0',
            namespace: '@scope',
            licenses: [{ name: 'Custom "Quoted"' }],
            direct: true,
            dev: true,
            manifest: 'package.json',
          }),
        ],
      }),
    ])
    const result = exportBom(document, 'csv')
    expect(result.filename).toMatch(/\.csv$/)
    expect(result.mime).toContain('text/csv')
    const lines = result.content.trimEnd().split('\r\n')
    expect(lines[0]).toBe('name,version,ecosystem,namespace,scope,direct,dev,licenses,purl,manifest,source_file')
    expect(lines[1]).toBe(
      '"weird,name",1.0.0,npm,@scope,dev,true,true,"Custom ""Quoted""",pkg:npm/%40scope/weird%2Cname@1.0.0,package.json,',
    )
    expect(result.componentCount).toBe(1)
  })
})

describe('csv injection hardening', () => {
  it('neutralises formula-leading cells while leaving npm scopes intact', () => {
    const document = buildDocument([
      makeManifest({
        path: 'package-lock.json',
        ecosystem: 'npm',
        components: [
          makeRawComponent({
            type: 'npm',
            name: '=cmd',
            version: '-1.2.3',
            direct: true,
            manifest: 'package-lock.json',
          }),
          makeRawComponent({
            type: 'npm',
            name: '@scope/ok',
            version: '1.0.0',
            direct: true,
            manifest: 'package-lock.json',
          }),
        ],
      }),
    ])
    const result = exportBom(document, 'csv')
    const lines = result.content.trimEnd().split('\r\n').slice(1)
    expect(lines.some((line) => line.startsWith("'=cmd,'-1.2.3,"))).toBe(true)
    expect(lines.some((line) => line.startsWith('@scope/ok,1.0.0,'))).toBe(true)
  })
})

describe('native json exporter', () => {
  it('round-trips the native BomDocument with filters applied', () => {
    const document = sampleDocument()
    const result = exportBom(document, 'json', { projectName: 'renamed-project', includeDev: false })
    expect(result.filename).toMatch(/^pigbom-renamed-project-\d{8}-\d{6}\.json$/)
    const roundTripped = JSON.parse(result.content) as typeof document
    expect(roundTripped.project.name).toBe('renamed-project')
    expect(roundTripped.components.map((component) => component.name)).not.toContain('devtool')
    expect(roundTripped.stats.components).toBe(roundTripped.components.length)
    expect(result.componentCount).toBe(2)
    const compact = exportBom(document, 'json', { pretty: false })
    expect(compact.content.includes('\n')).toBe(false)
  })

  it('rejects unknown formats at runtime', () => {
    expect(() => exportBom(sampleDocument(), 'xml' as never)).toThrow(/unsupported export format/)
  })
})
