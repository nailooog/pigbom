import { describe, expect, it } from 'vitest'
import { buildDocument, makeManifest, makeRawComponent } from './doc-fixtures'

describe('reconciliation and dedupe', () => {
  it('merges an unresolved declaration into the resolved lockfile version', () => {
    const document = buildDocument([
      makeManifest({
        path: 'package.json',
        ecosystem: 'npm',
        name: 'app',
        version: '1.0.0',
        components: [
          makeRawComponent({
            type: 'npm',
            name: 'lodash',
            version: '',
            raw: '^4.17.0',
            direct: true,
            dev: false,
            manifest: 'package.json',
          }),
          makeRawComponent({
            type: 'npm',
            name: 'chalk',
            version: '',
            raw: '^5.0.0',
            direct: true,
            dev: true,
            manifest: 'package.json',
          }),
        ],
      }),
      makeManifest({
        path: 'package-lock.json',
        ecosystem: 'npm',
        name: 'app',
        components: [
          makeRawComponent({
            type: 'npm',
            name: 'lodash',
            version: '4.17.21',
            dev: true,
            devKnown: false,
            integrity: 'sha512-AAAA',
            manifest: 'package-lock.json',
            key: 'node_modules/lodash',
          }),
          makeRawComponent({
            type: 'npm',
            name: 'chalk',
            version: '5.3.0',
            dev: true,
            devKnown: false,
            manifest: 'package-lock.json',
            key: 'node_modules/chalk',
          }),
        ],
      }),
    ])
    expect(document.components.length).toBe(2)
    const lodash = document.components.find((component) => component.name === 'lodash')
    expect(lodash?.version).toBe('4.17.21')
    expect(lodash?.direct).toBe(true)
    // package.json says production; the lockfile knows nothing about dev, so the
    // known declaration wins.
    expect(lodash?.dev).toBe(false)
    const chalk = document.components.find((component) => component.name === 'chalk')
    expect(chalk?.direct).toBe(true)
    expect(chalk?.dev).toBe(true)
    expect(chalk?.ref).toBe('pkg:npm/chalk@5.3.0')
  })

  it('unions licenses, hashes and flags and keeps the first source by path', () => {
    const document = buildDocument([
      makeManifest({
        path: 'a/package-lock.json',
        ecosystem: 'npm',
        components: [
          makeRawComponent({
            type: 'npm',
            name: 'x',
            version: '1.0.0',
            licenses: [{ id: 'MIT' }],
            hashes: [{ alg: 'sha256', content: 'aa' }],
            dev: false,
            optional: true,
            manifest: 'a/package-lock.json',
          }),
        ],
      }),
      makeManifest({
        path: 'b/package-lock.json',
        ecosystem: 'npm',
        components: [
          makeRawComponent({
            type: 'npm',
            name: 'x',
            version: '1.0.0',
            licenses: [{ id: 'Apache-2.0' }],
            hashes: [{ alg: 'sha1', content: 'bb' }],
            direct: true,
            dev: true,
            manifest: 'b/package-lock.json',
          }),
        ],
      }),
    ])
    const component = document.components[0] as NonNullable<(typeof document.components)[number]>
    expect(component.source.manifest).toBe('a/package-lock.json')
    expect(component.licenses.map((license) => license.id)).toEqual(['MIT', 'Apache-2.0'])
    expect(component.hashes?.map((hash) => hash.alg)).toEqual(['sha256', 'sha1'])
    expect(component.direct).toBe(true)
    // One source says production; the dev vote is not unanimous.
    expect(component.dev).toBe(false)
  })

  it('keeps multiple resolved versions of the same package and matches declarations by range', () => {
    const document = buildDocument([
      makeManifest({
        path: 'apps/one/package.json',
        ecosystem: 'npm',
        components: [
          makeRawComponent({
            type: 'npm',
            name: 'semver',
            version: '',
            raw: '^6.0.0',
            direct: true,
            manifest: 'apps/one/package.json',
          }),
        ],
      }),
      makeManifest({
        path: 'package-lock.json',
        ecosystem: 'npm',
        components: [
          makeRawComponent({
            type: 'npm',
            name: 'semver',
            version: '6.3.1',
            devKnown: false,
            manifest: 'package-lock.json',
            key: 'node_modules/semver',
          }),
          makeRawComponent({
            type: 'npm',
            name: 'semver',
            version: '7.5.4',
            devKnown: false,
            manifest: 'package-lock.json',
            key: 'node_modules/other/node_modules/semver',
          }),
        ],
      }),
    ])
    expect(document.components.length).toBe(2)
    const six = document.components.find((component) => component.version === '6.3.1')
    const seven = document.components.find((component) => component.version === '7.5.4')
    expect(six?.direct).toBe(true)
    expect(seven?.direct).toBe(false)
    expect(six?.ref).toBe('pkg:npm/semver@6.3.1')
  })

  it('creates deterministic synthetic refs for unresolved components', () => {
    const manifests = [
      makeManifest({
        path: 'requirements.txt',
        ecosystem: 'pypi',
        components: [
          makeRawComponent({ type: 'pypi', name: 'Flask', version: '', raw: '>=2.0', direct: true, manifest: 'requirements.txt' }),
        ],
      }),
    ]
    const first = buildDocument(manifests)
    const second = buildDocument(manifests)
    expect(first.components[0]?.ref).toMatch(/^urn:pigbom:unresolved:pypi:[0-9a-f]{8}$/)
    expect(first.components[0]?.ref).toBe(second.components[0]?.ref)
    expect(first.components[0]?.purl).toBe('pkg:pypi/flask')
    expect(first.components[0]?.version).toBe('')
    expect(first.stats.unresolved).toBe(1)
  })
})

describe('graph rebuilding', () => {
  it('maps parser-local keys to deduped refs and sorts edges', () => {
    const document = buildDocument([
      makeManifest({
        path: 'package-lock.json',
        ecosystem: 'npm',
        components: [
          makeRawComponent({
            type: 'npm',
            name: 'a',
            version: '1.0.0',
            direct: true,
            manifest: 'package-lock.json',
            key: 'node_modules/a',
            depKeys: ['node_modules/b'],
          }),
          makeRawComponent({
            type: 'npm',
            name: 'b',
            version: '2.0.0',
            manifest: 'package-lock.json',
            key: 'node_modules/b',
          }),
        ],
        edges: [{ fromKey: 'node_modules/a', toKey: 'node_modules/b' }],
      }),
      makeManifest({
        path: 'apps/web/package-lock.json',
        ecosystem: 'npm',
        components: [
          makeRawComponent({
            type: 'npm',
            name: 'a',
            version: '1.0.0',
            manifest: 'apps/web/package-lock.json',
            key: 'web:a',
          }),
          makeRawComponent({
            type: 'npm',
            name: 'b',
            version: '2.0.0',
            manifest: 'apps/web/package-lock.json',
            key: 'web:b',
          }),
        ],
        edges: [{ fromKey: 'web:a', toKey: 'web:b' }],
      }),
    ])
    expect(document.components.length).toBe(2)
    expect(document.edges).toEqual([
      { from: 'pkg:npm/a@1.0.0', to: 'pkg:npm/b@2.0.0' },
    ])
    const a = document.components.find((component) => component.name === 'a')
    expect(a?.dependencies).toEqual(['pkg:npm/b@2.0.0'])
  })
})

describe('project metadata', () => {
  it('excludes internal workspace packages and computes roots', () => {
    const document = buildDocument(
      [
        makeManifest({
          path: 'package-lock.json',
          ecosystem: 'npm',
          name: 'acme-platform',
          version: '2.0.0',
          monorepoTools: ['npm-workspaces'],
          components: [
            makeRawComponent({ type: 'npm', name: 'express', version: '4.18.0', direct: true, manifest: 'package-lock.json' }),
            makeRawComponent({ type: 'npm', name: 'ui', namespace: '@acme', version: '2.0.0', manifest: 'package-lock.json' }),
          ],
        }),
        makeManifest({
          path: 'packages/ui/package.json',
          ecosystem: 'npm',
          name: '@acme/ui',
          version: '2.0.0',
          components: [],
        }),
      ],
      { markers: ['pnpm-workspace'] },
    )
    expect(document.components.map((component) => component.name)).toEqual(['express'])
    expect(document.project.name).toBe('acme-platform')
    expect(document.project.roots).toEqual(['pkg:npm/express@4.18.0'])
    expect(document.project.monorepo).toEqual(['npm-workspaces', 'pnpm-workspace'])
  })

  it('infers roots per ecosystem when direct data is missing', () => {
    const document = buildDocument([
      makeManifest({
        path: 'composer.lock',
        ecosystem: 'composer',
        components: [
          makeRawComponent({ type: 'composer', namespace: 'guzzlehttp', name: 'guzzle', version: '7.4.0', manifest: 'composer.lock', key: 'guzzlehttp/guzzle' }),
          makeRawComponent({ type: 'composer', namespace: 'guzzlehttp', name: 'promises', version: '1.5.0', manifest: 'composer.lock', key: 'guzzlehttp/promises' }),
        ],
        edges: [{ fromKey: 'guzzlehttp/guzzle', toKey: 'guzzlehttp/promises' }],
      }),
    ])
    expect(document.project.roots).toEqual(['pkg:composer/guzzlehttp/guzzle@7.4.0'])
  })

  it('derives the project name from the source when no manifest name exists', () => {
    const document = buildDocument([], {
      source: { kind: 'archive', name: 'acme-project-main.zip', fileCount: 1, totalSize: 10 },
    })
    expect(document.project.name).toBe('acme-project')
  })
})

describe('limits, stats and determinism', () => {
  it('filters dev components when includeDev is false', () => {
    const manifests = [
      makeManifest({
        path: 'package.json',
        ecosystem: 'npm',
        components: [
          makeRawComponent({ type: 'npm', name: 'prod', version: '1.0.0', direct: true, dev: false }),
          makeRawComponent({ type: 'npm', name: 'devtool', version: '2.0.0', direct: true, dev: true }),
        ],
      }),
    ]
    const document = buildDocument(manifests, { includeDev: false })
    expect(document.components.map((component) => component.name)).toEqual(['prod'])
    expect(document.stats.dev).toBe(0)
    expect(document.stats.direct).toBe(1)
    expect(document.warnings.some((warning) => warning.includes('development-only'))).toBe(true)
  })

  it('truncates component lists above maxComponents with a warning', () => {
    const components = Array.from({ length: 10 }, (_, index) =>
      makeRawComponent({ type: 'npm', name: `pkg-${index}`, version: '1.0.0', manifest: 'package-lock.json' }),
    )
    const document = buildDocument([makeManifest({ path: 'package-lock.json', ecosystem: 'npm', components })], {
      maxComponents: 4,
    })
    expect(document.components.length).toBe(4)
    expect(document.stats.components).toBe(4)
    expect(document.warnings.some((warning) => warning.includes('component limit'))).toBe(true)
  })

  it('produces identical output for the same input in a different manifest order', () => {
    const manifests = [
      makeManifest({
        path: 'b/package.json',
        ecosystem: 'npm',
        components: [makeRawComponent({ type: 'npm', name: 'z', version: '', raw: '^1.0.0', direct: true, manifest: 'b/package.json' })],
      }),
      makeManifest({
        path: 'a/package-lock.json',
        ecosystem: 'npm',
        components: [
          makeRawComponent({ type: 'npm', name: 'z', version: '1.1.0', devKnown: false, manifest: 'a/package-lock.json', key: 'node_modules/z' }),
          makeRawComponent({ type: 'npm', name: 'y', version: '2.0.0', devKnown: false, manifest: 'a/package-lock.json', key: 'node_modules/y' }),
        ],
      }),
    ]
    const first = buildDocument(manifests)
    const second = buildDocument([...manifests].reverse())
    expect(first.components).toEqual(second.components)
    expect(first.edges).toEqual(second.edges)
    expect(first.stats).toEqual(second.stats)
    expect(first.manifests).toEqual(second.manifests)
  })

  it('aggregates installed-tree manifests and computes stats', () => {
    const installed = [
      makeManifest({
        path: 'node_modules/a/package.json',
        ecosystem: 'npm',
        components: [makeRawComponent({ type: 'npm', name: 'a', version: '1.0.0', scope: 'unknown', installed: true })],
        installedTree: true,
      }),
      makeManifest({
        path: 'node_modules/b/package.json',
        ecosystem: 'npm',
        components: [makeRawComponent({ type: 'npm', name: 'b', version: '2.0.0', scope: 'unknown', installed: true })],
        installedTree: true,
      }),
    ]
    const document = buildDocument(installed)
    expect(document.manifests.length).toBe(1)
    expect(document.manifests[0]?.format).toBe('installed-tree')
    expect(document.manifests[0]?.path).toBe('node_modules/**')
    expect(document.manifests[0]?.declared).toBe(2)
    expect(document.components.every((component) => component.installed === true)).toBe(true)
    expect(document.stats.ecosystems.npm).toBe(2)
  })
})
