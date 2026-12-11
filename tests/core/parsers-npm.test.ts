import { describe, expect, it } from 'vitest'
import { parseInstalledNpmPackage, parseNpmPackageJson, parseNpmPackageLock } from '@/core/parsers/npm'
import { parsePnpmLock } from '@/core/parsers/pnpm'
import { parseYarnLock } from '@/core/parsers/yarn'

function component(manifest: ReturnType<typeof parseNpmPackageJson>, name: string) {
  return manifest.components.find((candidate) => candidate.name === name)
}

describe('package.json parser', () => {
  const fixture = JSON.stringify({
    name: 'demo-app',
    version: '1.2.3',
    workspaces: ['packages/*'],
    dependencies: {
      lodash: '^4.17.21',
      exact: '2.0.0',
      aliased: 'npm:real-pkg@^1.2.3',
      local: 'file:../local',
      workspaceDep: 'workspace:*',
      '@scope/pkg': '^3.0.0',
    },
    devDependencies: {
      typescript: '^5.0.0',
      lodash: '^4.17.21',
    },
    optionalDependencies: { fsevents: '^2.3.0' },
    peerDependencies: { react: '>=18' },
  })

  it('parses all dependency sections with correct flags', () => {
    const manifest = parseNpmPackageJson('package.json', fixture)
    expect(manifest.name).toBe('demo-app')
    expect(manifest.version).toBe('1.2.3')
    expect(manifest.monorepoTools).toEqual(['npm-workspaces'])
    expect(manifest.components.length).toBe(7)

    const lodash = component(manifest, 'lodash')
    expect(lodash).toBeDefined()
    expect(lodash?.dev).toBe(false)
    expect(lodash?.direct).toBe(true)
    expect(lodash?.version).toBe('')

    expect(component(manifest, 'exact')?.version).toBe('2.0.0')
    expect(component(manifest, 'typescript')?.dev).toBe(true)
    expect(component(manifest, 'fsevents')?.optional).toBe(true)
    expect(component(manifest, 'react')?.scope).toBe('peer')

    const aliased = component(manifest, 'real-pkg')
    expect(aliased?.extra?.alias).toBe('aliased')
    expect(component(manifest, 'local')).toBeUndefined()
    expect(component(manifest, 'workspaceDep')).toBeUndefined()

    const scoped = component(manifest, 'pkg')
    expect(scoped?.namespace).toBe('@scope')
    expect(scoped?.registryUrl).toContain('npmjs.com')
  })

  it('throws on invalid JSON', () => {
    expect(() => parseNpmPackageJson('package.json', '{oops')).toThrow()
  })
})

describe('package-lock.json v3 parser', () => {
  const lock = JSON.stringify({
    name: 'root-app',
    version: '1.0.0',
    lockfileVersion: 3,
    packages: {
      '': {
        name: 'root-app',
        version: '1.0.0',
        workspaces: ['packages/*'],
        dependencies: { a: '^1.0.0' },
        devDependencies: { d: '^2.0.0' },
        optionalDependencies: { o: '^3.0.0' },
      },
      'node_modules/a': {
        version: '1.2.0',
        resolved: 'https://registry.npmjs.org/a/-/a-1.2.0.tgz',
        integrity: 'sha512-AAAA',
        license: 'MIT',
        dependencies: { b: '^2.0.0', c: '^1.0.0' },
      },
      'node_modules/a/node_modules/b': {
        version: '2.1.0',
        dependencies: { c: '^1.0.0' },
      },
      'node_modules/c': { version: '1.0.0' },
      'node_modules/d': { version: '2.5.0', dev: true },
      'node_modules/o': { version: '3.1.0', optional: true },
      'node_modules/link': { link: true, resolved: 'packages/link' },
      'packages/link': { name: '@demo/link', version: '0.0.1', dependencies: { c: '^1.0.0' } },
    },
  })

  it('parses the full graph, direct flags and skip workspace links', () => {
    const manifest = parseNpmPackageLock('package-lock.json', lock)
    expect(manifest.components.length).toBe(5)
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(byName.get('a')?.version).toBe('1.2.0')
    expect(byName.get('a')?.direct).toBe(true)
    expect(byName.get('a')?.dev).toBe(false)
    expect(byName.get('a')?.integrity).toBe('sha512-AAAA')
    expect(byName.get('a')?.licenses).toEqual([{ id: 'MIT' }])
    expect(byName.get('a')?.depKeys).toHaveLength(2)
    expect(byName.get('b')?.direct).toBe(false)
    expect(byName.get('d')?.dev).toBe(true)
    expect(byName.get('o')?.optional).toBe(true)
    expect(byName.get('link')).toBeUndefined()
    expect(byName.get('@demo/link')).toBeUndefined()
    expect(manifest.monorepoTools).toEqual(['npm-workspaces'])

    const aToB = manifest.edges?.find((edge) => edge.fromKey === 'node_modules/a' && edge.toKey === 'node_modules/a/node_modules/b')
    expect(aToB).toBeDefined()
    const aToC = manifest.edges?.find((edge) => edge.fromKey === 'node_modules/a' && edge.toKey === 'node_modules/c')
    expect(aToC).toBeDefined()
  })
})

describe('package-lock.json v1 parser', () => {
  const v1 = JSON.stringify({
    name: 'legacy',
    version: '1.0.0',
    lockfileVersion: 1,
    dependencies: {
      a: {
        version: '1.2.0',
        requires: { b: '^2.0.0' },
        dependencies: {
          b: { version: '2.1.0', requires: { c: '^1.0.0' } },
        },
      },
      b: { version: '2.0.0' },
      c: { version: '1.0.0' },
      devthing: { version: '3.0.0', dev: true },
    },
  })

  it('resolves requires against nested and hoisted entries', () => {
    const manifest = parseNpmPackageLock('package-lock.json', v1)
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(byName.size).toBe(4)
    expect(byName.get('a')?.version).toBe('1.2.0')
    expect(byName.get('devthing')?.dev).toBe(true)
    // a -> b resolves through its own nested tree (2.1.0), not the hoisted 2.0.0.
    const aToNested = manifest.edges?.find(
      (edge) => edge.fromKey === 'node_modules/a' && edge.toKey === 'node_modules/a/node_modules/b',
    )
    expect(aToNested).toBeDefined()
    // nested b -> c resolves to the hoisted top-level c entry.
    const bToC = manifest.edges?.find(
      (edge) => edge.fromKey === 'node_modules/a/node_modules/b' && edge.toKey === 'node_modules/c',
    )
    expect(bToC).toBeDefined()
  })
})

describe('npm-shrinkwrap and installed packages', () => {
  it('parses shrinkwrap files like package-lock files', () => {
    const shrinkwrap = JSON.stringify({
      lockfileVersion: 3,
      packages: { '': { dependencies: { x: '1.0.0' } }, 'node_modules/x': { version: '1.0.0' } },
    })
    const manifest = parseNpmPackageLock('npm-shrinkwrap.json', shrinkwrap)
    expect(manifest.format).toBe('npm-shrinkwrap.json')
    expect(manifest.components[0]?.direct).toBe(true)
  })

  it('parses an installed node_modules package.json', () => {
    const manifest = parseInstalledNpmPackage(
      'node_modules/@scope/dep/package.json',
      JSON.stringify({ name: '@scope/dep', version: '2.3.4', license: 'ISC', description: 'x' }),
    )
    expect(manifest.installedTree).toBe(true)
    const dep = manifest.components[0]
    expect(dep?.name).toBe('dep')
    expect(dep?.namespace).toBe('@scope')
    expect(dep?.installed).toBe(true)
    expect(dep?.direct).toBe(false)
    expect(dep?.scope).toBe('unknown')
  })
})

describe('yarn.lock parsers', () => {
  const v1 = `# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1

"a@^1.0.0", "a@^1.1.0":
  version "1.2.0"
  resolved "https://registry.yarnpkg.com/a/-/a-1.2.0.tgz#abc"
  integrity sha512-AAAA
  dependencies:
    b "^2.0.0"
    "@scope/c" "~1.0.0"

b@^2.0.0:
  version "2.1.0"

"@scope/c@~1.0.0":
  version "1.0.5"
  integrity sha512-BBBB

local@file:../local:
  version "0.0.1"
`

  it('parses v1 entries, resolves dependency ranges and ignores local protocols', () => {
    const manifest = parseYarnLock('yarn.lock', v1)
    expect(manifest.components.length).toBe(3)
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(byName.get('a')?.version).toBe('1.2.0')
    expect(byName.get('a')?.hashes?.[0]?.alg).toBe('sha512')
    expect(byName.get('c')?.namespace).toBe('@scope')
    expect(byName.get('local')).toBeUndefined()
    const edge = manifest.edges?.find((candidate) => candidate.fromKey === 'a@^1.0.0' && candidate.toKey === 'b@^2.0.0')
    expect(edge).toBeDefined()
    expect(manifest.edges?.some((candidate) => candidate.toKey.includes('@scope/c'))).toBe(true)
  })

  it('parses berry lockfiles', () => {
    const berry = `__metadata:
  version: 8
  cacheKey: 10c0

"a@npm:^1.0.0":
  version: 1.2.0
  resolution: "a@npm:1.2.0"
  dependencies:
    b: "npm:^2.0.0"
  checksum: 10c0/abcdef

"b@npm:^2.0.0":
  version: 2.1.0
  resolution: "b@npm:2.1.0"
`
    const manifest = parseYarnLock('yarn.lock', berry)
    expect(manifest.format).toBe('yarn.lock (berry)')
    expect(manifest.components.length).toBe(2)
    expect(manifest.components.find((entry) => entry.name === 'a')?.version).toBe('1.2.0')
    expect(manifest.edges?.length).toBe(1)
  })
})

describe('pnpm-lock.yaml parser', () => {
  const v9 = `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      a:
        specifier: ^1.0.0
        version: 1.2.0
    devDependencies:
      d:
        specifier: ^2.0.0
        version: 2.1.0(peer@1.0.0)
  apps/web:
    dependencies:
      b:
        specifier: ^3.0.0
        version: 3.0.0

packages:
  a@1.2.0:
    resolution:
      integrity: sha512-AAAA
  b@3.0.0:
    resolution: {}
  c@1.0.0:
    resolution: {}
  d@2.1.0:
    resolution: {}
  peer@1.0.0:
    resolution: {}

snapshots:
  a@1.2.0:
    dependencies:
      c: 1.0.0
  b@3.0.0: {}
  c@1.0.0: {}
  d@2.1.0: {}
  peer@1.0.0: {}
`
  it('parses v9 importers, packages and snapshots with dev propagation', () => {
    const manifest = parsePnpmLock('pnpm-lock.yaml', v9)
    expect(manifest.components.length).toBe(5)
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(byName.get('a')?.direct).toBe(true)
    expect(byName.get('a')?.dev).toBe(false)
    expect(byName.get('b')?.direct).toBe(true)
    expect(byName.get('d')?.dev).toBe(true)
    // c is only reachable from the production package a.
    expect(byName.get('c')?.dev).toBe(false)
    expect(byName.get('a')?.hashes?.[0]?.alg).toBe('sha512')
    expect(manifest.monorepoTools).toEqual(['pnpm-workspace'])
    const edge = manifest.edges?.find((candidate) => candidate.fromKey === 'a@1.2.0' && candidate.toKey === 'c@1.0.0')
    expect(edge).toBeDefined()
  })

  it('parses v6 package keys with a leading slash', () => {
    const v6 = `lockfileVersion: 5.4

specifiers:
  a: ^1.0.0

dependencies:
  a: 1.2.0

devDependencies:
  d: 2.1.0

packages:
  /a/1.2.0:
    resolution: {integrity: sha512-AAAA}
    dependencies:
      c: 1.0.0
    dev: false
  /c/1.0.0:
    resolution: {}
    dev: false
  /d/2.1.0:
    resolution: {}
    dev: true
`
    const manifest = parsePnpmLock('pnpm-lock.yaml', v6)
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(byName.get('a')?.version).toBe('1.2.0')
    expect(byName.get('d')?.dev).toBe(true)
    expect(byName.get('a')?.depKeys).toEqual(['/c/1.0.0'])
  })
})
