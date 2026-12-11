import { describe, expect, it } from 'vitest'
import { parsePackageResolved, parsePackageSwift, parsePodfileLock } from '@/core/parsers/apple'
import { parseCranDescription, parseRenvLock } from '@/core/parsers/cran'
import { parseComposerInstalled, parseComposerJson, parseComposerLock } from '@/core/parsers/composer'
import { parseCondaLock, parseCondaEnvironment } from '@/core/parsers/conda'
import { parseConanfileTxt, parseConanfilePy, parseConanLock } from '@/core/parsers/conan'
import { parseCabalFreeze, parseHackageSpec, parseStackLock } from '@/core/parsers/haskell'
import { parseGemfile, parseGemfileLock } from '@/core/parsers/gem'
import { parseMixExs, parseMixLock } from '@/core/parsers/hex'
import { parseLuarocksLock } from '@/core/parsers/luarocks'
import { parsePubLock, parsePubspec } from '@/core/parsers/pub'
import { parseVcpkgManifest } from '@/core/parsers/vcpkg'

describe('Ruby parsers', () => {
  const lock = `GEM
  remote: https://rubygems.org/
  specs:
    actionpack (6.0.3)
      actionview (= 6.0.3)
      rack (~> 2.0, >= 2.0.8)
    actionview (6.0.3)
    rack (2.2.2)
    rails (6.0.3)
      actionpack (= 6.0.3)

PLATFORMS
  ruby

DEPENDENCIES
  rails (= 6.0.3)
  rack

BUNDLED WITH
   2.1.4
`

  it('parses Gemfile.lock specs, graph and direct dependencies', () => {
    const manifest = parseGemfileLock('Gemfile.lock', lock)
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(byName.get('rails')?.version).toBe('6.0.3')
    expect(byName.get('rails')?.direct).toBe(true)
    expect(byName.get('rack')?.direct).toBe(true)
    expect(byName.get('actionpack')?.direct).toBe(false)
    expect(manifest.edges?.some((edge) => edge.fromKey === 'actionpack' && edge.toKey === 'actionview')).toBe(true)
  })

  it('parses Gemfile declarations with dev groups', () => {
    const manifest = parseGemfile(
      'Gemfile',
      `source 'https://rubygems.org'
gem 'rails', '~> 6.0'
gem 'pg'

group :development, :test do
  gem 'rspec-rails', '~> 5.0'
end
`,
    )
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(byName.get('rails')?.direct).toBe(true)
    expect(byName.get('rspec-rails')?.dev).toBe(true)
    expect(byName.get('pg')?.dev).toBe(false)
  })
})

describe('Composer parsers', () => {
  const lock = JSON.stringify({
    packages: [
      {
        name: 'guzzlehttp/guzzle',
        version: '7.4.0',
        license: ['MIT'],
        description: 'HTTP client',
        homepage: 'https://guzzlephp.org',
        require: { php: '^7.2', 'guzzlehttp/promises': '^1.5' },
        dist: { url: 'https://example.com/guzzle.zip', shasum: '0123456789abcdef0123456789abcdef01234567' },
      },
      { name: 'guzzlehttp/promises', version: '1.5.0', license: ['MIT'], require: {} },
    ],
    'packages-dev': [{ name: 'phpunit/phpunit', version: '9.5.0', license: ['BSD-3-Clause'], require: {} }],
  })

  it('parses composer.lock packages and dev packages', () => {
    const manifest = parseComposerLock('composer.lock', lock)
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(byName.get('guzzle')?.namespace).toBe('guzzlehttp')
    expect(byName.get('guzzle')?.version).toBe('7.4.0')
    expect(byName.get('guzzle')?.licenses?.[0]?.id).toBe('MIT')
    expect(byName.get('guzzle')?.hashes?.[0]?.alg).toBe('sha1')
    expect(byName.get('phpunit')?.dev).toBe(true)
    expect(manifest.edges?.length).toBe(1)
  })

  it('parses composer.json requirements and skips platform packages', () => {
    const manifest = parseComposerJson(
      'composer.json',
      JSON.stringify({
        name: 'acme/app',
        require: { php: '^8.0', 'ext-json': '*', 'guzzlehttp/guzzle': '^7.4' },
        'require-dev': { 'phpunit/phpunit': '^9.5' },
      }),
    )
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(manifest.components.length).toBe(2)
    expect(byName.get('guzzle')?.namespace).toBe('guzzlehttp')
    expect(byName.get('phpunit')?.dev).toBe(true)
  })

  it('parses installed.json fallback', () => {
    const manifest = parseComposerInstalled(
      'vendor/composer/installed.json',
      JSON.stringify({
        packages: [{ name: 'vendor/pkg', version: 'v1.2.3', license: ['MIT'] }],
        'dev-package-names': ['vendor/pkg'],
      }),
    )
    expect(manifest.installedTree).toBe(true)
    expect(manifest.components[0]?.version).toBe('1.2.3')
    expect(manifest.components[0]?.dev).toBe(true)
  })
})

describe('Apple parsers', () => {
  it('parses Podfile.lock pods, subspecs and dependencies', () => {
    const manifest = parsePodfileLock(
      'Podfile.lock',
      `PODS:
  - AFNetworking (4.0.1):
    - AFNetworking/NSURLSession (= 4.0.1)
    - AFNetworking/Serialization (= 4.0.1)
  - AFNetworking/NSURLSession (4.0.1):
    - AFNetworking/Serialization (= 4.0.1)
  - AFNetworking/Serialization (4.0.1)

DEPENDENCIES:
  - AFNetworking (~> 4.0)

SPEC CHECKSUMS:
  AFNetworking: 0123456789abcdef0123456789abcdef01234567
`,
    )
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(manifest.components.length).toBe(1)
    expect(byName.get('AFNetworking')?.version).toBe('4.0.1')
    expect(byName.get('AFNetworking')?.direct).toBe(true)
    expect(byName.get('AFNetworking')?.hashes?.[0]?.alg).toBe('sha1')
  })

  it('parses Package.resolved v2 and derives namespaces from URLs', () => {
    const manifest = parsePackageResolved(
      'Package.resolved',
      JSON.stringify({
        version: 2,
        pins: [
          {
            identity: 'swift-log',
            kind: 'remoteSourceControl',
            location: 'https://github.com/apple/swift-log.git',
            state: { revision: 'abc', version: '1.4.0' },
          },
        ],
      }),
    )
    const pin = manifest.components[0]
    expect(pin?.name).toBe('swift-log')
    expect(pin?.namespace).toBe('github.com/apple')
    expect(pin?.version).toBe('1.4.0')
  })

  it('parses Package.swift direct declarations', () => {
    const manifest = parsePackageSwift(
      'Package.swift',
      `// swift-tools-version:5.7
let package = Package(
  name: "demo",
  dependencies: [
    .package(url: "https://github.com/apple/swift-log.git", from: "1.4.0"),
    .package(url: "https://github.com/apple/swift-nio.git", exact: "2.0.0"),
  ]
)`,
    )
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(byName.get('swift-log')?.direct).toBe(true)
    expect(byName.get('swift-nio')?.version).toBe('2.0.0')
  })
})

describe('Dart and Elixir parsers', () => {
  it('parses pubspec.lock and pubspec.yaml', () => {
    const lock = parsePubLock(
      'pubspec.lock',
      `packages:
  http:
    dependency: "direct main"
    description:
      name: http
      url: "https://pub.dev"
    source: hosted
    version: "0.13.5"
  test:
    dependency: "direct dev"
    description:
      name: test
    source: hosted
    version: "1.24.0"
  meta:
    dependency: transitive
    description:
      name: meta
    source: hosted
    version: "1.8.0"
  local_pkg:
    dependency: transitive
    description:
      name: local_pkg
    source: path
    version: "0.0.1"
`,
    )
    const byName = new Map(lock.components.map((entry) => [entry.name, entry]))
    expect(byName.get('http')?.direct).toBe(true)
    expect(byName.get('test')?.dev).toBe(true)
    expect(byName.get('meta')?.direct).toBe(false)
    expect(byName.get('local_pkg')).toBeUndefined()

    const pubspec = parsePubspec(
      'pubspec.yaml',
      `name: demo
version: 1.0.0
dependencies:
  http: ^0.13.5
  flutter:
    sdk: flutter
dev_dependencies:
  test: any
`,
    )
    expect(pubspec.name).toBe('demo')
    expect(pubspec.components.length).toBe(2)
    expect(pubspec.components.find((entry) => entry.name === 'test')?.dev).toBe(true)
  })

  it('parses mix.lock and mix.exs', () => {
    const lock = parseMixLock(
      'mix.lock',
      `%{
  "phoenix": {:hex, :phoenix, "1.7.0", "abcdef", [:mix], [{:plug, "~> 1.10", [hex: :plug, repo: "hexpm", optional: false]}, {:telemetry, "~> 1.0", [hex: :telemetry, repo: "hexpm", optional: false]}], "hexpm", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
  "plug": {:hex, :plug, "1.14.0", "ghijkl", [:mix], [], "hexpm", "1111111111111111111111111111111111111111111111111111111111111111"},
  "telemetry": {:hex, :telemetry, "1.2.0", "mnopqr", [:rebar3], [], "hexpm", "2222222222222222222222222222222222222222222222222222222222222222"},
}
`,
    )
    const byName = new Map(lock.components.map((entry) => [entry.name, entry]))
    expect(byName.get('phoenix')?.version).toBe('1.7.0')
    expect(byName.get('phoenix')?.depKeys?.sort()).toEqual(['plug', 'telemetry'])
    expect(byName.get('plug')?.hashes?.[0]?.alg).toBe('sha256')

    const exs = parseMixExs(
      'mix.exs',
      `defp deps do
  [
    {:phoenix, "~> 1.7"},
    {:plug, "~> 1.14"},
    {:credo, "~> 1.7", only: :dev}
  ]
end`,
    )
    expect(exs.components.find((entry) => entry.name === 'credo')?.dev).toBe(true)
  })
})

describe('C/C++ parsers', () => {
  it('parses conan.lock v2 requires', () => {
    const manifest = parseConanLock(
      'conan.lock',
      JSON.stringify({
        version: '0.5',
        requires: ['zlib/1.2.13#rev1%123', 'fmt/10.1.0#rev2%456'],
        build_requires: ['cmake/3.27.0#rev3%789'],
      }),
    )
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(byName.get('zlib')?.version).toBe('1.2.13')
    expect(byName.get('zlib')?.direct).toBe(true)
    expect(byName.get('cmake')?.scope).toBe('build')
  })

  it('parses conanfile.txt and conanfile.py', () => {
    const txt = parseConanfileTxt(
      'conanfile.txt',
      `[requires]
zlib/1.2.13
[build_requires]
cmake/3.27.0
[generators]
CMakeDeps
`,
    )
    const byName = new Map(txt.components.map((entry) => [entry.name, entry]))
    expect(byName.get('zlib')?.version).toBe('1.2.13')
    expect(byName.get('cmake')?.scope).toBe('build')

    const py = parseConanfilePy(
      'conanfile.py',
      `class Pkg(ConanFile):
    def requirements(self):
        self.requires("fmt/10.1.0")
        self.tool_requires("cmake/3.27.0")
`,
    )
    expect(py.components.length).toBe(2)
  })

  it('parses vcpkg.json with overrides', () => {
    const manifest = parseVcpkgManifest(
      'vcpkg.json',
      JSON.stringify({
        name: 'demo',
        version: '1.0.0',
        'builtin-baseline': 'abc123',
        dependencies: ['fmt', { name: 'boost', 'version>=': '1.70.0' }, { name: 'zlib' }],
        overrides: [{ name: 'zlib', version: '1.2.13' }],
      }),
    )
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(manifest.name).toBe('demo')
    expect(byName.get('zlib')?.version).toBe('1.2.13')
    expect(byName.get('fmt')?.version).toBe('')
    expect(byName.get('boost')?.version).toBe('1.70.0')
  })
})

describe('R / Haskell / Conda / LuaRocks parsers', () => {
  it('parses renv.lock and DESCRIPTION', () => {
    const lock = parseRenvLock(
      'renv.lock',
      JSON.stringify({
        R: { Version: '4.3.1' },
        Packages: {
          ggplot2: {
            Package: 'ggplot2',
            Version: '3.4.2',
            Requirements: ['cli', 'scales'],
            Hash: '0123456789abcdef0123456789abcdef',
          },
          cli: { Package: 'cli', Version: '3.6.1', Requirements: [] },
          scales: { Package: 'scales', Version: '1.2.1', Requirements: ['cli'] },
        },
      }),
    )
    const byName = new Map(lock.components.map((entry) => [entry.name, entry]))
    expect(byName.get('ggplot2')?.version).toBe('3.4.2')
    expect(byName.get('ggplot2')?.depKeys?.sort()).toEqual(['cli', 'scales'])
    expect(byName.get('ggplot2')?.hashes?.[0]?.alg).toBe('md5')

    const description = parseCranDescription(
      'DESCRIPTION',
      `Package: demo
Version: 0.1.0
Depends: R (>= 4.0), ggplot2
Imports: dplyr (>= 1.1.0)
Suggests: testthat (>= 3.0.0)
`,
    )
    const byDesc = new Map(description.components.map((entry) => [entry.name, entry]))
    expect(description.name).toBe('demo')
    expect(byDesc.get('ggplot2')?.direct).toBe(true)
    expect(byDesc.get('dplyr')?.version).toBe('')
    expect(byDesc.get('testthat')?.optional).toBe(true)
  })

  it('parses stack.yaml.lock and cabal.project.freeze', () => {
    const lock = parseStackLock(
      'stack.yaml.lock',
      `packages:
- completed:
    hackage: aeson-2.1.2.1@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef,1234
  original:
    hackage: aeson-2.1.2.1
snapshots:
- completed:
    sha256: deadbeef
    size: 100
    url: https://example.com/snapshot.tar.gz
`,
    )
    expect(lock.components[0]?.name).toBe('aeson')
    expect(lock.components[0]?.version).toBe('2.1.2.1')
    expect(lock.components[0]?.hashes?.[0]?.alg).toBe('sha256')

    expect(parseHackageSpec('foo-bar-1.2.3')?.name).toBe('foo-bar')
    const freeze = parseCabalFreeze('cabal.project.freeze', 'constraints: aeson ==2.1.2.1,\n             text ==2.0.*\n')
    const byName = new Map(freeze.components.map((entry) => [entry.name, entry]))
    expect(byName.get('aeson')?.version).toBe('2.1.2.1')
    expect(byName.get('text')?.version).toBe('')
  })

  it('parses conda environment.yml and conda-lock.yml', () => {
    const env = parseCondaEnvironment(
      'environment.yml',
      `name: demo-env
channels: [conda-forge]
dependencies:
  - python=3.11
  - numpy>=1.24
  - pip
  - pip:
      - requests==2.31.0
`,
    )
    const byName = new Map(env.components.map((entry) => [entry.name, entry]))
    expect(env.name).toBe('demo-env')
    expect(byName.get('python')?.version).toBe('3.11')
    expect(byName.get('numpy')?.version).toBe('')
    expect(byName.get('requests')?.version).toBe('2.31.0')
    expect(byName.get('requests')?.type).toBe('pypi')

    const lock = parseCondaLock(
      'conda-lock.yml',
      `version: 1
metadata:
  channels: [conda-forge]
  platforms: [linux-64]
package:
  - name: numpy
    version: 1.24.0
    manager: conda
    platform: linux-64
    dependencies: []
  - name: requests
    version: 2.31.0
    manager: pip
    platform: linux-64
    dependencies:
      - name: urllib3
        version: 2.0.7
  - name: urllib3
    version: 2.0.7
    manager: pip
    platform: linux-64
    dependencies: []
`,
    )
    const byLock = new Map(lock.components.map((entry) => [entry.name, entry]))
    expect(byLock.get('numpy')?.type).toBe('conda')
    expect(byLock.get('requests')?.type).toBe('pypi')
    expect(byLock.get('requests')?.depKeys).toEqual(['pip:urllib3@2.0.7'])
  })

  it('parses luarocks.lock JSON shape', () => {
    const manifest = parseLuarocksLock(
      'luarocks.lock',
      JSON.stringify({ dependencies: { luafilesystem: '1.8.0', busted: '2.1.0' } }),
    )
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(byName.get('luafilesystem')?.version).toBe('1.8.0')
    expect(manifest.components.length).toBe(2)
  })
})
