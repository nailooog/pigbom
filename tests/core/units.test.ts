import { describe, expect, it } from 'vitest'
import { ECOSYSTEM_INFO, ecosystemLabel, registryUrlFor, sortEcosystems } from '@/core/ecosystems'
import { ScanError, isScanError, toScanError } from '@/core/errors'
import {
  normalizeArchivePath,
  isJunkPath,
  isIgnoredVendorPath,
  projectNameFromSource,
  stripPrefix,
  WrapperDirectory,
  shortHash,
} from '@/core/path'
import {
  buildPurl,
  componentPurl,
  encodePurlPart,
  fullPackageName,
  normalizeNameForIdentity,
  normalizePypiName,
  splitGolangModulePath,
  splitSourceUrl,
  unresolvedRef,
} from '@/core/purl'
import { ProgressReporter } from '@/core/progress'
import {
  compareLooseVersions,
  compareSemVer,
  compareVersionStrings,
  exactVersionOf,
  isExactVersion,
  maxSatisfying,
  parseRange,
  parseVersion,
  satisfies,
} from '@/core/semver'

describe('semver', () => {
  it('parses and compares versions', () => {
    const version = parseVersion('v1.2.3-alpha.1+build.5')
    expect(version).not.toBeNull()
    expect(version?.major).toBe(1)
    expect(version?.prerelease).toEqual(['alpha', '1'])
    expect(compareSemVer(parseVersion('1.2.3')!, parseVersion('1.2.4')!)).toBe(-1)
    expect(compareVersionStrings('1.10.0', '1.9.9')).toBe(1)
    expect(compareVersionStrings('not-a-version', '1.0.0')).toBeNull()
    expect(compareLooseVersions('2.0.0.RELEASE', '2.0.0')).toBe(1)
    expect(compareLooseVersions('1.0', '1.0.0')).toBe(0)
  })

  it('resolves npm-style ranges', () => {
    expect(satisfies('1.2.3', '^1.2.3')).toBe(true)
    expect(satisfies('1.9.9', '^1.2.3')).toBe(true)
    expect(satisfies('2.0.0', '^1.2.3')).toBe(false)
    expect(satisfies('0.2.5', '^0.2.3')).toBe(true)
    expect(satisfies('0.3.0', '^0.2.3')).toBe(false)
    expect(satisfies('1.2.9', '~1.2.3')).toBe(true)
    expect(satisfies('1.3.0', '~1.2.3')).toBe(false)
    expect(satisfies('1.5.0', '1.x')).toBe(true)
    expect(satisfies('2.0.0', '1.x')).toBe(false)
    expect(satisfies('1.5.0', '>=1.0.0 <2.0.0')).toBe(true)
    expect(satisfies('2.0.0', '>=1.0.0 <2.0.0')).toBe(false)
    expect(satisfies('3.0.0', '1.0.0 || 3.0.0')).toBe(true)
    expect(satisfies('2.0.0', '1.2.3 - 2.5.0')).toBe(true)
    expect(satisfies('2.6.0', '1.2.3 - 2.5.0')).toBe(false)
    expect(satisfies('1.2.3', '*')).toBe(true)
    expect(satisfies('1.2.3', '')).toBe(true)
    expect(satisfies('9.0.0', 'not a range')).toBe(false)
    // Prerelease gating.
    expect(satisfies('1.2.3-beta.1', '^1.0.0')).toBe(false)
    expect(satisfies('1.2.3-beta.2', '>=1.2.3-beta.1 <2.0.0')).toBe(true)
  })

  it('finds the best matching version and exact pins', () => {
    expect(maxSatisfying(['1.0.0', '1.2.0', '2.0.0'], '^1.0.0')).toBe('1.2.0')
    expect(maxSatisfying(['1.0.0'], '^2.0.0')).toBeUndefined()
    expect(isExactVersion('1.2.3')).toBe(true)
    expect(isExactVersion('=1.2.3')).toBe(true)
    expect(isExactVersion('^1.2.3')).toBe(false)
    expect(isExactVersion('1.2')).toBe(false)
    expect(exactVersionOf('=1.2.3')).toBe('1.2.3')
    expect(parseRange('^1.0.0')?.sets.length).toBe(1)
  })
})

describe('purl generation', () => {
  it('encodes components per the purl spec', () => {
    expect(
      buildPurl({ type: 'npm', namespace: '@scope', name: 'pkg', version: '1.2.3' }),
    ).toBe('pkg:npm/%40scope/pkg@1.2.3')
    expect(buildPurl({ type: 'maven', namespace: 'org.springframework', name: 'spring-core', version: '5.3.0' })).toBe(
      'pkg:maven/org.springframework/spring-core@5.3.0',
    )
    expect(buildPurl({ type: 'cargo', name: 'serde', version: '1.0.0' })).toBe('pkg:cargo/serde@1.0.0')
    expect(buildPurl({ type: 'golang', namespace: 'github.com/gin-gonic', name: 'gin', version: 'v1.9.0' })).toBe(
      'pkg:golang/github.com/gin-gonic/gin@v1.9.0',
    )
    expect(buildPurl({ type: 'npm', namespace: '@scope', name: 'pkg' })).toBe('pkg:npm/%40scope/pkg')
    expect(encodePurlPart('a b+c')).toBe('a%20b%2Bc')
    expect(componentPurl('other', undefined, 'thing', '1.0.0')).toBe('pkg:generic/thing@1.0.0')
  })

  it('normalizes ecosystem-specific names', () => {
    expect(normalizePypiName('Django_REST.Framework')).toBe('django-rest-framework')
    expect(componentPurl('pypi', undefined, 'Some_Package', '1.0.0')).toBe('pkg:pypi/some-package@1.0.0')
    expect(normalizeNameForIdentity('npm', 'Lodash')).toBe('lodash')
    expect(normalizeNameForIdentity('cargo', 'Serde')).toBe('Serde')
    expect(splitGolangModulePath('github.com/gorilla/context')).toEqual({
      namespace: 'github.com/gorilla',
      name: 'context',
    })
    expect(splitSourceUrl('https://github.com/apple/swift-log.git')).toEqual({
      namespace: 'github.com/apple',
      name: 'swift-log',
      host: 'github.com',
    })
    expect(fullPackageName('maven', 'org.acme', 'core')).toBe('org.acme:core')
    expect(fullPackageName('npm', '@acme', 'ui')).toBe('@acme/ui')
    const ref = unresolvedRef('npm', '@scope', 'pkg')
    expect(ref).toMatch(/^urn:pigbom:unresolved:npm:[0-9a-f]{8}$/)
    expect(unresolvedRef('npm', '@scope', 'pkg')).toBe(ref)
  })
})

describe('path safety', () => {
  it('normalizes safe paths', () => {
    expect(normalizeArchivePath('a/b/c.json')).toBe('a/b/c.json')
    expect(normalizeArchivePath('./a//b')).toBe('a/b')
    expect(normalizeArchivePath('a\\b\\c')).toBe('a/b/c')
    expect(normalizeArchivePath('dir/')).toBe('dir')
    expect(normalizeArchivePath('a/../b')).toBeNull()
    expect(normalizeArchivePath('../b')).toBeNull()
    expect(normalizeArchivePath('/etc/passwd')).toBeNull()
    expect(normalizeArchivePath('C:/windows')).toBeNull()
    expect(normalizeArchivePath('')).toBeNull()
    expect(normalizeArchivePath('a\u0000b')).toBeNull()
  })

  it('identifies junk, vendor trees and wrapper directories', () => {
    expect(isJunkPath('__MACOSX/a')).toBe(true)
    expect(isJunkPath('a/.DS_Store')).toBe(true)
    expect(isJunkPath('a/README.md')).toBe(false)
    expect(isIgnoredVendorPath('node_modules/a/package.json')).toBe(true)
    expect(isIgnoredVendorPath('packages/a/package.json')).toBe(false)
    expect(stripPrefix('project-main/src/a.ts', 'project-main')).toBe('src/a.ts')

    const wrapper = new WrapperDirectory()
    wrapper.record('project-main/package.json')
    wrapper.record('project-main/src/a.ts')
    expect(wrapper.prefix).toBe('project-main')

    const rooted = new WrapperDirectory()
    rooted.record('package.json')
    rooted.record('src/a.ts')
    expect(rooted.prefix).toBeNull()

    expect(projectNameFromSource('demo-project-main.zip')).toBe('demo-project')
    expect(projectNameFromSource('demo-v1.2.3.tar.gz')).toBe('demo')
    expect(projectNameFromSource('my-app.tgz')).toBe('my-app')
    expect(shortHash('abc')).toMatch(/^[0-9a-f]{8}$/)
  })
})

describe('ecosystem registry', () => {
  it('builds registry URLs', () => {
    expect(registryUrlFor('npm', 'lodash', '4.17.21')).toBe('https://www.npmjs.com/package/lodash/v/4.17.21')
    expect(registryUrlFor('pypi', 'Django', '4.2.0')).toBe('https://pypi.org/project/django/4.2.0/')
    expect(registryUrlFor('golang', 'gin', 'v1.9.0', 'github.com/gin-gonic')).toBe(
      'https://pkg.go.dev/github.com/gin-gonic/gin@v1.9.0',
    )
    expect(registryUrlFor('cargo', 'serde', '1.0.0')).toBe('https://crates.io/crates/serde/1.0.0')
    expect(registryUrlFor('maven', 'spring-core', '5.3.0', 'org.springframework')).toBe(
      'https://search.maven.org/artifact/org.springframework/spring-core/5.3.0',
    )
    expect(registryUrlFor('nuget', 'Newtonsoft.Json', '13.0.1')).toBe(
      'https://www.nuget.org/packages/Newtonsoft.Json/13.0.1',
    )
    expect(registryUrlFor('gem', 'rails', '7.0.0')).toBe('https://rubygems.org/gems/rails/versions/7.0.0')
    expect(registryUrlFor('composer', 'guzzle', '7.4.0', 'guzzlehttp')).toBe(
      'https://packagist.org/packages/guzzlehttp/guzzle#7.4.0',
    )
    expect(registryUrlFor('cocoapods', 'AFNetworking')).toBe('https://cocoapods.org/pods/AFNetworking')
    expect(registryUrlFor('pub', 'http', '0.13.5')).toBe('https://pub.dev/packages/http/versions/0.13.5')
    expect(registryUrlFor('hex', 'phoenix', '1.7.0')).toBe('https://hex.pm/packages/phoenix/1.7.0')
    expect(registryUrlFor('cran', 'ggplot2')).toBe('https://cran.r-project.org/package=ggplot2')
    expect(registryUrlFor('hackage', 'aeson', '2.1.0')).toBe('https://hackage.haskell.org/package/aeson-2.1.0')
    expect(registryUrlFor('other', 'thing')).toBeUndefined()
    expect(ECOSYSTEM_INFO.npm.label).toBe('npm')
    expect(ecosystemLabel('pypi')).toBe('PyPI')
    expect(sortEcosystems(['pypi', 'npm', 'cargo', 'npm'])).toEqual(['npm', 'pypi', 'cargo'])
  })
})

describe('typed errors', () => {
  it('preserves scan error codes and normalizes unknown errors', () => {
    const error = new ScanError('corrupt-archive', 'bad zip')
    expect(isScanError(error)).toBe(true)
    expect(toScanError(error)).toBe(error)
    const wrapped = toScanError(new Error('boom'), 'read-failed')
    expect(wrapped.code).toBe('read-failed')
    expect(wrapped.message).toBe('boom')
    expect(isScanError(new Error('x'))).toBe(false)
  })
})

describe('progress reporter throttling', () => {
  it('emits at most once per 50ms and always finishes', () => {
    let now = 0
    const events: Array<{ phase: string; at: number }> = []
    const reporter = new ProgressReporter({
      now: () => now,
      onProgress: (progress) => events.push({ phase: progress.phase, at: now }),
    })
    reporter.setPhase('extracting')
    now = 10
    reporter.update({ filesRead: 1 })
    now = 60
    reporter.update({ filesRead: 2 })
    now = 70
    reporter.update({ filesRead: 3 })
    now = 130
    reporter.finish()
    expect(events.map((event) => event.phase)).toEqual(['extracting', 'extracting', 'done'])
    expect(events.map((event) => event.at)).toEqual([0, 60, 130])
  })

  it('ignores throwing progress callbacks', () => {
    const reporter = new ProgressReporter({
      onProgress: () => {
        throw new Error('consumer bug')
      },
    })
    expect(() => reporter.setPhase('done')).not.toThrow()
  })
})
