import { describe, expect, it } from 'vitest'
import {
  bucketFor,
  bucketForNormalized,
  componentFullName,
  fnv1a32,
  fullNameFromPurl,
  isKnownEcosystem,
  normalizeEcosystemString,
  normalizePackageName,
  packageFullName,
  shardCacheKey,
} from '@/vuln/bucket'

describe('normalizePackageName', () => {
  it('lowercases npm names and keeps scopes', () => {
    expect(normalizePackageName('npm', 'Lodash')).toBe('lodash')
    expect(normalizePackageName('npm', '@Babel/Core')).toBe('@babel/core')
    expect(normalizePackageName('npm', '  lodash  ')).toBe('lodash')
  })

  it('converts maven purl names to group:artifact', () => {
    expect(normalizePackageName('maven', 'org.apache.logging.log4j:log4j-core')).toBe(
      'org.apache.logging.log4j:log4j-core',
    )
    expect(normalizePackageName('maven', 'org.apache.logging.log4j/log4j-core')).toBe(
      'org.apache.logging.log4j:log4j-core',
    )
    expect(normalizePackageName('maven', 'ORG.Apache:Log4J-Core')).toBe('org.apache:log4j-core')
  })

  it('applies PEP 503 normalization to PyPI names', () => {
    expect(normalizePackageName('pypi', 'Django')).toBe('django')
    expect(normalizePackageName('pypi', 'zope_interface')).toBe('zope-interface')
    expect(normalizePackageName('pypi', 'Foo.Bar')).toBe('foo-bar')
    expect(normalizePackageName('pypi', 'foo---bar')).toBe('foo-bar')
  })

  it('preserves module paths for Go and vendor/package for composer', () => {
    expect(normalizePackageName('golang', 'github.com/Gin-Gonic/Gin')).toBe('github.com/gin-gonic/gin')
    expect(normalizePackageName('composer', 'GuzzleHttp/Guzzle')).toBe('guzzlehttp/guzzle')
    expect(normalizePackageName('gem', 'Rails')).toBe('rails')
    expect(normalizePackageName('nuget', 'Newtonsoft.Json')).toBe('newtonsoft.json')
  })

  it('strips control characters and whitespace', () => {
    expect(normalizePackageName('npm', '\u0000lodash\u202e')).toBe('lodash')
    expect(normalizePackageName('npm', '   ')).toBe('')
  })
})

describe('packageFullName / componentFullName', () => {
  it('joins namespaces using purl conventions', () => {
    expect(packageFullName('npm', 'core', '@babel')).toBe('@babel/core')
    expect(packageFullName('golang', 'gin', 'github.com/gin-gonic')).toBe('github.com/gin-gonic/gin')
    expect(packageFullName('maven', 'log4j-core', 'org.apache.logging.log4j')).toBe(
      'org.apache.logging.log4j:log4j-core',
    )
    expect(packageFullName('pypi', 'Django')).toBe('Django')
    expect(componentFullName({ type: 'npm', name: 'lodash' } as never)).toBe('lodash')
    expect(componentFullName({ type: 'maven', namespace: 'org.x', name: 'y' } as never)).toBe('org.x:y')
  })

  it('parses purls back into full names', () => {
    expect(fullNameFromPurl('pkg:npm/%40babel/core@7.0.0')).toBe('@babel/core')
    expect(fullNameFromPurl('pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1')).toBe(
      'org.apache.logging.log4j:log4j-core',
    )
    expect(fullNameFromPurl('pkg:golang/github.com/gin-gonic/gin@v1.6.3')).toBe('github.com/gin-gonic/gin')
    expect(fullNameFromPurl('pkg:pypi/django@3.2?extension=tar.gz')).toBe('django')
    expect(fullNameFromPurl('not-a-purl')).toBeNull()
    expect(componentFullName({ type: 'npm', name: '', purl: 'pkg:npm/lodash@4.17.21' } as never)).toBe('lodash')
  })
})

describe('ecosystem normalization', () => {
  it('maps aliases used by feeds and package managers', () => {
    expect(normalizeEcosystemString('npm')).toBe('npm')
    expect(normalizeEcosystemString('PyPI')).toBe('pypi')
    expect(normalizeEcosystemString('crates.io')).toBe('cargo')
    expect(normalizeEcosystemString('RubyGems')).toBe('gem')
    expect(normalizeEcosystemString('Packagist')).toBe('composer')
    expect(normalizeEcosystemString('Go')).toBe('golang')
    expect(normalizeEcosystemString('unknown-eco')).toBeUndefined()
    expect(isKnownEcosystem('maven')).toBe(true)
    expect(isKnownEcosystem('Maven Central')).toBe(true)
    expect(isKnownEcosystem('nonsense')).toBe(false)
  })
})

describe('FNV-1a 32-bit', () => {
  it('matches the reference hash vectors', () => {
    expect(fnv1a32('')).toBe(0x811c9dc5)
    expect(fnv1a32('a')).toBe(0xe40c292c)
    expect(fnv1a32('foobar')).toBe(0xbf9cf968)
  })

  it('hashes UTF-8 bytes deterministically', () => {
    expect(fnv1a32('café')).toBe(fnv1a32('café'))
    expect(fnv1a32('café')).not.toBe(fnv1a32('cafe'))
    expect(fnv1a32('lodash')).toBeGreaterThanOrEqual(0)
    expect(Number.isInteger(fnv1a32('lodash'))).toBe(true)
  })
})

describe('bucketFor', () => {
  it('is stable across case / formatting and stays in range', () => {
    const counts = [1, 8, 16, 64, 128, 333]
    for (const count of counts) {
      const bucket = bucketFor('npm', 'Lodash', count)
      expect(bucket).toBeGreaterThanOrEqual(0)
      expect(bucket).toBeLessThan(count)
      expect(bucketFor('npm', 'lodash', count)).toBe(bucket)
      expect(bucketForNormalized('lodash', count)).toBe(bucket)
    }
  })

  it('normalizes maven purl-style separators before hashing', () => {
    expect(bucketFor('maven', 'org.apache.logging.log4j/log4j-core', 64)).toBe(
      bucketFor('maven', 'org.apache.logging.log4j:log4j-core', 64),
    )
  })

  it('handles degenerate shard counts', () => {
    expect(bucketFor('npm', 'lodash', 0)).toBe(0)
    expect(bucketFor('npm', 'lodash', -5)).toBe(0)
    expect(bucketFor('npm', 'lodash', Number.NaN)).toBe(0)
    expect(bucketFor('npm', '', 8)).toBe(0)
  })

  it('builds cache keys', () => {
    expect(shardCacheKey('npm', 4)).toBe('npm:4')
    expect(shardCacheKey('npm', 4, '2026-01-01T00:00:00.000Z')).toBe('2026-01-01T00:00:00.000Z:npm:4')
  })
})
