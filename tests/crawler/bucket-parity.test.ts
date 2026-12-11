import { describe, expect, it } from 'vitest'
import {
  bucketFor,
  fnv1a32,
  normalizePackageName,
  packageFullName,
} from '@/vuln/bucket'
// @ts-ignore -- plain Node ESM module without type declarations (same ESM graph)
import * as builder from '../../scripts/crawler/lib/bucket.mjs'

/**
 * Cross-consistency guard: the client (`src/vuln/bucket.ts`) and the offline DB
 * builder (`scripts/crawler/lib/bucket.mjs`) must normalize, hash and bucket
 * package names identically.  Any divergence silently breaks every published
 * shard, so this test compares both implementations over a large sample.
 */

const SAMPLE_NAMES: Record<string, string[]> = {
  npm: [
    'lodash',
    'Lodash',
    'react',
    'react-dom',
    '@babel/core',
    '@Babel/Core',
    '@types/node',
    'left-pad',
    'socket.io-client',
    'core-js',
    'eslint-plugin-react',
    '  padded-name  ',
    'some.package',
    'UPPERCASE-NAME',
    'node_modules-fake',
    'a',
    'x'.repeat(120),
  ],
  pypi: ['Django', 'django', 'requests', 'PyYAML', 'pyyaml', 'Pillow', 'zope_interface', 'foo.bar', 'Foo---Bar', 'typing-extensions'],
  golang: [
    'github.com/gin-gonic/gin',
    'golang.org/x/net',
    'golang.org/x/crypto',
    'github.com/Gin-Gonic/Gin',
    'k8s.io/client-go',
    'google.golang.org/grpc',
    'gopkg.in/yaml.v3',
  ],
  cargo: ['hyper', 'Hyper', 'time', 'serde_json', 'tokio', 'ring', 'openssl-sys'],
  maven: [
    'org.apache.logging.log4j:log4j-core',
    'com.fasterxml.jackson.core:jackson-databind',
    'org.springframework:spring-core',
    'org.apache.logging.log4j/log4j-api',
    'ORG.APACHE.LOGGING.LOG4J:LOG4J-CORE',
    'commons-io:commons-io',
  ],
  nuget: ['Newtonsoft.Json', 'newtonsoft.json', 'System.Text.Json', 'Microsoft.Extensions.Logging'],
  gem: ['rails', 'Rails', 'rack', 'nokogiri', 'concurrent-ruby', 'aws-sdk-core'],
  composer: ['guzzlehttp/guzzle', 'symfony/http-foundation', 'GuzzleHttp/Guzzle', 'laravel/framework'],
  cocoapods: ['AFNetworking', 'afnetworking', 'Firebase/Messaging'],
  swift: ['github.com/apple/swift-nio', 'Alamofire'],
  pub: ['http', 'fl_chart', 'provider'],
  hex: ['plug', 'phoenix', 'ecto'],
  conan: ['openssl', 'zlib'],
  vcpkg: ['curl', 'openssl'],
  luarocks: ['lua-cjson', 'luasocket'],
  cran: ['dplyr', 'Rcpp'],
  hackage: ['aeson', 'http-client'],
  conda: ['numpy', 'openssl'],
  other: ['anything-goes', 'Some-Other'],
}

const SHARD_COUNTS = [1, 2, 7, 8, 16, 32, 64, 128, 512]

describe('client / builder bucket parity', () => {
  it('exports the same primitives', () => {
    expect(typeof builder.normalizePackageName).toBe('function')
    expect(typeof builder.fnv1a32).toBe('function')
    expect(typeof builder.bucketFor).toBe('function')
    expect(typeof builder.packageFullName).toBe('function')
  })

  it('normalizes and hashes every sample identically', () => {
    for (const [ecosystem, names] of Object.entries(SAMPLE_NAMES)) {
      for (const name of names) {
        const clientNormalized = normalizePackageName(ecosystem as never, name)
        const builderNormalized = builder.normalizePackageName(ecosystem, name)
        expect(builderNormalized, `normalize ${ecosystem}/${name}`).toBe(clientNormalized)
        expect(builder.fnv1a32(clientNormalized), `hash ${ecosystem}/${name}`).toBe(fnv1a32(clientNormalized))
        for (const count of SHARD_COUNTS) {
          expect(builder.bucketFor(ecosystem, name, count), `bucket ${ecosystem}/${name}%${count}`).toBe(
            bucketFor(ecosystem as never, name, count),
          )
        }
      }
    }
  })

  it('joins namespaces identically', () => {
    const cases: Array<[string, string, string | undefined]> = [
      ['npm', 'core', '@babel'],
      ['maven', 'log4j-core', 'org.apache.logging.log4j'],
      ['golang', 'gin', 'github.com/gin-gonic'],
      ['composer', 'guzzle', 'guzzlehttp'],
      ['pypi', 'Django', undefined],
    ]
    for (const [ecosystem, name, namespace] of cases) {
      expect(builder.packageFullName(ecosystem, name, namespace)).toBe(packageFullName(ecosystem as never, name, namespace))
    }
  })

  it('produces well-distributed buckets for a synthetic BOM', () => {
    const names = Array.from({ length: 500 }, (_, index) => `package-${index}`)
    const buckets = new Set(names.map((name) => bucketFor('npm', name, 128)))
    // 500 random names into 128 buckets: expect a good spread (>= 60 occupied).
    expect(buckets.size).toBeGreaterThan(60)
    for (const name of names) {
      expect(builder.bucketFor('npm', name, 128)).toBe(bucketFor('npm', name, 128))
    }
  })
})
