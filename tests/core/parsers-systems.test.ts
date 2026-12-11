import { describe, expect, it } from 'vitest'
import { parseCargoLock, parseCargoToml } from '@/core/parsers/cargo'
import { parseGoMod, parseGoSum, parseGoVendorModules } from '@/core/parsers/go'
import { parseGradleBuild, parseGradleCatalog, parseGradleLock, parsePom } from '@/core/parsers/maven'
import {
  parseCentralPackageVersions,
  parseNugetLock,
  parsePackagesConfig,
  parseProjectFile,
} from '@/core/parsers/nuget'

describe('go.mod / go.sum / vendor parsers', () => {
  const goMod = `module github.com/acme/service

go 1.21

require (
\tgithub.com/gin-gonic/gin v1.9.0
\tgithub.com/stretchr/testify v1.8.0 // indirect
)

require golang.org/x/net v0.10.0

replace github.com/gin-gonic/gin => github.com/gin-gonic/gin v1.9.1
replace github.com/local/dep => ../local-dep
`

  it('parses direct/indirect requirements and applies replacements', () => {
    const manifest = parseGoMod('go.mod', goMod)
    expect(manifest.name).toBe('service')
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(byName.get('gin')?.version).toBe('v1.9.1')
    expect(byName.get('gin')?.direct).toBe(true)
    expect(byName.get('testify')?.direct).toBe(false)
    expect(byName.get('testify')?.dev).toBe(false)
    expect(byName.get('net')?.namespace).toBe('golang.org/x')
    expect(byName.get('local')).toBeUndefined()
    expect(byName.get('gin')?.extra?.replacedBy).toBe('github.com/gin-gonic/gin@v1.9.1')
  })

  it('parses go.sum support hashes and skips /go.mod lines', () => {
    const manifest = parseGoSum(
      'go.sum',
      `github.com/gin-gonic/gin v1.9.0 h1:aaaa=
github.com/gin-gonic/gin v1.9.0/go.mod h1:bbbb=
`,
    )
    expect(manifest.components.length).toBe(1)
    expect(manifest.components[0]?.support).toBe(true)
    expect(manifest.components[0]?.hashes?.[0]?.alg).toBe('sha256')
  })

  it('parses vendor/modules.txt with explicit direct markers', () => {
    const manifest = parseGoVendorModules(
      'vendor/modules.txt',
      `# github.com/gin-gonic/gin v1.9.0
## explicit; go 1.20
github.com/gin-gonic/gin
# github.com/stretchr/testify v1.8.0
github.com/stretchr/testify
`,
    )
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(byName.get('gin')?.direct).toBe(true)
    expect(byName.get('testify')?.direct).toBe(false)
    expect(manifest.components[0]?.installed).toBe(true)
  })
})

describe('Cargo parsers', () => {
  const cargoLock = `version = 3

[[package]]
name = "acme-app"
version = "0.1.0"
dependencies = ["serde", "tokio 1.0.0"]

[[package]]
name = "serde"
version = "1.0.100"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
dependencies = ["serde_derive"]

[[package]]
name = "serde_derive"
version = "1.0.100"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "serde"
version = "0.9.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "tokio"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
`

  it('parses the lock graph with local workspace roots and versions', () => {
    const manifest = parseCargoLock('Cargo.lock', cargoLock)
    expect(manifest.components.length).toBe(4)
    const serdeVersions = manifest.components.filter((entry) => entry.name === 'serde').map((entry) => entry.version)
    expect(serdeVersions.sort()).toEqual(['0.9.0', '1.0.100'])
    const directNames = manifest.components.filter((entry) => entry.direct).map((entry) => entry.name)
    expect(directNames.sort()).toEqual(['serde', 'tokio'])
    expect(manifest.components.find((entry) => entry.version === '1.0.100')?.hashes?.[0]?.alg).toBe('sha256')
    expect(manifest.edges?.some((edge) => edge.toKey === 'serde_derive 1.0.100')).toBe(true)
  })

  it('parses Cargo.toml dependencies, dev deps and workspace', () => {
    const manifest = parseCargoToml(
      'Cargo.toml',
      `[package]
name = "acme-app"
version = "0.1.0"

[dependencies]
serde = "1.0"
tokio = { version = "1.0.0", optional = true }
local = { path = "../local" }

[dev-dependencies]
pretty_assertions = "1.3.0"

[workspace]
members = ["crates/*"]
`,
    )
    expect(manifest.name).toBe('acme-app')
    expect(manifest.monorepoTools).toEqual(['cargo-workspace'])
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(byName.get('serde')?.version).toBe('')
    expect(byName.get('tokio')?.optional).toBe(true)
    expect(byName.get('local')).toBeUndefined()
    expect(byName.get('pretty_assertions')?.dev).toBe(true)
  })
})

describe('Maven parsers', () => {
  const pom = `<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>org.acme</groupId>
    <artifactId>parent</artifactId>
    <version>2.0.0</version>
  </parent>
  <artifactId>child</artifactId>
  <properties>
    <jackson.version>2.15.0</jackson.version>
    <commons.version>1.9</commons.version>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.junit</groupId>
        <artifactId>junit-bom</artifactId>
        <version>5.9.0</version>
        <scope>import</scope>
        <type>pom</type>
      </dependency>
      <dependency>
        <groupId>com.fasterxml.jackson.core</groupId>
        <artifactId>jackson-databind</artifactId>
        <version>\${jackson.version}</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
    </dependency>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>\${commons.version}</version>
    </dependency>
    <dependency>
      <groupId>org.springframework</groupId>
      <artifactId>spring-core</artifactId>
      <version>\${undefined.property}</version>
    </dependency>
    <dependency>
      <groupId>org.junit.jupiter</groupId>
      <artifactId>junit-jupiter</artifactId>
      <version>5.9.0</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
  <modules>
    <module>service-a</module>
  </modules>
</project>`

  it('resolves properties, dependencyManagement and scopes', () => {
    const manifest = parsePom('pom.xml', pom)
    expect(manifest.name).toBe('child')
    expect(manifest.version).toBe('2.0.0')
    expect(manifest.monorepoTools).toEqual(['maven-modules'])
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(byName.get('jackson-databind')?.version).toBe('2.15.0')
    expect(byName.get('commons-text')?.namespace).toBe('org.apache.commons')
    expect(byName.get('spring-core')?.version).toBe('')
    expect(byName.get('junit-jupiter')?.dev).toBe(true)
    expect(manifest.warnings?.some((warning) => warning.includes('spring-core'))).toBe(true)
  })

  it('parses gradle.lockfile and build.gradle', () => {
    const lock = parseGradleLock(
      'gradle.lockfile',
      `# lockfile
com.google.guava:guava:31.1-jre=compileClasspath,runtimeClasspath
org.junit.jupiter:junit-jupiter:5.9.0=testRuntimeClasspath
`,
    )
    const byName = new Map(lock.components.map((entry) => [entry.name, entry]))
    expect(byName.get('guava')?.version).toBe('31.1-jre')
    expect(byName.get('guava')?.dev).toBe(false)
    expect(byName.get('junit-jupiter')?.dev).toBe(true)

    const build = parseGradleBuild(
      'build.gradle',
      `dependencies {
  implementation 'org.springframework:spring-core:5.3.0'
  api("com.google.guava:guava:31.1-jre")
  testImplementation group: 'junit', name: 'junit', version: '4.13.2'
  implementation "org.example:dynamic:\${dynamicVersion}"
}`,
    )
    const buildByName = new Map(build.components.map((entry) => [entry.name, entry]))
    expect(buildByName.get('spring-core')?.version).toBe('5.3.0')
    expect(buildByName.get('guava')?.version).toBe('31.1-jre')
    expect(buildByName.get('junit')?.dev).toBe(true)
    expect(buildByName.get('dynamic')?.version).toBe('')
  })

  it('parses the gradle version catalog', () => {
    const manifest = parseGradleCatalog(
      'gradle/libs.versions.toml',
      `[versions]
spring = "5.3.0"

[libraries]
spring-core = { module = "org.springframework:spring-core", version.ref = "spring" }
guava = "com.google.guava:guava:31.1-jre"
`,
    )
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(byName.get('spring-core')?.version).toBe('5.3.0')
    expect(byName.get('guava')?.version).toBe('31.1-jre')
  })
})

describe('NuGet parsers', () => {
  const lock = JSON.stringify({
    version: 1,
    dependencies: {
      'net8.0': {
        'Newtonsoft.Json': {
          type: 'Direct',
          requested: '[13.0.1, )',
          resolved: '13.0.1',
          contentHash: 'abcdef==',
          dependencies: {},
        },
        'System.Text.Json': {
          type: 'Transitive',
          requested: '[8.0.0, )',
          resolved: '8.0.0',
          contentHash: 'ghijkl==',
          dependencies: { 'Newtonsoft.Json': '13.0.1' },
        },
      },
    },
  })

  it('parses packages.lock.json targets and dependencies', () => {
    const manifest = parseNugetLock('packages.lock.json', lock)
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(byName.get('Newtonsoft.Json')?.version).toBe('13.0.1')
    expect(byName.get('Newtonsoft.Json')?.direct).toBe(true)
    expect(byName.get('System.Text.Json')?.direct).toBe(false)
    expect(manifest.edges?.length).toBe(1)
  })

  it('parses packages.config', () => {
    const manifest = parsePackagesConfig(
      'packages.config',
      `<?xml version="1.0"?>
<packages>
  <package id="Newtonsoft.Json" version="12.0.3" targetFramework="net472" />
  <package id="xunit" version="2.4.1" targetFramework="net472" developmentDependency="true" />
</packages>`,
    )
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(byName.get('Newtonsoft.Json')?.version).toBe('12.0.3')
    expect(byName.get('xunit')?.dev).toBe(true)
  })

  it('parses csproj PackageReference and central package versions', () => {
    const csproj = parseProjectFile(
      'Inventory.csproj',
      `<?xml version="1.0"?>
<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="13.0.1" />
    <PackageReference Include="Central.Package" />
    <ProjectReference Include="..\\Other\\Other.csproj" />
  </ItemGroup>
</Project>`,
    )
    const byName = new Map(csproj.components.map((entry) => [entry.name, entry]))
    expect(byName.get('Newtonsoft.Json')?.version).toBe('13.0.1')
    expect(byName.get('Central.Package')?.version).toBe('')
    expect(byName.get('Other')).toBeUndefined()

    const central = parseCentralPackageVersions(
      'Directory.Packages.props',
      `<Project>
  <ItemGroup>
    <PackageVersion Include="Central.Package" Version="9.8.7" />
  </ItemGroup>
</Project>`,
    )
    expect(central.components[0]?.support).toBe(true)
    expect(central.components[0]?.version).toBe('9.8.7')
  })
})
