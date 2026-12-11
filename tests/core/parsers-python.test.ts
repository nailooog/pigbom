import { describe, expect, it } from 'vitest'
import {
  parseInstalledPythonMetadata,
  parsePipfile,
  parsePipfileLock,
  parsePoetryLock,
  parsePyproject,
  parseRequirements,
  parseRequirementsText,
  parseSetupCfg,
  parseSetupPy,
  parseUvLock,
} from '@/core/parsers/pypi'

describe('requirements.txt parser', () => {
  const requirements = `# comment line
Django==3.2.0
requests[security]>=2.20,<3 ; python_version >= "3.8"
flask~=2.0.1
numpy
pandas==1.5.*
package-with-hash==1.0.0 --hash=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
git+https://github.com/foo/bar.git#egg=bar-pkg
-r base.txt
--index-url https://pypi.org/simple
-e .
direct-pkg @ https://example.com/direct-pkg-1.0.0.whl
multi \\
  ==1.2.3
`

  it('parses pins, ranges, extras, markers, hashes, includes and URLs', () => {
    const manifest = parseRequirements('requirements.txt', requirements)
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(byName.get('Django')?.version).toBe('3.2.0')
    expect(byName.get('Django')?.direct).toBe(true)
    expect(byName.get('Django')?.dev).toBe(false)
    expect(byName.get('requests')?.version).toBe('')
    expect(byName.get('requests')?.extra?.extras).toEqual(['security'])
    expect(byName.get('requests')?.extra?.marker).toContain('python_version')
    expect(byName.get('flask')?.version).toBe('')
    expect(byName.get('numpy')?.version).toBe('')
    expect(byName.get('pandas')?.version).toBe('')
    expect(byName.get('package-with-hash')?.version).toBe('1.0.0')
    expect(byName.get('package-with-hash')?.hashes?.[0]).toEqual({
      alg: 'sha256',
      content: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    })
    expect(byName.get('bar-pkg')).toBeDefined()
    expect(byName.get('direct-pkg')?.extra?.url).toContain('https://example.com')
    expect(byName.get('multi')?.version).toBe('1.2.3')
    // `-r` includes are resolved by manifest discovery rather than inline expansion.
    expect(parseRequirementsText(requirements).includes).toEqual(['base.txt'])
  })

  it('marks dev requirement variants as dev', () => {
    const manifest = parseRequirements('requirements-dev.txt', 'pytest==7.0.0')
    expect(manifest.components[0]?.dev).toBe(true)
    expect(manifest.components[0]?.scope).toBe('dev')
  })
})

describe('poetry.lock parser', () => {
  const lock = `[[package]]
name = "requests"
version = "2.31.0"
description = "HTTP library"
optional = false
python-versions = ">=3.7"
files = [
    {file = "requests-2.31.0-py3-none-any.whl", hash = "sha256:aaaa"},
]
[package.dependencies]
urllib3 = ">=1.21.1,<3"

[[package]]
name = "urllib3"
version = "2.0.7"
description = ""
optional = false
python-versions = ">=3.7"
files = [{file = "urllib3-2.0.7.tar.gz", hash = "sha256:bbbb"}]

[[package]]
name = "pytest"
version = "7.4.0"
description = ""
optional = false
python-versions = ">=3.7"
category = "dev"

[metadata]
lock-version = "1.1"
python-versions = "^3.10"
content-hash = "abc"
`

  it('parses poetry lock packages, hashes and graph', () => {
    const manifest = parsePoetryLock('poetry.lock', lock)
    expect(manifest.components.length).toBe(3)
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(byName.get('requests')?.version).toBe('2.31.0')
    expect(byName.get('requests')?.hashes?.[0]?.alg).toBe('sha256')
    expect(byName.get('requests')?.depKeys).toEqual(['urllib3@2.0.7'])
    expect(byName.get('pytest')?.dev).toBe(true)
    expect(byName.get('requests')?.dev).toBe(false)
    expect(manifest.edges?.length).toBe(1)
  })
})

describe('Pipfile and Pipfile.lock parsers', () => {
  it('parses Pipfile.lock default/develop sections', () => {
    const lock = JSON.stringify({
      _meta: { hash: { sha256: 'x' } },
      default: {
        django: { version: '==3.2.0', hashes: ['sha256:aaaa'] },
        requests: { version: '==2.25.0' },
      },
      develop: { pytest: { version: '==6.2.1' } },
    })
    const manifest = parsePipfileLock('Pipfile.lock', lock)
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(byName.get('django')?.version).toBe('3.2.0')
    expect(byName.get('django')?.direct).toBe(true)
    expect(byName.get('django')?.hashes?.[0]?.alg).toBe('sha256')
    expect(byName.get('pytest')?.dev).toBe(true)
  })

  it('parses Pipfile packages with ranges', () => {
    const pipfile = `[packages]
django = "==3.2.0"
requests = "*"
flask = {version = "~=2.0.1"}

[dev-packages]
pytest = "*"
`
    const manifest = parsePipfile('Pipfile', pipfile)
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(byName.get('django')?.version).toBe('3.2.0')
    expect(byName.get('requests')?.version).toBe('')
    expect(byName.get('pytest')?.dev).toBe(true)
  })
})

describe('pyproject.toml parser', () => {
  it('parses PEP 621 dependencies plus optional and dependency groups', () => {
    const pyproject = `[project]
name = "demo"
version = "0.1.0"
dependencies = [
  "requests>=2.0,<3",
  "django==4.2.0",
]

[project.optional-dependencies]
aws = ["boto3>=1.20"]
dev = ["pytest==7.4.0"]

[dependency-groups]
test = ["coverage==7.0.0"]

[tool.uv.workspace]
members = ["packages/*"]
`
    const manifest = parsePyproject('pyproject.toml', pyproject)
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(manifest.name).toBe('demo')
    expect(byName.get('requests')?.version).toBe('')
    expect(byName.get('django')?.version).toBe('4.2.0')
    expect(byName.get('boto3')?.scope).toBe('optional')
    expect(byName.get('pytest')?.dev).toBe(true)
    expect(byName.get('coverage')?.dev).toBe(true)
    expect(manifest.monorepoTools).toEqual(['uv-workspace'])
  })

  it('parses Poetry metadata and dependency groups', () => {
    const pyproject = `[tool.poetry]
name = "poetry-demo"
version = "1.0.0"

[tool.poetry.dependencies]
python = "^3.10"
requests = "^2.31.0"
redis = { version = "4.5.0", optional = true }

[tool.poetry.group.dev.dependencies]
pytest = "^7.0"
`
    const manifest = parsePyproject('pyproject.toml', pyproject)
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(manifest.name).toBe('poetry-demo')
    expect(byName.get('requests')?.version).toBe('')
    expect(byName.get('redis')?.version).toBe('4.5.0')
    expect(byName.get('redis')?.optional).toBe(true)
    expect(byName.get('pytest')?.dev).toBe(true)
  })
})

describe('uv.lock parser', () => {
  it('parses workspace roots, direct flags and dev reachability', () => {
    const lock = `version = 1

[[package]]
name = "demo"
version = "0.1.0"
source = { editable = "." }
dependencies = [
    { name = "requests" },
]
dev-dependencies = [
    { name = "pytest" },
]

[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "urllib3" }]

[[package]]
name = "urllib3"
version = "2.0.7"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "7.4.0"
source = { registry = "https://pypi.org/simple" }
`
    const manifest = parseUvLock('uv.lock', lock)
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(manifest.components.length).toBe(3)
    expect(byName.get('requests')?.direct).toBe(true)
    expect(byName.get('requests')?.dev).toBe(false)
    expect(byName.get('urllib3')?.dev).toBe(false)
    expect(byName.get('pytest')?.dev).toBe(true)
  })
})

describe('setup.cfg and installed metadata', () => {
  it('parses setup.cfg install_requires and extras', () => {
    const setupCfg = `[metadata]
name = legacy-pkg
version = 0.9.0

[options]
install_requires =
    requests>=2.0
    six==1.16.0

[options.extras_require]
dev =
    pytest==7.0.0
`
    const manifest = parseSetupCfg('setup.cfg', setupCfg)
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(manifest.name).toBe('legacy-pkg')
    expect(byName.get('requests')?.version).toBe('')
    expect(byName.get('six')?.version).toBe('1.16.0')
    expect(byName.get('pytest')?.dev).toBe(true)
  })

  it('parses installed .dist-info METADATA', () => {
    const metadata = `Metadata-Version: 2.1
Name: Some-Package
Version: 1.2.3
Summary: A summary
License: MIT
Requires-Dist: requests (>=2.0)
`
    const manifest = parseInstalledPythonMetadata(
      'venv/lib/python3.11/site-packages/some_package-1.2.3.dist-info/METADATA',
      metadata,
    )
    expect(manifest.installedTree).toBe(true)
    const pkg = manifest.components[0]
    expect(pkg?.name).toBe('Some-Package')
    expect(pkg?.version).toBe('1.2.3')
    expect(pkg?.installed).toBe(true)
    expect(pkg?.licenses?.[0]?.id).toBe('MIT')
  })
})

describe('setup.py parser', () => {
  it('extracts install_requires and extras_require via regex', () => {
    const manifest = parseSetupPy(
      'setup.py',
      `from setuptools import setup

setup(
  name="legacy-demo",
  version="1.2.3",
  install_requires=["requests>=2.0", "six==1.16.0"],
  extras_require={"dev": ["pytest==7.0.0"]},
)
`,
    )
    const byName = new Map(manifest.components.map((entry) => [entry.name, entry]))
    expect(manifest.name).toBe('legacy-demo')
    expect(manifest.version).toBe('1.2.3')
    expect(byName.get('requests')?.version).toBe('')
    expect(byName.get('six')?.version).toBe('1.16.0')
    expect(byName.get('pytest')?.dev).toBe(true)
  })
})

describe('requirements.txt malformed input', () => {
  it('rejects merge-damaged requirement lines instead of inventing packages', () => {
    const parsed = parseRequirementsText(
      ['reque><<>>==NOTAVERSION', 'bad >=> 1.0', 'Django (>=3.2,<4.0)', 'requests==2.31.0'].join('\n'),
    )
    expect(parsed.requirements.map((entry) => entry.name)).toEqual(['Django', 'requests'])
  })

  it('keeps normal specifier syntax (extras, markers, hashes, direct URLs)', () => {
    const parsed = parseRequirementsText(
      [
        'uvicorn[standard]>=0.20,<1.0 ; python_version >= "3.9"',
        'pkg===1.0.0 --hash=sha256:abc123',
        'demo @ https://example.test/demo-1.0.whl',
      ].join('\n'),
    )
    expect(parsed.requirements.map((entry) => entry.name)).toEqual(['uvicorn', 'pkg', 'demo'])
    expect(parsed.requirements[0]?.extras).toEqual(['standard'])
  })
})
