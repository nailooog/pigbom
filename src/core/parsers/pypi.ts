/**
 * Python ecosystem parsers.
 *
 * Formats: requirements*.txt (PEP 508 requirements, includes, hashes, markers),
 * poetry.lock, Pipfile.lock, Pipfile, pyproject.toml (PEP 621 / Poetry / uv /
 * PEP 735 dependency groups), uv.lock, setup.cfg, setup.py (regex fallback) and
 * installed `.dist-info/METADATA` fallback.
 */

import type { BomHash, PackageScope } from '@/types'
import type { ParsedManifest } from '../internal-types'
import { basename } from '../path'
import {
  addEdge,
  addWarning,
  asRecord,
  asString,
  cleanVersion,
  componentSource,
  createManifest,
  finalizeManifest,
  isDevScopeName,
  licensesFrom,
  parseDcfHeaders,
  parseJson,
  parseTomlText,
  rawComponent,
  readArray,
  readRecord,
  readString,
  stripExtras,
} from './shared'

/* -------------------------------------------------------------------------- */
/* Requirements parsing (PEP 508 subset)                                       */
/* -------------------------------------------------------------------------- */

export interface PythonRequirement {
  name: string
  extras: string[]
  /** Raw constraint text, e.g. ">=1.0,<2". */
  specifier: string
  /** Concrete version when the requirement is an exact pin. */
  exactVersion: string
  /** Raw requirement text without markers/hashes. */
  raw: string
  /** Environment marker (text after `;`). */
  marker?: string
  /** Direct URL requirement (`name @ https://...`). */
  url?: string
  hashes: BomHash[]
}

export interface ParsedRequirements {
  requirements: PythonRequirement[]
  includes: string[]
  warnings: string[]
}

function stripRequirementComment(line: string): string {
  const trimmed = line.trim()
  if (trimmed.startsWith('#')) return ''
  const comment = trimmed.indexOf(' #')
  return comment === -1 ? trimmed : trimmed.slice(0, comment).trim()
}

function parseHashToken(token: string): BomHash | null {
  const match = /^--hash[= ](?:([a-z0-9]+):)?([0-9a-f]+)$/i.exec(token)
  if (!match) return null
  const alg = (match[1] ?? '').toLowerCase()
  const content = match[2] ?? ''
  const normalized: BomHash['alg'] =
    alg === 'sha256' ? 'sha256' : alg === 'sha512' ? 'sha512' : alg === 'sha1' ? 'sha1' : alg === 'md5' ? 'md5' : 'unknown'
  return { alg: normalized, content }
}

function specsFromConstraint(constraint: string): string {
  return constraint
    .split(',')
    .map((clause) => clause.trim())
    .filter((clause) => /^(===|==|~=|>=|<=|>|<|!=)/.test(clause))
    .join(',')
}

function exactPinFromConstraints(specifier: string): string {
  const clauses = specifier.split(',').map((clause) => clause.trim()).filter(Boolean)
  if (clauses.length !== 1) return ''
  const match = /^(===|==)\s*([A-Za-z0-9._+!-]+)$/.exec(clauses[0] ?? '')
  if (!match) return ''
  const version = match[2] ?? ''
  if (/[xX*]/.test(version)) return ''
  return version
}

/** Parse one requirement line; returns null for structural/option lines. */
export function parseRequirementLine(line: string): { requirement?: PythonRequirement; include?: string } | null {
  const text = stripRequirementComment(line)
  if (!text) return null

  // Option lines: includes are tracked, everything else ignored.
  const includeMatch = /^(?:-r|--requirement|-c|--constraint)[= ]+(.+)$/.exec(text)
  if (includeMatch) return { include: includeMatch[1]?.trim() }
  if (text.startsWith('-')) return null

  // Split hashes (they may appear inline).
  const hashes: BomHash[] = []
  let body = text
  body = body.replace(/--hash[= ]\S+/g, (token) => {
    const hash = parseHashToken(token)
    if (hash) hashes.push(hash)
    return ''
  })
  body = body.trim()
  if (!body) return null

  // Environment markers.
  let marker: string | undefined
  const semicolon = body.indexOf(';')
  if (semicolon !== -1) {
    marker = body.slice(semicolon + 1).trim() || undefined
    body = body.slice(0, semicolon).trim()
  }

  // Direct URL requirement: `name @ https://...`
  let url: string | undefined
  const at = body.indexOf(' @ ')
  if (at !== -1) {
    url = body.slice(at + 3).trim()
    body = body.slice(0, at).trim()
  }

  // Direct URL / VCS requirement lines (`git+https://...#egg=name`).
  if (/^(git\+|git@|https?:\/\/|hg\+|svn\+)/i.test(body)) {
    url = body
    const egg = /[#&]egg=([A-Za-z0-9._-]+)/i.exec(body)
    if (egg?.[1]) {
      body = egg[1]
    } else {
      const withoutFragment = body.split('#')[0] ?? body
      const lastSegment = withoutFragment.replace(/\/+$/, '').split('/').pop() ?? ''
      body = lastSegment.replace(/\.git$/i, '').replace(/\.(zip|tar\.gz|whl)$/i, '')
    }
  }

  // Egg fragment names (`git+...#egg=name`).
  if (!body && url) {
    const egg = /#egg=([A-Za-z0-9._-]+)/.exec(url)
    if (egg?.[1]) body = egg[1]
  }

  const nameMatch = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[([^\]]*)\])?\s*(.*)$/.exec(body)
  if (!nameMatch) return null
  const name = nameMatch[1] ?? ''
  if (!name) return null
  const extras = (nameMatch[2] ?? '')
    .split(',')
    .map((extra) => extra.trim())
    .filter(Boolean)
  const specifierText = (nameMatch[3] ?? '').trim()
  if (specifierText && !isValidSpecifierList(specifierText)) return null
  const constraint = specsFromConstraint(specifierText)
  const exactVersion = exactPinFromConstraints(constraint)
  return {
    requirement: {
      name,
      extras,
      specifier: constraint,
      exactVersion,
      raw: text,
      marker,
      url,
      hashes,
    },
  }
}

/** Parse a requirements-style text file. */
export function parseRequirementsText(text: string): ParsedRequirements {
  const result: ParsedRequirements = { requirements: [], includes: [], warnings: [] }
  const logicalLines: string[] = []
  let current = ''
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trimEnd()
    if (line.endsWith('\\')) {
      current += `${line.slice(0, -1)} `
      continue
    }
    logicalLines.push(`${current}${line}`)
    current = ''
  }
  if (current) logicalLines.push(current)
  for (const line of logicalLines) {
    const parsed = parseRequirementLine(line)
    if (!parsed) continue
    if (parsed.include) {
      result.includes.push(parsed.include)
      continue
    }
    if (parsed.requirement) result.requirements.push(parsed.requirement)
  }
  return result
}

function isDevRequirementsFile(path: string): boolean {
  const name = basename(path).toLowerCase()
  return /(dev|test|tests|testing|lint|ci|docs?|local)/.test(name) || /(dev|test)s?\//.test(path.toLowerCase())
}

/** PEP 440 comparison operators and an acceptably version-shaped token. */
const SPECIFIER_TOKEN = '[A-Za-z0-9][A-Za-z0-9.*+!_-]*'
const SPECIFIER_CLAUSE = `(?:===|==|!=|<=|>=|~=|<|>)\\s*${SPECIFIER_TOKEN}`
const SPECIFIER_LIST = new RegExp(`^\\(?\\s*${SPECIFIER_CLAUSE}(?:\\s*,\\s*${SPECIFIER_CLAUSE})*\\s*\\)?$`)

/**
 * `requirement` specifiers must be a (possibly parenthesised) comma-separated
 * list of PEP 440 comparison clauses. Lines such as `pkg><>=not-a-version` are
 * not requirements — they are usually merge/rebase damage — and must not turn
 * into bogus BOM components.
 */
export function isValidSpecifierList(value: string): boolean {
  return SPECIFIER_LIST.test(value.trim())
}

/** Parse `requirements*.txt` and variants. */
export function parseRequirements(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'pypi', 'requirements.txt')
  const dev = isDevRequirementsFile(path)
  const parsed = parseRequirementsText(text)
  for (const warning of parsed.warnings) addWarning(manifest, warning)
  for (const requirement of parsed.requirements) {
    if (requirement.url) {
      addWarning(manifest, `direct URL requirement for ${requirement.name} was recorded without a version`)
    }
    const component = rawComponent({
      type: 'pypi',
      name: requirement.name,
      version: requirement.exactVersion,
      scope: dev ? 'dev' : 'required',
      direct: true,
      dev,
      optional: false,
      hashes: requirement.hashes,
      source: componentSource(path, 'manifest', { raw: requirement.raw }),
      key: requirement.name,
      extra: {
        ...(requirement.specifier ? { specifier: requirement.specifier } : {}),
        ...(requirement.extras.length > 0 ? { extras: requirement.extras } : {}),
        ...(requirement.marker ? { marker: requirement.marker } : {}),
        ...(requirement.url ? { url: requirement.url } : {}),
      },
    })
    manifest.components.push(component)
  }
  // `-r` includes are covered by discovery: every requirements-style file in
  // the tree (including `requirements/` directories) is parsed independently,
  // so include directives need no path expansion here.
  return finalizeManifest(manifest)
}

/* -------------------------------------------------------------------------- */
/* poetry.lock                                                                 */
/* -------------------------------------------------------------------------- */

function hashesFromPoetryFiles(value: unknown): BomHash[] {
  const hashes: BomHash[] = []
  for (const rawFile of asArrayLoose(value)) {
    const file = asRecord(rawFile)
    if (!file) continue
    const hash = readString(file, 'hash')
    const match = /^([a-z0-9]+):([0-9a-f]+)$/i.exec(hash)
    if (!match) continue
    const alg = (match[1] ?? '').toLowerCase()
    hashes.push({
      alg: alg === 'sha256' ? 'sha256' : alg === 'sha512' ? 'sha512' : alg === 'sha1' ? 'sha1' : alg === 'md5' ? 'md5' : 'unknown',
      content: match[2] ?? '',
    })
  }
  return hashes
}

function asArrayLoose(value: unknown): unknown[] {
  if (Array.isArray(value)) return value
  return value === undefined || value === null ? [] : [value]
}

/** Parse `poetry.lock`. */
export function parsePoetryLock(path: string, text: string): ParsedManifest {
  const root = asRecord(parseTomlText(text))
  if (!root) throw new Error('poetry.lock must be a TOML table')
  const manifest = createManifest(path, 'pypi', 'poetry.lock')
  const packages = asArrayLoose(root.package).filter((value): value is Record<string, unknown> => asRecord(value) !== null) as Record<string, unknown>[]
  const byName = new Map<string, string[]>()
  const packageNames = new Set<string>()
  for (const pkg of packages) {
    const name = readString(pkg, 'name')
    if (!name) continue
    packageNames.add(name.toLowerCase())
    const list = byName.get(name.toLowerCase())
    const key = `${name}@${cleanVersion(pkg.version)}`
    if (list) list.push(key)
    else byName.set(name.toLowerCase(), [key])
  }

  for (const pkg of packages) {
    const name = readString(pkg, 'name')
    const version = cleanVersion(pkg.version)
    if (!name || !version) continue
    const oldCategory = readString(pkg, 'category')
    const categoryDev = oldCategory === 'dev' || oldCategory === 'test'
    const known = oldCategory !== ''
    const optional = pkg.optional === true
    const description = readString(pkg, 'description')
    const pythonVersions = readString(pkg, 'python-versions')
    const depKeys: string[] = []
    const dependencies = readRecord(pkg, 'dependencies')
    if (dependencies) {
      for (const dependencyName of Object.keys(dependencies)) {
        const baseName = stripExtras(dependencyName).toLowerCase()
        if (!packageNames.has(baseName)) continue
        const keys = byName.get(baseName)
        if (!keys || keys.length === 0) continue
        const key = keys[0] as string
        if (!depKeys.includes(key)) depKeys.push(key)
        addEdge(manifest, `${name}@${version}`, key)
      }
    }
    manifest.components.push(
      rawComponent({
        type: 'pypi',
        name,
        version,
        scope: categoryDev ? 'dev' : optional ? 'optional' : 'required',
        direct: false,
        dev: categoryDev,
        optional,
        devKnown: known,
        optionalKnown: true,
        scopeKnown: known,
        hashes: hashesFromPoetryFiles(pkg.files),
        description: description || undefined,
        source: componentSource(path, 'lockfile', { path: `${name}@${version}` }),
        key: `${name}@${version}`,
        depKeys,
        extra: pythonVersions ? { pythonVersions } : undefined,
      }),
    )
  }
  return finalizeManifest(manifest)
}

/* -------------------------------------------------------------------------- */
/* Pipfile / Pipfile.lock                                                      */
/* -------------------------------------------------------------------------- */

interface PipfileEntry {
  name: string
  version: string
  dev: boolean
  specifier: string
  hashes: BomHash[]
}

function pipfileLockEntries(root: Record<string, unknown>): PipfileEntry[] {
  const entries: PipfileEntry[] = []
  for (const [section, dev] of [
    ['default', false],
    ['develop', true],
  ] as const) {
    const group = readRecord(root, section)
    if (!group) continue
    for (const [name, rawValue] of Object.entries(group)) {
      const record = asRecord(rawValue)
      if (!record) continue
      const rawVersion = readString(record, 'version')
      const specifier = rawVersion.replace(/^==/, '')
      const exact = /^[A-Za-z0-9._+!-]+$/.test(specifier) && specifier !== '*' ? specifier : ''
      const hashes: BomHash[] = []
      for (const rawHash of readArray(record, 'hashes')) {
        const match = /^([a-z0-9]+):([0-9a-f]+)$/i.exec(asString(rawHash))
        if (!match) continue
        const alg = (match[1] ?? '').toLowerCase()
        hashes.push({
          alg: alg === 'sha256' ? 'sha256' : alg === 'sha512' ? 'sha512' : alg === 'sha1' ? 'sha1' : alg === 'md5' ? 'md5' : 'unknown',
          content: match[2] ?? '',
        })
      }
      entries.push({ name, version: exact, dev, specifier: rawVersion, hashes })
    }
  }
  return entries
}

/** Parse `Pipfile.lock`. */
export function parsePipfileLock(path: string, text: string): ParsedManifest {
  const root = asRecord(parseJson(text))
  if (!root) throw new Error('Pipfile.lock must contain a JSON object')
  const manifest = createManifest(path, 'pypi', 'Pipfile.lock')
  for (const entry of pipfileLockEntries(root)) {
    manifest.components.push(
      rawComponent({
        type: 'pypi',
        name: entry.name,
        version: entry.version,
        scope: entry.dev ? 'dev' : 'required',
        direct: true,
        dev: entry.dev,
        optional: false,
        licenses: [],
        hashes: entry.hashes,
        source: componentSource(path, 'lockfile', { raw: entry.specifier || undefined }),
        key: entry.name,
      }),
    )
  }
  return finalizeManifest(manifest)
}

/** Parse `Pipfile` (direct requirements with ranges). */
export function parsePipfile(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'pypi', 'Pipfile')
  const root = asRecord(parseTomlText(text))
  if (!root) return finalizeManifest(manifest)
  for (const [section, dev] of [
    ['packages', false],
    ['dev-packages', true],
  ] as const) {
    const group = readRecord(root, section)
    if (!group) continue
    for (const [name, rawValue] of Object.entries(group)) {
      const specifier =
        typeof rawValue === 'string'
          ? rawValue
          : asRecord(rawValue)
            ? readString(asRecord(rawValue) ?? {}, 'version')
            : ''
      const constraint = specsFromConstraint(specifier.replace(/^\*$/, ''))
      const version = exactPinFromConstraints(constraint)
      manifest.components.push(
        rawComponent({
          type: 'pypi',
          name,
          version,
          scope: dev ? 'dev' : 'required',
          direct: true,
          dev,
          optional: false,
          source: componentSource(path, 'manifest', { raw: specifier || '*' }),
          key: name,
          extra: constraint ? { specifier: constraint } : undefined,
        }),
      )
    }
  }
  return finalizeManifest(manifest)
}

/* -------------------------------------------------------------------------- */
/* pyproject.toml                                                              */
/* -------------------------------------------------------------------------- */

function addPyprojectRequirement(
  manifest: ParsedManifest,
  rawLine: string,
  scope: PackageScope,
  dev: boolean,
  groupName?: string,
): void {
  const parsed = parseRequirementLine(rawLine)
  const requirement = parsed?.requirement
  if (!requirement) return
  manifest.components.push(
    rawComponent({
      type: 'pypi',
      name: requirement.name,
      version: requirement.exactVersion,
      scope,
      direct: true,
      dev,
      optional: scope === 'optional',
      source: componentSource(manifest.path, 'manifest', { raw: requirement.raw }),
      key: `${groupName ?? 'project'}:${requirement.name}`,
      extra: {
        ...(requirement.specifier ? { specifier: requirement.specifier } : {}),
        ...(requirement.extras.length > 0 ? { extras: requirement.extras } : {}),
        ...(groupName ? { group: groupName } : {}),
        ...(requirement.url ? { url: requirement.url } : {}),
      },
    }),
  )
}

interface PoetryDependencyEntry {
  name: string
  raw: string
  version: string
  optional: boolean
  local: boolean
}

/** Poetry treats a bare version as an exact pin; other constraints are ranges. */
function poetryExactVersion(version: string): string {
  const trimmed = version.trim()
  if (/^\d+(\.\d+){0,2}$/.test(trimmed)) return trimmed
  return exactPinFromConstraints(specsFromConstraint(trimmed))
}

function readPoetryDependency(name: string, value: unknown): PoetryDependencyEntry {
  if (typeof value === 'string') {
    return {
      name,
      raw: value,
      version: poetryExactVersion(value),
      optional: false,
      local: false,
    }
  }
  const record = asRecord(value) ?? {}
  const version = readString(record, 'version')
  const local = readString(record, 'path') !== ''
  return {
    name,
    raw: version || readString(record, 'git') || readString(record, 'url') || '*',
    version: poetryExactVersion(version),
    optional: record.optional === true,
    local,
  }
}

/** Parse `pyproject.toml` (PEP 621, Poetry, uv, PEP 735 groups). */
export function parsePyproject(path: string, text: string): ParsedManifest {
  const root = asRecord(parseTomlText(text))
  if (!root) throw new Error('pyproject.toml must be a TOML table')
  const project = readRecord(root, 'project')
  const manifest = createManifest(path, 'pypi', 'pyproject.toml', {
    name: project ? readString(project, 'name') || undefined : undefined,
    version: project ? cleanVersion(project.version) || undefined : undefined,
  })

  // PEP 621 [project]
  if (project) {
    for (const rawDependency of readArray(project, 'dependencies')) {
      addPyprojectRequirement(manifest, asString(rawDependency), 'required', false)
    }
    const optionalDependencies = readRecord(project, 'optional-dependencies')
    if (optionalDependencies) {
      for (const [groupName, rawList] of Object.entries(optionalDependencies)) {
        const dev = isDevScopeName(groupName)
        for (const rawDependency of asArrayLoose(rawList)) {
          addPyprojectRequirement(manifest, asString(rawDependency), dev ? 'dev' : 'optional', dev, groupName)
        }
      }
    }
  }

  // [tool.poetry]
  const tool = readRecord(root, 'tool')
  const poetry = tool ? readRecord(tool, 'poetry') : null
  if (poetry) {
    if (!manifest.name) manifest.name = readString(poetry, 'name') || undefined
    if (!manifest.version) manifest.version = cleanVersion(poetry.version) || undefined
    const mainDeps = readRecord(poetry, 'dependencies')
    if (mainDeps) {
      for (const [name, value] of Object.entries(mainDeps)) {
        if (name.toLowerCase() === 'python') continue
        const dependency = readPoetryDependency(name, value)
        if (dependency.local) {
          addWarning(manifest, `skipped local Poetry dependency "${name}"`)
          continue
        }
        manifest.components.push(
          rawComponent({
            type: 'pypi',
            name: dependency.name,
            version: dependency.version,
            scope: dependency.optional ? 'optional' : 'required',
            direct: true,
            dev: false,
            optional: dependency.optional,
            source: componentSource(path, 'manifest', { raw: dependency.raw }),
            key: `poetry:${dependency.name}`,
          }),
        )
      }
    }
    for (const [field, dev] of [
      ['dev-dependencies', true],
    ] as const) {
      const dependencies = readRecord(poetry, field)
      if (!dependencies) continue
      for (const [name, value] of Object.entries(dependencies)) {
        const dependency = readPoetryDependency(name, value)
        if (dependency.local) continue
        manifest.components.push(
          rawComponent({
            type: 'pypi',
            name: dependency.name,
            version: dependency.version,
            scope: 'dev',
            direct: true,
            dev,
            optional: false,
            source: componentSource(path, 'manifest', { raw: dependency.raw }),
            key: `poetry-dev:${dependency.name}`,
          }),
        )
      }
    }
    const groups = readRecord(poetry, 'group')
    if (groups) {
      for (const [groupName, rawGroup] of Object.entries(groups)) {
        const group = asRecord(rawGroup)
        if (!group) continue
        const dependencies = readRecord(group, 'dependencies')
        if (!dependencies) continue
        const dev = isDevScopeName(groupName)
        for (const [name, value] of Object.entries(dependencies)) {
          const dependency = readPoetryDependency(name, value)
          if (dependency.local) continue
          manifest.components.push(
            rawComponent({
              type: 'pypi',
              name: dependency.name,
              version: dependency.version,
              scope: dev ? 'dev' : 'optional',
              direct: true,
              dev,
              optional: !dev,
              source: componentSource(path, 'manifest', { raw: dependency.raw }),
              key: `poetry-group:${groupName}:${dependency.name}`,
              extra: { group: groupName },
            }),
          )
        }
      }
    }
    const poetryWorkspace = readRecord(poetry, 'workspace')
    if (poetryWorkspace) manifest.monorepoTools = ['uv-workspace']
  }

  // PEP 735 [dependency-groups]
  const dependencyGroups = readRecord(root, 'dependency-groups')
  if (dependencyGroups) {
    for (const [groupName, rawList] of Object.entries(dependencyGroups)) {
      const dev = isDevScopeName(groupName)
      for (const rawDependency of asArrayLoose(rawList)) {
        if (typeof rawDependency !== 'string') continue
        addPyprojectRequirement(manifest, rawDependency, dev ? 'dev' : 'optional', dev, groupName)
      }
    }
  }

  // [tool.uv] workspace members
  const uv = tool ? readRecord(tool, 'uv') : null
  const uvWorkspace = uv ? readRecord(uv, 'workspace') : null
  if (uvWorkspace) {
    manifest.monorepoTools = ['uv-workspace']
    const members = readArray(uvWorkspace, 'members')
    if (members.length > 1 && !manifest.monorepoTools.includes('uv-workspace')) {
      manifest.monorepoTools.push('uv-workspace')
    }
  }

  return finalizeManifest(manifest)
}

/* -------------------------------------------------------------------------- */
/* uv.lock                                                                     */
/* -------------------------------------------------------------------------- */

interface UvPackage {
  name: string
  version: string
  local: boolean
  devDependencies: string[]
  dependencies: string[]
  optionalDependencies: Map<string, string[]>
  registry: boolean
}

/** Parse `uv.lock`. */
export function parseUvLock(path: string, text: string): ParsedManifest {
  const root = asRecord(parseTomlText(text))
  if (!root) throw new Error('uv.lock must be a TOML table')
  const manifest = createManifest(path, 'pypi', 'uv.lock')
  const packages: UvPackage[] = []
  for (const rawPackage of asArrayLoose(root.package)) {
    const pkg = asRecord(rawPackage)
    if (!pkg) continue
    const name = readString(pkg, 'name')
    const version = cleanVersion(pkg.version)
    if (!name) continue
    const source = asRecord(pkg.source) ?? {}
    const local =
      'editable' in source || 'virtual' in source || 'directory' in source || 'path' in source
    const registry = 'registry' in source
    const dependencies: string[] = []
    for (const rawDependency of asArrayLoose(pkg.dependencies)) {
      const dependency = asRecord(rawDependency)
      if (dependency) {
        const dependencyName = readString(dependency, 'name')
        if (dependencyName) dependencies.push(dependencyName)
      } else if (typeof rawDependency === 'string') {
        dependencies.push(rawDependency)
      }
    }
    const devDependencies: string[] = []
    for (const rawDependency of asArrayLoose(pkg['dev-dependencies'])) {
      if (typeof rawDependency === 'string') devDependencies.push(rawDependency)
      else {
        const dependency = asRecord(rawDependency)
        const dependencyName = dependency ? readString(dependency, 'name') : ''
        if (dependencyName) devDependencies.push(dependencyName)
      }
    }
    const optionalDependencies = new Map<string, string[]>()
    const optional = readRecord(pkg, 'optional-dependencies')
    if (optional) {
      for (const [groupName, rawList] of Object.entries(optional)) {
        const names: string[] = []
        for (const rawDependency of asArrayLoose(rawList)) {
          const dependency = asRecord(rawDependency)
          const dependencyName = dependency ? readString(dependency, 'name') : asString(rawDependency)
          if (dependencyName) names.push(dependencyName)
        }
        optionalDependencies.set(groupName, names)
      }
    }
    packages.push({ name, version, local, devDependencies, dependencies, optionalDependencies, registry })
  }

  const byName = new Map<string, UvPackage[]>()
  for (const pkg of packages) {
    const list = byName.get(pkg.name.toLowerCase())
    if (list) list.push(pkg)
    else byName.set(pkg.name.toLowerCase(), [pkg])
  }
  const resolve = (name: string): UvPackage | null => {
    const candidates = byName.get(name.toLowerCase())
    if (!candidates || candidates.length === 0) return null
    // Multiple resolution forks: prefer the registry package with the highest version.
    let best: UvPackage | null = null
    for (const candidate of candidates) {
      if (!best || (candidate.registry && !best.registry)) {
        best = candidate
        continue
      }
      if (candidate.registry === best.registry && candidate.version > best.version) best = candidate
    }
    return best
  }

  const roots = packages.filter((pkg) => pkg.local)
  if (roots.length > 1) manifest.monorepoTools = ['uv-workspace']
  const directFlags = new Map<UvPackage, PackageScope>()
  for (const rootPackage of roots) {
    for (const dependencyName of rootPackage.dependencies) {
      const target = resolve(dependencyName)
      if (target) directFlags.set(target, 'required')
    }
    for (const dependencyName of rootPackage.devDependencies) {
      const target = resolve(dependencyName)
      if (target && !directFlags.has(target)) directFlags.set(target, 'dev')
    }
    for (const [groupName, names] of rootPackage.optionalDependencies) {
      const scope: PackageScope = isDevScopeName(groupName) ? 'dev' : 'optional'
      for (const dependencyName of names) {
        const target = resolve(dependencyName)
        if (target && !directFlags.has(target)) directFlags.set(target, scope)
      }
    }
  }

  const productionReachable = new Set<UvPackage>()
  const devReachable = new Set<UvPackage>()
  const walk = (starts: UvPackage[], visited: Set<UvPackage>): void => {
    const queue = [...starts]
    while (queue.length > 0) {
      const current = queue.pop()
      if (!current || visited.has(current)) continue
      visited.add(current)
      for (const dependencyName of current.dependencies) {
        const target = resolve(dependencyName)
        if (target && !visited.has(target)) queue.push(target)
      }
    }
  }
  walk(
    [...directFlags.entries()].filter(([, scope]) => scope !== 'dev').map(([pkg]) => pkg),
    productionReachable,
  )
  walk(
    [...directFlags.entries()].filter(([, scope]) => scope === 'dev').map(([pkg]) => pkg),
    devReachable,
  )

  const keyOf = (pkg: UvPackage): string => `${pkg.name}@${pkg.version}`
  for (const pkg of packages) {
    if (pkg.local || !pkg.registry || !pkg.version) continue
    const directScope = directFlags.get(pkg)
    const dev =
      directScope === 'dev' || (!productionReachable.has(pkg) && devReachable.has(pkg))
    const optional = directScope === 'optional'
    const scope: PackageScope = dev ? 'dev' : optional ? 'optional' : 'required'
    const depKeys: string[] = []
    for (const dependencyName of pkg.dependencies) {
      const target = resolve(dependencyName)
      if (!target || target.local) continue
      const targetKey = keyOf(target)
      if (!depKeys.includes(targetKey)) depKeys.push(targetKey)
      addEdge(manifest, keyOf(pkg), targetKey)
    }
    manifest.components.push(
      rawComponent({
        type: 'pypi',
        name: pkg.name,
        version: pkg.version,
        scope,
        direct: directScope !== undefined,
        dev,
        optional,
        source: componentSource(path, 'lockfile', { path: keyOf(pkg) }),
        key: keyOf(pkg),
        depKeys,
      }),
    )
  }
  return finalizeManifest(manifest)
}

/* -------------------------------------------------------------------------- */
/* setup.cfg / setup.py                                                        */
/* -------------------------------------------------------------------------- */

interface IniSection {
  [key: string]: string
}

function parseIni(text: string): Record<string, IniSection> {
  const sections: Record<string, IniSection> = {}
  let current = ''
  let lastKey: string | null = null
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trimEnd()
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue
    const section = /^\[([^\]]+)\]$/.exec(trimmed)
    if (section) {
      current = section[1] ?? ''
      sections[current] = {}
      lastKey = null
      continue
    }
    if (rawLine.startsWith(' ') || rawLine.startsWith('\t')) {
      const sectionRecord = sections[current]
      if (lastKey && sectionRecord) {
        sectionRecord[lastKey] = `${sectionRecord[lastKey] ?? ''}\n${trimmed}`
      }
      continue
    }
    const match = /^([^=:]+)[=:]\s*(.*)$/.exec(trimmed)
    if (!match) continue
    const key = (match[1] ?? '').trim().toLowerCase()
    const sectionRecord = sections[current] ?? {}
    sections[current] = sectionRecord
    sectionRecord[key] = match[2] ?? ''
    lastKey = key
  }
  return sections
}

function multiValue(value: string | undefined): string[] {
  if (!value) return []
  return value
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#'))
}

/** Parse `setup.cfg` (best effort). */
export function parseSetupCfg(path: string, text: string): ParsedManifest {
  const sections = parseIni(text)
  const manifest = createManifest(path, 'pypi', 'setup.cfg', {
    name: sections.metadata?.name?.trim() || undefined,
    version: cleanVersion(sections.metadata?.version ?? '') || undefined,
  })
  const installRequires = multiValue(sections.options?.install_requires)
  for (const requirement of installRequires) {
    addPyprojectRequirement(manifest, requirement, 'required', false, 'install_requires')
  }
  const extras = sections['options.extras_require']
  if (extras) {
    for (const [groupName, value] of Object.entries(extras)) {
      const dev = isDevScopeName(groupName)
      for (const requirement of multiValue(value)) {
        addPyprojectRequirement(manifest, requirement, dev ? 'dev' : 'optional', dev, groupName)
      }
    }
  }
  return finalizeManifest(manifest)
}

/** Parse `setup.py` with a tolerant regex fallback. */
export function parseSetupPy(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'pypi', 'setup.py')
  const name = /name\s*=\s*['"]([^'"]+)['"]/.exec(text)
  const version = /version\s*=\s*['"]([^'"]+)['"]/.exec(text)
  if (name?.[1]) manifest.name = name[1]
  if (version?.[1]) manifest.version = cleanVersion(version[1])
  const requiresBlocks = [
    ...text.matchAll(/install_requires\s*=\s*\[([\s\S]*?)\]/g),
  ]
  for (const match of requiresBlocks) {
    const body = match[1] ?? ''
    for (const raw of body.matchAll(/['"]([^'"]+)['"]/g)) {
      const requirement = raw[1] ?? ''
      if (/^[A-Za-z0-9]/.test(requirement)) {
        addPyprojectRequirement(manifest, requirement, 'required', false, 'install_requires')
      }
    }
  }
  const extrasBlocks = [...text.matchAll(/extras_require\s*=\s*\{([\s\S]*?)\}/g)]
  for (const match of extrasBlocks) {
    const body = match[1] ?? ''
    for (const groupMatch of body.matchAll(/['"]([^'"]+)['"]\s*:\s*\[([\s\S]*?)\]/g)) {
      const groupName = groupMatch[1] ?? ''
      const dev = isDevScopeName(groupName)
      for (const raw of (groupMatch[2] ?? '').matchAll(/['"]([^'"]+)['"]/g)) {
        addPyprojectRequirement(manifest, raw[1] ?? '', dev ? 'dev' : 'optional', dev, groupName)
      }
    }
  }
  return finalizeManifest(manifest)
}

/* -------------------------------------------------------------------------- */
/* Installed .dist-info metadata                                               */
/* -------------------------------------------------------------------------- */

/** Parse an installed Python `METADATA` / `PKG-INFO` file. */
export function parseInstalledPythonMetadata(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'pypi', 'dist-info', { installedTree: true })
  const headers = parseDcfHeaders(text)
  const name = headers.name?.[0]?.trim() ?? ''
  const version = cleanVersion(headers.version?.[0] ?? '')
  if (!name) {
    addWarning(manifest, 'installed Python metadata has no Name field')
    return finalizeManifest(manifest)
  }
  if (!version) addWarning(manifest, `installed package "${name}" has no Version field`)
  const license = headers['license-expression']?.[0] ?? headers.license?.[0] ?? ''
  manifest.components.push(
    rawComponent({
      type: 'pypi',
      name,
      version,
      scope: 'unknown',
      direct: false,
      dev: false,
      optional: false,
      scopeKnown: false,
      devKnown: false,
      optionalKnown: false,
      licenses: licensesFrom(license),
      description: headers.summary?.[0]?.trim() || undefined,
      homepage: headers['home-page']?.[0]?.trim() || undefined,
      source: componentSource(path, 'installed-tree', { path }),
      installed: true,
      key: path,
      extra: {
        requiresDist: (headers['requires-dist'] ?? []).map((line) => line.split(';')[0]?.trim() ?? line),
      },
    }),
  )
  return finalizeManifest(manifest)
}

