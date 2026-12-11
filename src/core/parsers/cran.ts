/**
 * R ecosystem parsers: renv.lock (resolved package graph) and DESCRIPTION
 * (direct dependency declarations).
 */

import type { ParsedManifest } from '../internal-types'
import {
  addEdge,
  addWarning,
  asRecord,
  asString,
  cleanVersion,
  componentSource,
  createManifest,
  finalizeManifest,
  hashFromHex,
  parseDcfHeaders,
  parseJson,
  rawComponent,
  readRecord,
  readString,
} from './shared'

/** Parse `renv.lock`. */
export function parseRenvLock(path: string, text: string): ParsedManifest {
  const root = asRecord(parseJson(text))
  if (!root) throw new Error('renv.lock must contain a JSON object')
  const manifest = createManifest(path, 'cran', 'renv.lock')
  const packages = readRecord(root, 'Packages')
  if (!packages) {
    addWarning(manifest, 'renv.lock has no Packages section')
    return finalizeManifest(manifest)
  }
  const names = new Map<string, string>()
  for (const [name, rawPackage] of Object.entries(packages)) {
    const pkg = asRecord(rawPackage)
    if (!pkg) continue
    const version = cleanVersion(pkg.Version)
    if (!names.has(name)) names.set(name, version)
  }
  for (const [name, rawPackage] of Object.entries(packages)) {
    const pkg = asRecord(rawPackage)
    if (!pkg) continue
    const version = cleanVersion(pkg.Version)
    const repository = readString(pkg, 'Repository') || readString(pkg, 'Source')
    const requirements: string[] = []
    if (Array.isArray(pkg.Requirements)) {
      for (const requirement of pkg.Requirements) {
        const dependencyName = asString(requirement).trim()
        if (dependencyName && names.has(dependencyName)) requirements.push(dependencyName)
      }
    }
    const hash = hashFromHex(readString(pkg, 'Hash'))
    for (const dependencyName of requirements) {
      addEdge(manifest, name, dependencyName)
    }
    manifest.components.push(
      rawComponent({
        type: 'cran',
        name,
        version,
        scope: 'required',
        direct: false,
        dev: false,
        optional: false,
        devKnown: false,
        optionalKnown: false,
        scopeKnown: false,
        hashes: hash ? [hash] : [],
        source: componentSource(path, 'lockfile', {
          path: name,
          raw: repository || undefined,
        }),
        key: name,
        depKeys: requirements,
        extra: repository ? { repository } : undefined,
      }),
    )
  }
  return finalizeManifest(manifest)
}

/** Parse an R package `DESCRIPTION` file (DCF format). */
export function parseCranDescription(path: string, text: string): ParsedManifest {
  const headers = parseDcfHeaders(text)
  const packageName = headers.package?.[0]?.trim() ?? ''
  const version = cleanVersion(headers.version?.[0] ?? '')
  const manifest = createManifest(path, 'cran', 'DESCRIPTION', {
    name: packageName || undefined,
    version: version || undefined,
  })
  if (!packageName) {
    addWarning(manifest, 'DESCRIPTION file has no Package field')
    return finalizeManifest(manifest)
  }
  const declaredFields = ['depends', 'imports', 'linkingto', 'suggests', 'enhances'] as const
  for (const field of declaredFields) {
    const values = headers[field] ?? []
    for (const rawValue of values) {
      for (const requirement of rawValue.split(',')) {
        const parsed = /^\s*([A-Za-z0-9._]+)\s*(?:\(([^)]+)\))?\s*$/.exec(requirement)
        if (!parsed) continue
        const name = parsed[1] ?? ''
        if (!name || name === 'R' || name === packageName) continue
        const constraint = (parsed[2] ?? '').trim()
        const exact = /^==\s*([A-Za-z0-9._-]+)$/.exec(constraint)?.[1] ?? ''
        const dev = field === 'suggests' || field === 'enhances'
        manifest.components.push(
          rawComponent({
            type: 'cran',
            name,
            version: exact,
            // Suggested / enhancing packages are optional, not build requirements.
            scope: dev ? 'optional' : 'required',
            direct: true,
            dev: false,
            optional: dev,
            source: componentSource(path, 'manifest', { raw: constraint || undefined }),
            key: `${field}:${name}`,
          }),
        )
      }
    }
  }
  return finalizeManifest(manifest)
}
