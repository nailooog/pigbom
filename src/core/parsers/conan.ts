/**
 * C/C++ ecosystem parsers: Conan (`conan.lock` JSON, `conanfile.txt`,
 * `conanfile.py` best-effort) and vcpkg (`vcpkg.json`).
 */

import type { PackageScope } from '@/types'
import type { ParsedManifest } from '../internal-types'
import {
  addEdge,
  addWarning,
  asRecord,
  cleanVersion,
  componentSource,
  createManifest,
  finalizeManifest,
  parseJson,
  rawComponent,
  readString,
} from './shared'

/* -------------------------------------------------------------------------- */
/* Conan                                                                       */
/* -------------------------------------------------------------------------- */

export interface ConanRef {
  name: string
  version: string
  userChannel?: string
}

/** Parse a Conan reference such as `zlib/1.2.11#rrev%timestamp@user/channel`. */
export function parseConanRef(value: string): ConanRef | null {
  let text = value.trim()
  if (!text) return null
  // Strip recipe revision / timestamp suffixes.
  const hashIndex = text.indexOf('#')
  if (hashIndex !== -1) text = text.slice(0, hashIndex)
  const atIndex = text.indexOf('@')
  let userChannel: string | undefined
  if (atIndex !== -1) {
    userChannel = text.slice(atIndex + 1) || undefined
    text = text.slice(0, atIndex)
  }
  const slash = text.indexOf('/')
  if (slash <= 0) return null
  const name = text.slice(0, slash).trim()
  const version = cleanVersion(text.slice(slash + 1))
  if (!name) return null
  const ref: ConanRef = { name, version }
  if (userChannel) ref.userChannel = userChannel
  return ref
}

interface ConanNode {
  ref: ConanRef
  key: string
  requires: string[]
  buildRequires: string[]
}

function collectConanLockNodes(root: Record<string, unknown>): {
  nodes: ConanNode[]
  rootRequires: string[]
  rootBuildRequires: string[]
} {
  const nodes: ConanNode[] = []
  const graph = asRecord(root.graph_lock)
  if (graph) {
    const rawNodes = asRecord(graph.nodes)
    if (rawNodes) {
      for (const [rawKey, rawNode] of Object.entries(rawNodes)) {
        const node = asRecord(rawNode)
        if (!node) continue
        const refString = readString(node, 'ref')
        const ref = parseConanRef(refString)
        if (!ref) continue
        nodes.push({
          ref,
          key: rawKey,
          requires: asStringList(node.requires),
          buildRequires: asStringList(node.build_requires),
        })
      }
    }
  }
  const requires = asStringList(root.requires)
  const buildRequires = asStringList(root.build_requires)
  if (nodes.length === 0) {
    for (const refString of [...requires, ...buildRequires]) {
      const ref = parseConanRef(refString)
      if (ref && !nodes.some((node) => node.key === `${ref.name}/${ref.version}`)) {
        nodes.push({ ref, key: `${ref.name}/${ref.version}`, requires: [], buildRequires: [] })
      }
    }
  }
  const rootNode = nodes.find((node) => node.key === '0')
  return {
    nodes,
    rootRequires: rootNode ? rootNode.requires : requires,
    rootBuildRequires: rootNode ? rootNode.buildRequires : buildRequires,
  }
}

function asStringList(value: unknown): string[] {
  if (!Array.isArray(value)) return []
  return value.filter((entry): entry is string => typeof entry === 'string')
}

/** Parse `conan.lock`. */
export function parseConanLock(path: string, text: string): ParsedManifest {
  const root = asRecord(parseJson(text))
  if (!root) throw new Error('conan.lock must contain a JSON object')
  const manifest = createManifest(path, 'conan', 'conan.lock')
  const { nodes, rootRequires, rootBuildRequires } = collectConanLockNodes(root)
  if (nodes.length === 0) {
    addWarning(manifest, 'conan.lock contains no resolvable references')
    return finalizeManifest(manifest)
  }
  const keyOf = (ref: ConanRef): string => `${ref.name}/${ref.version}`
  const directRefs = new Set(
    [...rootRequires, ...rootBuildRequires]
      .map((refString) => parseConanRef(refString))
      .filter((ref): ref is ConanRef => ref !== null)
      .map(keyOf),
  )
  const buildRefs = new Set(
    rootBuildRequires
      .map((refString) => parseConanRef(refString))
      .filter((ref): ref is ConanRef => ref !== null)
      .map(keyOf),
  )
  const byKey = new Map<string, ConanNode>()
  for (const node of nodes) {
    const key = keyOf(node.ref)
    if (!byKey.has(key)) byKey.set(key, node)
  }

  const edges: Array<{ from: string; to: string }> = []
  for (const node of nodes) {
    const key = keyOf(node.ref)
    const depKeys: string[] = []
    for (const refString of [...node.requires, ...node.buildRequires]) {
      const parsed = parseConanRef(refString)
      if (!parsed) continue
      const targetKey = keyOf(parsed)
      if (!byKey.has(targetKey) || targetKey === key) continue
      if (!depKeys.includes(targetKey)) depKeys.push(targetKey)
      edges.push({ from: key, to: targetKey })
    }
    manifest.components.push(
      rawComponent({
        type: 'conan',
        name: node.ref.name,
        version: node.ref.version,
        scope: buildRefs.has(key) ? 'build' : 'required',
        direct: directRefs.has(key),
        dev: false,
        optional: false,
        devKnown: false,
        optionalKnown: false,
        source: componentSource(path, 'lockfile', { path: key }),
        key,
        depKeys,
        extra: node.ref.userChannel ? { userChannel: node.ref.userChannel } : undefined,
      }),
    )
  }
  // Components are emitted per node; duplicate recipe revisions collapse by key.
  const seenKeys = new Set<string>()
  manifest.components = manifest.components.filter((component) => {
    if (seenKeys.has(component.key ?? '')) return false
    seenKeys.add(component.key ?? '')
    return true
  })
  for (const edge of edges) {
    if (edge.from !== edge.to) addEdge(manifest, edge.from, edge.to)
  }
  return finalizeManifest(manifest)
}

/** Parse `conanfile.txt`. */
export function parseConanfileTxt(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'conan', 'conanfile.txt')
  let section = ''
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith('#') || line.startsWith(';')) continue
    const sectionMatch = /^\[([^\]]+)\]$/.exec(line)
    if (sectionMatch) {
      section = (sectionMatch[1] ?? '').toLowerCase()
      continue
    }
    const isRequires = section === 'requires' || section === 'build_requires' || section === 'tool_requires' || section === 'test_requires'
    if (!isRequires) continue
    const ref = parseConanRef(line)
    if (!ref) continue
    const scope: PackageScope =
      section === 'build_requires' || section === 'tool_requires' ? 'build' : 'required'
    manifest.components.push(
      rawComponent({
        type: 'conan',
        name: ref.name,
        version: ref.version,
        scope,
        direct: true,
        dev: section === 'test_requires',
        optional: false,
        source: componentSource(path, 'manifest', { raw: line }),
        key: `${ref.name}/${ref.version}`,
      }),
    )
  }
  return finalizeManifest(manifest)
}

/** Parse `conanfile.py` (regex fallback). */
export function parseConanfilePy(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'conan', 'conanfile.py')
  const patterns: Array<{ regex: RegExp; scope: PackageScope; dev: boolean }> = [
    { regex: /self\.requires\s*\(\s*["']([^"']+)["']/g, scope: 'required', dev: false },
    { regex: /self\.tool_requires\s*\(\s*["']([^"']+)["']/g, scope: 'build', dev: false },
    { regex: /self\.build_requires\s*\(\s*["']([^"']+)["']/g, scope: 'build', dev: false },
    { regex: /self\.test_requires\s*\(\s*["']([^"']+)["']/g, scope: 'test', dev: true },
  ]
  for (const { regex, scope, dev } of patterns) {
    for (const match of text.matchAll(regex)) {
      const ref = parseConanRef(match[1] ?? '')
      if (!ref) continue
      manifest.components.push(
        rawComponent({
          type: 'conan',
          name: ref.name,
          version: ref.version,
          scope,
          direct: true,
          dev,
          optional: false,
          source: componentSource(path, 'manifest', { raw: match[1] ?? '' }),
          key: `${ref.name}/${ref.version}`,
        }),
      )
    }
  }
  return finalizeManifest(manifest)
}
