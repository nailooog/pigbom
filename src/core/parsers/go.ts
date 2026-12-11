/**
 * Go ecosystem parsers: go.mod (build list incl. indirect + replace),
 * go.sum (hash enrichment; versions not in go.mod are support-only) and
 * vendor/modules.txt (installed-tree fallback with `## explicit` dev/root info).
 */

import type { BomHash } from '@/types'
import type { ParsedManifest, RawComponent } from '../internal-types'
import { splitGolangModulePath } from '../purl'
import {
  addWarning,
  componentSource,
  createManifest,
  finalizeManifest,
  rawComponent,
  cleanVersion,
} from './shared'

function goModuleParts(modulePath: string): { namespace?: string; name: string } {
  return splitGolangModulePath(modulePath)
}

function stripGoComment(line: string): { code: string; comment: string } {
  const index = line.indexOf('//')
  if (index === -1) return { code: line, comment: '' }
  return { code: line.slice(0, index), comment: line.slice(index + 2) }
}

interface Replacement {
  newPath?: string
  newVersion?: string
  local: boolean
}

const BLOCK_EXCLUDED = new Set(['require', 'replace', 'exclude', 'retract'])

/** Parse `go.mod`. */
export function parseGoMod(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'golang', 'go.mod')
  const requirements: Array<{ modulePath: string; version: string; indirect: boolean }> = []
  const replacements = new Map<string, Replacement>()
  let block: string | null = null

  for (const rawLine of text.split(/\r?\n/)) {
    const trimmed = rawLine.trim()
    if (!trimmed || trimmed.startsWith('//')) continue
    const { code, comment } = stripGoComment(trimmed)
    const line = code.trim()
    if (!line) continue

    if (block) {
      if (line === ')') {
        block = null
        continue
      }
      if (block === 'require') {
        const match = /^(\S+)\s+(\S+)(?:\s+(\S+))?$/.exec(line)
        if (match) {
          requirements.push({
            modulePath: match[1] ?? '',
            version: cleanVersion(match[2] ?? ''),
            indirect: comment.includes('indirect'),
          })
        }
        continue
      }
      if (block === 'replace') {
        addReplacement(replacements, line)
        continue
      }
      continue
    }

    if (line === 'module' || line.startsWith('module ')) {
      const moduleMatch = /^module\s+(\S+)/.exec(line)
      if (moduleMatch?.[1]) {
        const modulePath = moduleMatch[1].replace(/^"|"$/g, '')
        const parts = goModuleParts(modulePath)
        manifest.name = parts.name || modulePath
        manifest.version = undefined
      }
      continue
    }
    if (line === 'go' || line.startsWith('go ')) continue
    const blockMatch = /^(\w+)\s*\($/.exec(line)
    if (blockMatch && BLOCK_EXCLUDED.has(blockMatch[1] ?? '')) {
      block = blockMatch[1] ?? null
      continue
    }
    const requireMatch = /^require\s+(\S+)\s+(\S+)(?:\s+(\S+))?$/.exec(line)
    if (requireMatch) {
      requirements.push({
        modulePath: requireMatch[1] ?? '',
        version: cleanVersion(requireMatch[2] ?? ''),
        indirect: comment.includes('indirect'),
      })
      continue
    }
    if (line.startsWith('replace ')) {
      addReplacement(replacements, line.slice('replace '.length))
    }
  }

  const seen = new Set<string>()
  for (const requirement of requirements) {
    if (!requirement.modulePath) continue
    const replacement = replacements.get(requirement.modulePath)
    if (replacement?.local) {
      addWarning(manifest, `skipped replaced local module "${requirement.modulePath}"`)
      continue
    }
    const effectivePath = replacement?.newPath ?? requirement.modulePath
    const effectiveVersion = replacement?.newVersion || requirement.version
    const parts = goModuleParts(effectivePath)
    const dedupeKey = `${effectivePath}@${effectiveVersion}@${requirement.indirect}`
    if (seen.has(dedupeKey)) continue
    seen.add(dedupeKey)
    manifest.components.push(
      rawComponent({
        type: 'golang',
        namespace: parts.namespace,
        name: parts.name,
        version: effectiveVersion,
        scope: 'required',
        direct: !requirement.indirect,
        dev: false,
        optional: false,
        devKnown: false,
        optionalKnown: false,
        source: componentSource(path, 'manifest', { raw: `${requirement.modulePath} ${requirement.version}` }),
        key: requirement.modulePath,
        extra:
          effectivePath !== requirement.modulePath || effectiveVersion !== requirement.version
            ? { replacedBy: `${effectivePath}@${effectiveVersion}` }
            : undefined,
      }),
    )
  }
  return finalizeManifest(manifest)
}

function addReplacement(replacements: Map<string, Replacement>, line: string): void {
  const match = /^(\S+)(?:\s+(\S+))?\s*=>\s*(\S+)?(?:\s+(\S+))?$/.exec(line)
  if (!match) return
  const oldPath = match[1] ?? ''
  if (!oldPath) return
  const newPath = match[3] ?? ''
  const newVersion = match[4] ?? ''
  const local = newPath.startsWith('./') || newPath.startsWith('../') || newPath.startsWith('/')
  replacements.set(oldPath, {
    newPath: local ? undefined : newPath,
    newVersion: cleanVersion(newVersion) || undefined,
    local,
  })
}

function goSumHash(token: string): BomHash | null {
  const match = /^(h1|h2):(.+)$/.exec(token)
  if (!match) return null
  const content = match[2] ?? ''
  return { alg: 'sha256', content }
}

/**
 * Parse `go.sum`. go.sum lists every module version ever downloaded (including
 * historical ones), so entries are `support` components: they only enrich a
 * go.mod component with the same module path + version.
 */
export function parseGoSum(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'golang', 'go.sum')
  const seen = new Set<string>()
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith('//')) continue
    const parts = line.split(/\s+/)
    const modulePath = parts[0] ?? ''
    const rawVersion = parts[1] ?? ''
    const hashToken = parts[2] ?? ''
    if (!modulePath || !rawVersion) continue
    // `/go.mod` hashes cover the module descriptor, not the artifact; skip.
    if (rawVersion.endsWith('/go.mod')) continue
    const version = cleanVersion(rawVersion)
    if (!version) continue
    const hash = goSumHash(hashToken)
    const key = `${modulePath}@${version}`
    if (seen.has(key)) continue
    seen.add(key)
    const partsSplit = goModuleParts(modulePath)
    manifest.components.push(
      rawComponent({
        type: 'golang',
        namespace: partsSplit.namespace,
        name: partsSplit.name,
        version,
        scope: 'required',
        direct: false,
        dev: false,
        optional: false,
        devKnown: false,
        optionalKnown: false,
        scopeKnown: false,
        hashes: hash ? [hash] : [],
        support: true,
        source: componentSource(path, 'lockfile', { path: key }),
        key,
      }),
    )
  }
  return finalizeManifest(manifest)
}

/** Parse `vendor/modules.txt` (Go vendor installed-tree fallback). */
export function parseGoVendorModules(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'golang', 'vendor/modules.txt', { installedTree: true })
  const components: RawComponent[] = []
  let current: { modulePath: string; version: string; key: string; explicit: boolean } | null = null
  const finish = (): void => {
    if (!current) return
    const { modulePath, version, key, explicit } = current
    current = null
    if (!version) return
    const parts = goModuleParts(modulePath)
    components.push(
      rawComponent({
        type: 'golang',
        namespace: parts.namespace,
        name: parts.name,
        version,
        scope: 'required',
        direct: explicit,
        dev: false,
        optional: false,
        devKnown: false,
        optionalKnown: false,
        source: componentSource(path, 'installed-tree', { path: key }),
        installed: true,
        key,
      }),
    )
  }
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line) continue
    const moduleMatch = /^#\s+(\S+)\s+(\S+)$/.exec(line)
    if (moduleMatch) {
      finish()
      const modulePath = moduleMatch[1] ?? ''
      const version = cleanVersion(moduleMatch[2] ?? '')
      current = { modulePath, version, key: `${modulePath}@${version}`, explicit: false }
      continue
    }
    if (line.startsWith('## explicit') && current) current.explicit = true
  }
  finish()
  manifest.components = components
  return finalizeManifest(manifest)
}
