/**
 * Ruby ecosystem parsers: Gemfile.lock (GEM/GIT/PATH specs + DEPENDENCIES) and
 * Gemfile regex fallback.
 */

import type { ParsedManifest, RawComponent } from '../internal-types'
import {
  addEdge,
  cleanVersion,
  componentSource,
  createManifest,
  finalizeManifest,
  licensesFrom,
  rawComponent,
} from './shared'

interface GemSpec {
  name: string
  version: string
  section: string
  dependencies: Array<{ name: string; constraint: string }>
}

function stripGemRequirement(value: string): string {
  const trimmed = value.trim()
  // `name (1.2.3)` / `name (~> 1.2)` / bare `name`
  const match = /^([A-Za-z0-9._-]+)(?:\s+\(([^)]*)\))?/.exec(trimmed)
  return match ? (match[2] ?? '').trim() : trimmed
}

function gemSpecName(value: string): string {
  const match = /^([A-Za-z0-9._-]+)/.exec(value.trim())
  return match?.[1] ?? ''
}

function devGroupName(name: string): boolean {
  return /(dev|test|warning|rubocop|lint|benchmark|profile|docs?)/i.test(name)
}

/** Parse `Gemfile.lock`. */
export function parseGemfileLock(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'gem', 'Gemfile.lock')
  const specs: GemSpec[] = []
  const directNames = new Set<string>()
  let section = ''
  let inSpecs = false
  let currentSpec: GemSpec | null = null

  for (const rawLine of text.split(/\r?\n/)) {
    if (rawLine.trim() === '') continue
    const indent = rawLine.length - rawLine.trimStart().length
    const line = rawLine.trim()

    if (indent === 0 && !line.startsWith('#')) {
      section = line
      inSpecs = false
      currentSpec = null
      continue
    }
    if (section === 'DEPENDENCIES') {
      if (indent === 2) {
        const name = gemSpecName(line)
        if (name) directNames.add(name)
      }
      continue
    }
    if (section !== 'GEM' && section !== 'GIT' && section !== 'PATH' && section !== 'PLUGIN SOURCE') continue
    if (line === 'specs:') {
      inSpecs = true
      continue
    }
    if (!inSpecs) continue
    if (indent === 4) {
      const match = /^([A-Za-z0-9._-]+)\s+\(([^)]+)\)/.exec(line)
      if (!match) continue
      currentSpec = {
        name: match[1] ?? '',
        version: cleanVersion(match[2] ?? ''),
        section,
        dependencies: [],
      }
      specs.push(currentSpec)
      continue
    }
    if (indent >= 6 && currentSpec) {
      const dependencyName = gemSpecName(line)
      if (!dependencyName) continue
      currentSpec.dependencies.push({ name: dependencyName, constraint: stripGemRequirement(line) })
    }
  }

  // PATH specs are local project gems (not third-party dependencies); they are
  // kept out of the inventory but excluded from graph resolution as well.
  const externalSpecs = specs.filter((spec) => spec.section !== 'PATH')
  const byName = new Map<string, GemSpec[]>()
  for (const spec of externalSpecs) {
    const list = byName.get(spec.name)
    if (list) list.push(spec)
    else byName.set(spec.name, [spec])
  }
  const resolve = (name: string, constraint: string): GemSpec | null => {
    const candidates = byName.get(name)
    if (!candidates || candidates.length === 0) return null
    const exact = /^=\s*([0-9A-Za-z.+-]+)$/.exec(constraint.trim())
    if (exact?.[1]) {
      const match = candidates.find((candidate) => candidate.version === exact[1])
      if (match) return match
    }
    return candidates[0] ?? null
  }

  for (const spec of externalSpecs) {
    const depKeys: string[] = []
    for (const dependency of spec.dependencies) {
      const target = resolve(dependency.name, dependency.constraint)
      if (!target) continue
      if (!depKeys.includes(target.name)) depKeys.push(target.name)
      addEdge(manifest, spec.name, target.name)
    }
    const dev = false
    manifest.components.push(
      rawComponent({
        type: 'gem',
        name: spec.name,
        version: spec.version,
        scope: 'required',
        direct: directNames.has(spec.name),
        dev,
        optional: false,
        devKnown: false,
        optionalKnown: false,
        scopeKnown: false,
        licenses: licensesFrom(undefined),
        source: componentSource(path, 'lockfile', {
          path: spec.name,
          raw: directNames.has(spec.name) ? section : undefined,
        }),
        key: spec.name,
        depKeys,
        extra: spec.section !== 'GEM' ? { section: spec.section } : undefined,
      }),
    )
  }
  return finalizeManifest(manifest)
}

/** Parse `Gemfile` with a tolerant regex fallback. */
export function parseGemfile(path: string, text: string): ParsedManifest {
  const manifest = createManifest(path, 'gem', 'Gemfile')
  const components: RawComponent[] = []
  const seen = new Set<string>()
  let inDevGroup = false
  const groupStack: boolean[] = []
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith('#')) continue
    const groupOpen = /^group\s+(.+?)\s+do\b/.exec(line)
    if (groupOpen) {
      const names = groupOpen[1] ?? ''
      groupStack.push(inDevGroup || devGroupName(names))
      inDevGroup = groupStack[groupStack.length - 1] ?? false
      continue
    }
    if (line === 'end') {
      groupStack.pop()
      inDevGroup = groupStack[groupStack.length - 1] ?? false
      continue
    }
    const gemMatch = /^gem\s+['"]([^'"]+)['"](?:\s*,\s*(['"])(.*?)\2)?/.exec(line)
    if (!gemMatch) continue
    const name = gemMatch[1] ?? ''
    const rawConstraint = (gemMatch[3] ?? '').replace(/[~>]+\s*/g, '').trim()
    if (!name || seen.has(name)) continue
    seen.add(name)
    components.push(
      rawComponent({
        type: 'gem',
        name,
        version: '',
        scope: inDevGroup ? 'dev' : 'required',
        direct: true,
        dev: inDevGroup,
        optional: false,
        source: componentSource(path, 'manifest', { raw: rawConstraint || '*' }),
        key: name,
      }),
    )
  }
  manifest.components = components
  return finalizeManifest(manifest)
}
