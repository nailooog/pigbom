/**
 * Filesystem input collection for the CLI.
 *
 * Directories are walked lazily and only manifest-like files are read into
 * memory; archives are handed to the scanner as file-backed Blobs so large
 * uploads are not duplicated in RAM. This mirrors what the browser does with a
 * folder upload while keeping peak memory bounded.
 */
import { openAsBlob, readdirSync, readFileSync, statSync } from 'node:fs'
import { basename, join, relative, resolve } from 'node:path'
import { detectCandidatePath, monorepoMarkerFor } from '@/core/manifest-detection'

const ALWAYS_SKIP = new Set([
  '.git',
  '.hg',
  '.svn',
  '.cache',
  '.tmp',
  'coverage',
  '.next',
  '.nuxt',
  '.gradle',
  '.idea',
  '.vscode',
  '__pycache__',
])

const INSTALLED_SKIP = new Set(['node_modules', '.venv', 'venv', 'env', 'site-packages', 'bower_components'])

/** Big build-output folders are skipped; manifests rarely live there. */
const OUTPUT_SKIP = new Set(['dist', 'build', 'target', 'out', '.output'])

export interface CollectOptions {
  includeInstalled: boolean
  /** Safety cap on walked filesystem entries. */
  maxEntries?: number
}

export interface CollectedInput {
  files: File[]
  warnings: string[]
  /** Root names that contributed files (for display). */
  roots: string[]
  walkedEntries: number
}

function isCandidate(relativePath: string): boolean {
  return detectCandidatePath(relativePath) !== null || monorepoMarkerFor(relativePath) !== null
}

function toPosix(value: string): string {
  return value.split('\\').join('/')
}

function readFileObject(path: string): File {
  const buffer = readFileSync(path)
  return new File([new Uint8Array(buffer)], basename(path), { type: 'application/octet-stream' })
}

async function readArchiveObject(path: string): Promise<File> {
  const blob = await openAsBlob(path)
  return new File([blob], basename(path), { type: 'application/octet-stream' })
}

async function collectDirectory(
  directory: string,
  rootName: string,
  options: CollectOptions,
  result: CollectedInput,
  state: { entries: number },
): Promise<void> {
  const stack: string[] = [directory]
  while (stack.length > 0) {
    const current = stack.pop() as string
    let entries
    try {
      entries = readdirSync(current, { withFileTypes: true })
    } catch (error) {
      result.warnings.push(`could not read ${current}: ${error instanceof Error ? error.message : String(error)}`)
      continue
    }
    entries.sort((left, right) => left.name.localeCompare(right.name))
    for (const entry of entries) {
      state.entries += 1
      if (state.entries > (options.maxEntries ?? 400_000)) {
        result.warnings.push('directory walk limit reached; remaining files were skipped')
        return
      }
      const fullPath = join(current, entry.name)
      if (entry.isDirectory()) {
        if (ALWAYS_SKIP.has(entry.name) || OUTPUT_SKIP.has(entry.name)) continue
        if (!options.includeInstalled && INSTALLED_SKIP.has(entry.name)) continue
        stack.push(fullPath)
        continue
      }
      if (!entry.isFile()) continue
      const relativePath = toPosix(relative(directory, fullPath))
      if (!isCandidate(relativePath)) continue
      try {
        const file = readFileObject(fullPath)
        Object.defineProperty(file, 'webkitRelativePath', {
          value: `${rootName}/${relativePath}`,
          configurable: true,
        })
        result.files.push(file)
      } catch (error) {
        result.warnings.push(`could not read ${relativePath}: ${error instanceof Error ? error.message : String(error)}`)
      }
    }
  }
}

async function collectFile(path: string, result: CollectedInput): Promise<void> {
  const fullPath = resolve(path)
  let size = 0
  try {
    size = statSync(fullPath).size
  } catch (error) {
    throw new Error(`cannot read ${path}: ${error instanceof Error ? error.message : String(error)}`)
  }
  if (size === 0) {
    result.warnings.push(`${basename(path)} is empty and was skipped`)
    return
  }
  // Archives are handed over as file-backed blobs; manifest files are small and
  // read eagerly because the scanner expects their content up front.
  const candidate = isCandidate(toPosix(basename(path)))
  const file = candidate ? readFileObject(fullPath) : await readArchiveObject(fullPath)
  result.files.push(file)
}

export async function collectInputs(paths: string[], options: CollectOptions): Promise<CollectedInput> {
  const result: CollectedInput = { files: [], warnings: [], roots: [], walkedEntries: 0 }
  const state = { entries: 0 }
  const seenRoots = new Set<string>()
  for (const inputPath of paths) {
    const fullPath = resolve(inputPath)
    let stat
    try {
      stat = statSync(fullPath)
    } catch (error) {
      throw new Error(`path not found: ${inputPath} (${error instanceof Error ? error.message : String(error)})`)
    }
    if (stat.isDirectory()) {
      let rootName = basename(fullPath) || 'project'
      if (seenRoots.has(rootName)) rootName = `${rootName}-${seenRoots.size + 1}`
      seenRoots.add(rootName)
      result.roots.push(rootName)
      await collectDirectory(fullPath, rootName, options, result, state)
    } else if (stat.isFile()) {
      result.roots.push(basename(fullPath))
      await collectFile(fullPath, result)
    } else {
      throw new Error(`unsupported path type: ${inputPath}`)
    }
  }
  result.walkedEntries = state.entries
  return result
}
