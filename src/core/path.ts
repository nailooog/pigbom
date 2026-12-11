/**
 * Path handling for archive entries and uploaded files.
 *
 * Uploads are untrusted: archives may contain absolute paths, `..` traversal
 * components (zip-slip), Windows drive letters, duplicate entries and macOS
 * metadata. Every path must pass through `normalizeArchivePath` before it is
 * used as a display key or storage key.
 */

/** Directories whose manifests are installed-vendor copies rather than project manifests. */
const IGNORED_SEGMENTS = new Set([
  '.git',
  '.hg',
  '.svn',
  '.next',
  '.nuxt',
  '.output',
  '.svelte-kit',
  '.turbo',
  '.yarn',
  '.pnpm-store',
  '.cache',
  '.parcel-cache',
  '.terraform',
  '.venv',
  '.tox',
  '.mypy_cache',
  '.pytest_cache',
  '.ruff_cache',
  'node_modules',
  'bower_components',
  'jspm_packages',
  'vendor',
  'dist',
  'build',
  'out',
  'target',
  'coverage',
  'site-packages',
  'dist-packages',
  '__pycache__',
  '.gradle',
  '.idea',
  '.vscode',
  'Pods',
  'Carthage',
  '.bundle',
  '.dart_tool',
  '.pub-cache',
  'deps',
  '_build',
  '.stack-work',
  '.cabal',
  '.cabal-sandbox',
  '.cargo',
  '.conda',
  '.npm',
  '.bun',
  '.deno',
  '.rush',
  'obj',
  'bin',
  '.vs',
  '.history',
])

/** basename -> whether the path looks like an installed dependency tree. */
export function isIgnoredVendorPath(path: string): boolean {
  for (const segment of path.split('/')) {
    if (IGNORED_SEGMENTS.has(segment)) return true
  }
  return false
}

export function hasIgnoredSegment(path: string): boolean {
  return isIgnoredVendorPath(path)
}

/** True when the path lives inside an installed package tree we can mine as a fallback. */
export function installedTreeKind(path: string): 'npm' | 'pypi' | 'composer' | 'go' | null {
  const segments = path.split('/')
  if (segments.includes('node_modules')) return 'npm'
  if (segments.includes('site-packages') || segments.includes('dist-packages')) return 'pypi'
  if (segments.includes('vendor') && path.endsWith('vendor/composer/installed.json')) return 'composer'
  if (path.endsWith('vendor/modules.txt')) return 'go'
  return null
}

/** Cross-platform basename (handles both separators). */
export function basename(path: string): string {
  const index = Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\'))
  return index === -1 ? path : path.slice(index + 1)
}

/** Cross-platform dirname without a trailing slash ('' for root-level paths). */
export function dirname(path: string): string {
  const index = Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\'))
  return index === -1 ? '' : path.slice(0, index)
}

/** Split a normalized path into its non-empty segments. */
export function pathSegments(path: string): string[] {
  return path.split('/').filter((segment) => segment.length > 0)
}

/** Join two archive-relative paths. */
export function joinPath(base: string, child: string): string {
  if (!base) return child
  return `${base.replace(/\/+$/, '')}/${child.replace(/^\/+/, '')}`
}

/** Strip a leading wrapper directory prefix from a path, when present. */
export function stripPrefix(path: string, prefix: string | null): string {
  if (!prefix) return path
  const normalizedPrefix = prefix.replace(/\/+$/, '')
  if (!normalizedPrefix) return path
  if (path === normalizedPrefix) return ''
  if (path.startsWith(`${normalizedPrefix}/`)) return path.slice(normalizedPrefix.length + 1)
  return path
}

/**
 * Normalize one archive entry path, rejecting anything that could escape the
 * extraction root. Returns `null` for unsafe / unusable paths.
 *
 * Rules:
 *  - backslashes become forward slashes (zip entries written on Windows)
 *  - duplicate slashes collapse, `./` prefixes are dropped
 *  - absolute paths, drive letters, UNC paths and `..` segments are rejected
 *  - NUL bytes and control characters are rejected
 *  - trailing slashes (directory markers) are removed
 */
export function normalizeArchivePath(rawPath: string): string | null {
  if (typeof rawPath !== 'string' || rawPath.length === 0) return null
  if (rawPath.length > 4096) return null
  if (rawPath.includes('\u0000')) return null
  // Control characters are never valid in a useful path and can confuse UIs.
  for (let index = 0; index < rawPath.length; index += 1) {
    const code = rawPath.charCodeAt(index)
    if (code < 0x20) return null
  }

  let path = rawPath.replace(/\\/g, '/')
  path = path.replace(/^\.\/+/, '')
  // A leading slash or drive/UNC prefix would be absolute.
  if (path.startsWith('/') || path.startsWith('//') || /^[A-Za-z]:/.test(path)) return null

  const segments: string[] = []
  for (const segment of path.split('/')) {
    if (segment === '' || segment === '.') continue
    if (segment === '..') return null
    segments.push(segment)
  }
  if (segments.length === 0) return null
  return segments.join('/')
}

/** macOS resource-fork folders and OS junk files that must never be scanned. */
export function isJunkPath(path: string): boolean {
  const segments = path.split('/')
  if (segments[0] === '__MACOSX') return true
  const name = segments[segments.length - 1] ?? ''
  if (name === '.DS_Store' || name === 'Thumbs.db' || name === 'desktop.ini') return true
  if (name.startsWith('._')) return true
  return false
}

/**
 * Streaming detector for a single wrapper directory around an archive root,
 * e.g. `project-main/` for a GitHub zip download. `record()` is called for
 * every entry; `prefix` is the detected wrapper.
 */
export class WrapperDirectory {
  private wrappers = new Set<string>()
  private rootFiles = 0
  private fileCount = 0

  record(path: string): void {
    this.fileCount += 1
    const slash = path.indexOf('/')
    if (slash === -1) {
      this.rootFiles += 1
      return
    }
    this.wrappers.add(path.slice(0, slash))
  }

  /** The wrapper prefix, or `null` when entries live at the archive root. */
  get prefix(): string | null {
    if (this.fileCount === 0) return null
    if (this.rootFiles > 0) return null
    if (this.wrappers.size !== 1) return null
    const [wrapper] = this.wrappers
    return wrapper ?? null
  }
}

/** Slug-safe short hash used in synthetic refs. */
export function shortHash(parts: string): string {
  return fnv1a32(parts).toString(16).padStart(8, '0')
}

/** 32-bit FNV-1a hash rendered as an unsigned number. */
export function fnv1a32(value: string): number {
  let hash = 0x811c9dc5
  for (let index = 0; index < value.length; index += 1) {
    hash ^= value.charCodeAt(index)
    hash = Math.imul(hash, 0x01000193)
  }
  return hash >>> 0
}

/**
 * Convert a project / archive name into a human project label: strips common
 * GitHub suffix patterns (`-main`, `-master`, `-v1.2.3`) and archive suffixes.
 */
export function projectNameFromSource(name: string): string {
  let value = name.trim()
  value = value.replace(/\.(tar\.gz|tar\.bz2|tgz|zip|tar)$/i, '')
  value = value.replace(/[-_](main|master)$/i, '')
  value = value.replace(/[-_](v|version[-_]?)?\d+(\.\d+){1,3}$/i, '')
  return value.trim() || 'project'
}
