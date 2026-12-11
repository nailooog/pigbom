import { existsSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { ScanError } from '@/core'
import { scanFiles } from '@/core/scan'
import {
  buildTar,
  buildTarWithLongName,
  corruptTarByte,
  createFileFromBytes,
  createPlainFile,
  createTarFile,
  createTarGzFile,
  createZipFile,
  markZipEntriesEncrypted,
} from './helpers'

const npmLock = JSON.stringify({
  name: 'demo',
  version: '1.0.0',
  lockfileVersion: 3,
  packages: {
    '': { name: 'demo', version: '1.0.0', dependencies: { lodash: '4.17.21' } },
    'node_modules/lodash': { version: '4.17.21', license: 'MIT' },
    'node_modules/micromatch': { version: '4.0.5', dev: true, dependencies: { braces: '3.0.2' } },
    'node_modules/braces': { version: '3.0.2' },
  },
})

const npmPackage = JSON.stringify({
  name: 'demo',
  version: '1.0.0',
  dependencies: { lodash: '4.17.21' },
  devDependencies: { micromatch: '4.0.5' },
})

const requirements = 'Django==4.2.0\nrequests==2.31.0\n'

describe('scanFiles archive intake', () => {
  it('scans a zip archive end-to-end', async () => {
    const file = createZipFile({
      'package.json': npmPackage,
      'package-lock.json': npmLock,
      'services/api/requirements.txt': requirements,
      'README.md': '# demo',
    })
    const document = await scanFiles([file])
    expect(document.source.kind).toBe('archive')
    expect(document.source.name).toBe('project.zip')
    expect(document.project.name).toBe('demo')
    expect(document.stats.ecosystems.npm).toBe(3)
    expect(document.stats.ecosystems.pypi).toBe(2)
    expect(document.stats.components).toBe(5)
    expect(document.components.find((component) => component.name === 'lodash')?.direct).toBe(true)
    expect(document.components.find((component) => component.name === 'micromatch')?.dev).toBe(true)
    expect(document.components.find((component) => component.name === 'Django')?.version).toBe('4.2.0')
    expect(document.edges).toContainEqual({
      from: 'pkg:npm/micromatch@4.0.5',
      to: 'pkg:npm/braces@3.0.2',
    })
  })

  it('scans tar and tar.gz archives', async () => {
    const entries = { 'package.json': npmPackage, 'package-lock.json': npmLock }
    const tarDocument = await scanFiles([createTarFile(entries)])
    expect(tarDocument.stats.components).toBe(3)
    const tgzDocument = await scanFiles([createTarGzFile(entries, 'demo.tgz')])
    expect(tgzDocument.stats.components).toBe(3)
    expect(tgzDocument.source.name).toBe('demo.tgz')
  })

  it('strips a single wrapper directory from archive paths', async () => {
    const file = createZipFile({
      'project-main/package.json': npmPackage,
      'project-main/package-lock.json': npmLock,
    })
    const document = await scanFiles([file])
    expect(document.manifests.map((manifest) => manifest.path).sort()).toEqual([
      'package-lock.json',
      'package.json',
    ])
    expect(document.components.length).toBe(3)
  })

  it('supports GNU long tar entry names', async () => {
    const longPath = `very-long-directory-name-${'x'.repeat(120)}/package.json`
    const bytes = buildTarWithLongName(longPath, npmPackage)
    const document = await scanFiles([createFileFromBytes(bytes, 'long.tar')])
    // The single wrapper directory is stripped for display; the long name itself
    // must have been parsed from the GNU 'L' header.
    expect(document.manifests[0]?.path).toBe('package.json')
    expect(document.components.length).toBe(2)
  })

  it('skips zip-slip paths but keeps readable entries', async () => {
    const file = createZipFile({
      'package.json': npmPackage,
      '../evil/package.json': '{}',
      '/absolute/package.json': '{}',
    })
    const document = await scanFiles([file])
    expect(document.warnings.some((warning) => warning.includes('unsafe'))).toBe(true)
    expect(document.components.map((component) => component.name).sort()).toEqual(['lodash', 'micromatch'])
  })

  it('salvages partially corrupt tar archives', async () => {
    const bytes = buildTar({
      'package.json': npmPackage,
      'package-lock.json': npmLock,
    })
    // Corrupt the second header's checksum-relevant bytes (first entry is
    // header + one padded 512-byte body block).
    const corrupted = corruptTarByte(bytes, 1024 + 8)
    const document = await scanFiles([createFileFromBytes(corrupted, 'broken.tar')])
    expect(document.warnings.some((warning) => warning.includes('damaged'))).toBe(true)
    expect(document.components.length).toBe(2) // only package.json survived
  })

  it('rejects corrupt zip files with a typed error', async () => {
    const garbage = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8])
    const file = createFileFromBytes(garbage, 'bad.zip', 'application/zip')
    await expect(scanFiles([file])).rejects.toBeInstanceOf(ScanError)
    await expect(scanFiles([file])).rejects.toMatchObject({ code: 'corrupt-archive' })
  })

  it('rejects encrypted archives with a typed error', async () => {
    const zipped = new Uint8Array(
      await createZipFile({ 'package-lock.json': npmLock }).arrayBuffer(),
    )
    const encrypted = markZipEntriesEncrypted(zipped)
    const file = createFileFromBytes(encrypted, 'locked.zip', 'application/zip')
    await expect(scanFiles([file])).rejects.toMatchObject({ code: 'encrypted-archive' })
  })

  it('rejects unsupported archive formats with a typed error', async () => {
    const bzip2 = new Uint8Array([0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59])
    const file = createFileFromBytes(bzip2, 'project.tar.bz2')
    await expect(scanFiles([file])).rejects.toMatchObject({ code: 'unsupported-format' })
  })
})

describe('scanFiles intake modes', () => {
  it('scans a folder upload in place', async () => {
    const files = [
      createPlainFile('package.json', npmPackage, 'my-app/package.json'),
      createPlainFile('package-lock.json', npmLock, 'my-app/package-lock.json'),
      createPlainFile('README.md', '# hi', 'my-app/README.md'),
    ]
    const document = await scanFiles(files)
    expect(document.source.kind).toBe('folder')
    expect(document.source.name).toBe('my-app/')
    expect(document.manifests.map((manifest) => manifest.path).sort()).toEqual([
      'package-lock.json',
      'package.json',
    ])
    expect(document.stats.components).toBe(3)
  })

  it('merges multiple plain files from a multi-file upload', async () => {
    const files = [
      createPlainFile('package.json', npmPackage),
      createPlainFile('requirements.txt', requirements),
    ]
    const document = await scanFiles(files)
    expect(document.source.kind).toBe('files')
    expect(document.project.ecosystems).toEqual(['npm', 'pypi'])
    expect(document.stats.components).toBe(4)
  })

  it('merges multiple archives into one project', async () => {
    const first = createZipFile({ 'package.json': npmPackage })
    const second = createZipFile({ 'requirements.txt': requirements }, 'other.zip')
    const document = await scanFiles([first, second])
    expect(document.source.kind).toBe('files')
    expect(document.stats.components).toBe(4)
  })

  it('falls back to installed node_modules packages without a lockfile', async () => {
    const lockFree = createZipFile({
      'package.json': npmPackage,
      'node_modules/left-pad/package.json': JSON.stringify({ name: 'left-pad', version: '1.3.0' }),
    })
    const withFallback = await scanFiles([lockFree])
    const leftPad = withFallback.components.find((component) => component.name === 'left-pad')
    expect(leftPad?.installed).toBe(true)
    expect(leftPad?.version).toBe('1.3.0')

    const withLock = createZipFile({
      'package.json': npmPackage,
      'package-lock.json': npmLock,
      'node_modules/left-pad/package.json': JSON.stringify({ name: 'left-pad', version: '1.3.0' }),
    })
    const withoutFallback = await scanFiles([withLock])
    expect(withoutFallback.components.some((component) => component.name === 'left-pad')).toBe(false)
  })

  it('returns an empty document with a warning when no manifests exist', async () => {
    const document = await scanFiles([createPlainFile('notes.txt', 'hello', 'docs/notes.txt')])
    expect(document.stats.components).toBe(0)
    expect(document.warnings.some((warning) => warning.includes('no supported manifests'))).toBe(true)
  })

  it('throws a no-input typed error for empty input', async () => {
    await expect(scanFiles([])).rejects.toMatchObject({ code: 'no-input' })
  })
})

describe('scanFiles limits and cancellation', () => {
  it('stops gracefully when the file limit is reached', async () => {
    const entries: Record<string, string> = {}
    for (let index = 0; index < 40; index += 1) {
      entries[`apps/app-${index}/package.json`] = JSON.stringify({ name: `app-${index}`, version: '1.0.0' })
    }
    const document = await scanFiles([createZipFile(entries)], { maxFiles: 5 })
    expect(document.warnings.some((warning) => warning.includes('file limit'))).toBe(true)
    expect(document.stats.components).toBeLessThan(40)
  })

  it('stops gracefully when the byte limit is reached', async () => {
    const file = createZipFile({ 'package-lock.json': npmLock })
    const document = await scanFiles([file], { maxBytes: 100, scanInstalledTrees: false })
    expect(document.stats.components).toBe(0)
    expect(document.warnings.some((warning) => warning.includes('byte limit'))).toBe(true)
  })

  it('bounds the decompressed tar.gz stream independently of extracted candidates', async () => {
    const file = createTarGzFile({ 'package-lock.json': npmLock })
    await expect(scanFiles([file], { maxBytes: 128, scanInstalledTrees: false })).rejects.toMatchObject({
      code: 'limits-exceeded',
    })
  })

  it('rejects immediately when the signal is already aborted', async () => {
    const controller = new AbortController()
    controller.abort()
    await expect(
      scanFiles([createZipFile({ 'package.json': npmPackage })], { signal: controller.signal }),
    ).rejects.toMatchObject({ code: 'cancelled' })
  })

  it('cancels mid-scan from the progress callback', async () => {
    const entries: Record<string, string> = {}
    for (let index = 0; index < 60; index += 1) {
      entries[`apps/app-${index}/package.json`] = JSON.stringify({ name: `app-${index}`, version: '1.0.0' })
    }
    const controller = new AbortController()
    let aborted = false
    const promise = scanFiles([createZipFile(entries)], {
      signal: controller.signal,
      onProgress: (progress) => {
        if (!aborted && progress.filesRead > 3) {
          aborted = true
          controller.abort()
        }
      },
    })
    await expect(promise).rejects.toMatchObject({ code: 'cancelled' })
    expect(aborted).toBe(true)
  })

  it('honors includeDev=false in the final document', async () => {
    const file = createZipFile({ 'package.json': npmPackage, 'package-lock.json': npmLock })
    const document = await scanFiles([file], { includeDev: false })
    expect(document.components.some((component) => component.name === 'micromatch')).toBe(false)
    expect(document.stats.dev).toBe(0)
  })
})

const sampleZipUrl = new URL('../../public/samples/demo-project.zip', import.meta.url)
const sampleZipPath = fileURLToPath(sampleZipUrl)

describe.skipIf(!existsSync(sampleZipPath))('scanFiles against the sample project', () => {
  it('scans the demo project across all ecosystems', async () => {
    const bytes = readFileSync(sampleZipPath)
    const file = new File([new Uint8Array(bytes)], 'demo-project.zip', { type: 'application/zip' })
    const document = await scanFiles([file])
    expect(document.stats.components).toBeGreaterThan(100)
    expect(document.stats.ecosystems.npm).toBeGreaterThan(70)
    expect(document.stats.ecosystems.pypi).toBeGreaterThanOrEqual(8)
    expect(document.stats.ecosystems.golang).toBe(3)
    expect(document.stats.ecosystems.cargo).toBe(5)
    expect(document.stats.ecosystems.maven).toBe(4)
    expect(document.stats.ecosystems.nuget).toBe(2)
    expect(document.stats.ecosystems.gem).toBe(7)
    expect(document.stats.ecosystems.composer).toBe(4)
    expect(document.project.name).toBe('acme-platform')
    expect(document.project.monorepo).toContain('npm-workspaces')
    expect(document.project.roots.length).toBeGreaterThan(20)
    expect(document.stats.unresolved).toBe(0)
  })
})

describe('scanFiles robustness and metadata', () => {
  it('salvages a scan with a malformed manifest and reports a warning', async () => {
    const file = createZipFile({
      'package.json': npmPackage,
      'package-lock.json': '{ this is not json',
      'requirements.txt': requirements,
    })
    const document = await scanFiles([file])
    expect(document.components.length).toBeGreaterThan(0)
    expect(
      document.warnings.some((warning) => warning.includes('package-lock.json') && warning.length > 0),
    ).toBe(true)
    expect(document.stats.ecosystems.pypi).toBe(2)
  })

  it('uses installed Python metadata as a fallback only without a lockfile', async () => {
    const metadata = 'Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\nLicense: Apache-2.0\n'
    const installed = createZipFile({
      'venv/lib/python3.11/site-packages/requests-2.31.0.dist-info/METADATA': metadata,
      'venv/lib/python3.11/site-packages/flask-3.0.0.dist-info/METADATA':
        'Metadata-Version: 2.1\nName: Flask\nVersion: 3.0.0\n',
    })
    const fallback = await scanFiles([installed])
    expect(fallback.stats.ecosystems.pypi).toBe(2)
    expect(fallback.components.every((component) => component.installed === true)).toBe(true)
    expect(fallback.manifests[0]?.format).toBe('installed-tree')

    const withLock = createZipFile({
      'poetry.lock': `[[package]]
name = "requests"
version = "2.31.0"
`,
      'venv/lib/python3.11/site-packages/requests-2.31.0.dist-info/METADATA': metadata,
    })
    const locked = await scanFiles([withLock])
    expect(locked.stats.ecosystems.pypi).toBe(1)
    expect(locked.components[0]?.installed).toBeUndefined()
  })

  it('respects scanInstalledTrees=false', async () => {
    const file = createZipFile({
      'node_modules/left-pad/package.json': JSON.stringify({ name: 'left-pad', version: '1.3.0' }),
    })
    const document = await scanFiles([file], { scanInstalledTrees: false })
    expect(document.stats.components).toBe(0)
  })

  it('produces a valid document envelope', async () => {
    const document = await scanFiles([createZipFile({ 'package.json': npmPackage })])
    expect(document.schemaVersion).toBe(1)
    expect(document.id).toMatch(/^bom_[0-9a-f]+$/)
    expect(Number.isNaN(Date.parse(document.generatedAt))).toBe(false)
    expect(document.generator).toEqual({ name: 'Pig BOM', version: '1.0.0' })
    expect(document.stats.filesScanned).toBeGreaterThan(0)
    expect(document.stats.durationMs).toBeGreaterThanOrEqual(0)
    expect(document.source.fileCount).toBeGreaterThan(0)
    expect(document.source.totalSize).toBeGreaterThan(0)
  })

  it('emits a throttled progress sequence ending with done', async () => {
    const phases: string[] = []
    const timestamps: number[] = []
    const file = createZipFile({
      'package.json': npmPackage,
      'package-lock.json': npmLock,
      'services/api/requirements.txt': requirements,
      'docs/README.md': '# docs',
    })
    await scanFiles([file], {
      onProgress: (progress) => {
        phases.push(progress.phase)
        timestamps.push(Date.now())
      },
    })
    expect(phases[0]).toBe('reading')
    expect(phases[phases.length - 1]).toBe('done')
    // Progress is throttled to >= 50ms, so very fast scans may skip intermediate
    // phase events; the ones observed must still be in pipeline order.
    const order = ['reading', 'extracting', 'parsing', 'resolving', 'building', 'done']
    let lastRank = -1
    for (const phase of phases) {
      const rank = order.indexOf(phase)
      expect(rank).toBeGreaterThanOrEqual(0)
      expect(rank).toBeGreaterThanOrEqual(lastRank)
      lastRank = rank
    }
    expect(phases).toContain('reading')
    // All intermediate updates are throttled; the terminal `done` event is
    // always delivered immediately so the UI never waits for it.
    for (let index = 1; index < timestamps.length - 1; index += 1) {
      expect(timestamps[index]! - timestamps[index - 1]!).toBeGreaterThanOrEqual(45)
    }
  })
})

describe('scanFiles salvage and fallbacks', () => {
  it('continues with readable archives when another input is corrupt', async () => {
    const good = createZipFile({ 'package.json': npmPackage })
    const corrupt = createFileFromBytes(new Uint8Array([1, 2, 3, 4]), 'broken.zip', 'application/zip')
    const document = await scanFiles([good, corrupt])
    expect(document.stats.components).toBe(2)
    expect(document.warnings.some((warning) => warning.includes('broken.zip'))).toBe(true)
  })

  it('decompresses .tar.gz with the fflate fallback when DecompressionStream is unavailable', async () => {
    const original = (globalThis as { DecompressionStream?: unknown }).DecompressionStream
    try {
      delete (globalThis as { DecompressionStream?: unknown }).DecompressionStream
      const document = await scanFiles([
        createTarGzFile({ 'package.json': npmPackage, 'package-lock.json': npmLock }),
      ])
      expect(document.stats.components).toBe(3)
    } finally {
      ;(globalThis as { DecompressionStream?: unknown }).DecompressionStream = original
    }
  })
})
