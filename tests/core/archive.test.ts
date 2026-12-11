import { describe, expect, it } from 'vitest'
import { detectContainer } from '@/core/archive/detect'
import { hasGzipMagic } from '@/core/archive/gzip'
import { extractZipEntry, hasZipMagic, readZipDirectory, ZipEntryTooLargeError } from '@/core/archive/zip'
import { looksLikeTarHeader, TarParser } from '@/core/archive/tar'
import { createFileFromBytes, createTarFile, createZipFile, markZipEntriesEncrypted } from './helpers'

describe('container detection', () => {
  it('detects zip, tar, gzip and unsupported containers by magic bytes', async () => {
    const zip = await createZipFile({ 'a.txt': 'hello' })
    expect(await detectContainer(zip, 'anything.bin')).toMatchObject({ kind: 'zip' })
    const tar = await createTarFile({ 'a.txt': 'hello' })
    expect(await detectContainer(tar, 'anything.bin')).toMatchObject({ kind: 'tar' })
    const bzip2 = createFileFromBytes(new Uint8Array([0x42, 0x5a, 0x68, 0x39]), 'x.tar.bz2')
    expect(await detectContainer(bzip2, 'x.tar.bz2')).toMatchObject({
      kind: 'bzip2',
      declaredArchive: true,
    })
    const xz = createFileFromBytes(new Uint8Array([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]), 'x.tar.xz')
    expect((await detectContainer(xz, 'x.tar.xz')).kind).toBe('xz')
    const compressed = createFileFromBytes(
      new Uint8Array([0x1f, 0x8b, 0x08, 0x00]),
      'project.tar.gz',
    )
    expect(await detectContainer(compressed, 'project.tar.gz')).toMatchObject({
      kind: 'gzip',
      expectedTarGzip: true,
    })
    const plain = createFileFromBytes(new TextEncoder().encode('hello'), 'notes.txt')
    expect(await detectContainer(plain, 'notes.txt')).toMatchObject({
      kind: 'plain',
      declaredArchive: false,
    })
    const fakeZip = createFileFromBytes(new TextEncoder().encode('hello'), 'fake.zip')
    expect(await detectContainer(fakeZip, 'fake.zip')).toMatchObject({
      kind: 'plain',
      declaredArchive: true,
    })
  })

  it('exposes magic-byte probes', () => {
    expect(hasZipMagic(new Uint8Array([0x50, 0x4b, 0x03, 0x04]))).toBe(true)
    expect(hasZipMagic(new Uint8Array([0x50, 0x4b]))).toBe(false)
    expect(hasGzipMagic(new Uint8Array([0x1f, 0x8b]))).toBe(true)
    expect(hasGzipMagic(new Uint8Array([0x1f]))).toBe(false)
    const header = new Uint8Array(512)
    expect(looksLikeTarHeader(header)).toBe(false)
  })
})

describe('zip directory and entry extraction', () => {
  it('indexes entries and reads them back', async () => {
    const file = await createZipFile({ 'a/package.json': '{"name":"a"}', 'b.txt': 'hello' })
    const directory = await readZipDirectory(file)
    expect(directory.entries.map((entry) => entry.rawName).sort()).toEqual(['a/package.json', 'b.txt'])
    const entry = directory.entries.find((candidate) => candidate.rawName === 'b.txt')
    expect(entry).toBeDefined()
    const bytes = await extractZipEntry(file, entry!, 1024)
    expect(new TextDecoder().decode(bytes)).toBe('hello')
  })

  it('rejects encrypted entries and enforces the inflate cap', async () => {
    const file = await createZipFile({ 'a.txt': 'hello' })
    const directory = await readZipDirectory(file)
    const entry = directory.entries[0]!
    await expect(extractZipEntry(file, { ...entry, encrypted: true }, 1024)).rejects.toThrow(/encrypted/)
    // The stored text is 5 bytes; a 2-byte cap must fail while inflating.
    let caught: unknown
    try {
      await extractZipEntry(file, entry, 2)
    } catch (error) {
      caught = error
    }
    expect(caught).toBeInstanceOf(ZipEntryTooLargeError)
  })

  it('detects fully encrypted archives', async () => {
    const file = await createZipFile({ 'a.txt': 'hello' })
    const bytes = new Uint8Array(await file.arrayBuffer())
    const encrypted = markZipEntriesEncrypted(bytes)
    const directory = await readZipDirectory(createFileFromBytes(encrypted, 'locked.zip'))
    expect(directory.entries.every((entry) => entry.encrypted)).toBe(true)
  })
})

describe('streaming tar parser', () => {
  function runParser(archive: Uint8Array): { paths: string[]; contents: string[] } {
    const paths: string[] = []
    const contents: string[] = []
    const chunks: string[] = []
    const parser = new TarParser(
      {
        onEntry: (path) => {
          paths.push(path)
          return true
        },
        onData: (chunk) => chunks.push(new TextDecoder().decode(chunk)),
        onEntryEnd: () => {
          contents.push(chunks.join(''))
          chunks.length = 0
        },
        onWarning: () => {},
      },
      1024 * 1024,
    )
    // Feed in awkward chunk sizes to exercise buffering across boundaries.
    for (let offset = 0; offset < archive.length; offset += 37) {
      parser.push(archive.subarray(offset, Math.min(offset + 37, archive.length)))
    }
    parser.end()
    return { paths, contents }
  }

  it('parses entries across arbitrary chunk boundaries', async () => {
    const file = createTarFile({
      'a.txt': 'alpha',
      'dir/b.txt': 'beta',
      'dir/c.md': '# gamma',
    })
    const archive = new Uint8Array(await file.arrayBuffer())
    const { paths, contents } = runParser(archive)
    expect(paths).toEqual(['a.txt', 'dir/b.txt', 'dir/c.md'])
    expect(contents).toEqual(['alpha', 'beta', '# gamma'])
  })

  it('skips oversized entries', async () => {
    const file = createTarFile({ 'big.txt': 'x'.repeat(2048) })
    const archive = new Uint8Array(await file.arrayBuffer())
    const warnings: string[] = []
    const paths: string[] = []
    const parser = new TarParser(
      {
        onEntry: (path) => {
          paths.push(path)
          return true
        },
        onData: () => {},
        onEntryEnd: () => {},
        onWarning: (message) => warnings.push(message),
      },
      1024,
    )
    parser.push(archive)
    parser.end()
    expect(paths).toEqual([])
    expect(warnings.some((warning) => warning.includes('too large'))).toBe(true)
  })
})
