/**
 * Recursive file collection for drag-and-dropped directories. Uses the
 * `webkitGetAsEntry` API when available and falls back to `dataTransfer.files`.
 * Symlinks are reported as files by the browser and are skipped by size checks;
 * traversal is capped so a pathological tree cannot lock up the app.
 */

const MAX_FILES = 25_000
const MAX_DEPTH = 32

interface DropEntryBase {
  name: string
}

interface DropFileEntry extends DropEntryBase {
  isFile: true
  isDirectory: false
  file: (success: (file: File) => void, failure?: (error: unknown) => void) => void
}

interface DropDirectoryReader {
  readEntries: (success: (entries: DropEntry[]) => void, failure?: (error: unknown) => void) => void
}

interface DropDirectoryEntry extends DropEntryBase {
  isDirectory: true
  isFile: false
  createReader: () => DropDirectoryReader
}

export type DropEntry = DropFileEntry | DropDirectoryEntry

interface DataTransferItemWithEntry {
  webkitGetAsEntry?: () => DropEntry | null
  getAsFile?: () => File | null
}

function readEntries(reader: DropDirectoryReader): Promise<DropEntry[]> {
  return new Promise((resolve, reject) => {
    try {
      reader.readEntries(resolve, reject)
    } catch (error) {
      reject(error)
    }
  })
}

function entryFile(entry: DropFileEntry): Promise<File | null> {
  return new Promise((resolve) => {
    try {
      entry.file(
        (file) => resolve(file),
        () => resolve(null),
      )
    } catch {
      resolve(null)
    }
  })
}

async function walkEntry(entry: DropEntry, depth: number, files: File[]): Promise<void> {
  if (files.length >= MAX_FILES) return
  if (entry.isFile) {
    const file = await entryFile(entry)
    if (file && !file.name.endsWith('.symlink')) files.push(file)
    return
  }
  if (entry.isDirectory) {
    if (depth >= MAX_DEPTH) return
    const reader = entry.createReader()
    for (;;) {
      const batch = await readEntries(reader)
      if (batch.length === 0) break
      for (const child of batch) await walkEntry(child, depth + 1, files)
      if (files.length >= MAX_FILES) break
    }
  }
}

/** Collect every file from a drop event, expanding directories. */
export async function filesFromDataTransfer(dataTransfer: DataTransfer): Promise<File[]> {
  const files: File[] = []
  const items = Array.from(dataTransfer.items ?? [])
  const entries: DropEntry[] = []
  for (const item of items) {
    if (item.kind !== 'file') continue
    const withEntry = item as DataTransferItemWithEntry
    let entry: DropEntry | null = null
    try {
      entry = withEntry.webkitGetAsEntry?.() ?? null
    } catch {
      entry = null
    }
    if (entry) entries.push(entry)
  }

  if (entries.length > 0) {
    for (const entry of entries) await walkEntry(entry, 0, files)
    if (files.length > 0) return files
  }

  for (const file of Array.from(dataTransfer.files ?? [])) files.push(file)
  return files
}
