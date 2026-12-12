#!/usr/bin/env node
/** Build the CLI when sources changed, then execute it with the given args. */
import { spawnSync } from 'node:child_process'
import { existsSync, readdirSync, statSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
const bootstrap = join(root, 'dist-cli', 'pigbom.mjs')

function newestSourceMtime(directory) {
  let newest = 0
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const full = join(directory, entry.name)
    if (entry.isDirectory()) newest = Math.max(newest, newestSourceMtime(full))
    else if (/\.(ts|tsx|json)$/.test(entry.name)) newest = Math.max(newest, statSync(full).mtimeMs)
  }
  return newest
}

function build() {
  const result = spawnSync(process.execPath, [join(root, 'scripts', 'cli', 'build.mjs')], {
    cwd: root,
    stdio: 'inherit',
  })
  if (result.status !== 0) process.exit(result.status ?? 1)
}

const stale =
  !existsSync(bootstrap) ||
  newestSourceMtime(join(root, 'src')) > statSync(bootstrap).mtimeMs
if (stale) build()

await import(bootstrap)
