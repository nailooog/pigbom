#!/usr/bin/env node
/**
 * Launcher for the bundled Pig BOM CLI.
 *
 * Run `npm run cli:build` (or `npm run cli -- …`, which builds on demand) before
 * using this bin. `npm link` after building exposes a global `pigbom` command.
 */
import { existsSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const entry = join(here, '..', 'dist-cli', 'pigbom.mjs')
if (!existsSync(entry)) {
  process.stderr.write(
    'Pig BOM CLI is not built yet. From the repository root run:\n' +
      '  npm run cli:build      # build once\n' +
      '  npm run cli -- --help  # build on demand and run\n' +
      '  npm link               # optional: expose the global "pigbom" command\n',
  )
  process.exit(1)
}
await import(entry)
