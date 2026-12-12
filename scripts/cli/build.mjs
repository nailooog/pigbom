#!/usr/bin/env node
/** Build the Pig BOM CLI bundle and prepend the Node shebang. */
import { readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { build } from 'vite'

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)))
await build({ root, configFile: join(root, 'vite.cli.config.ts'), logLevel: 'info' })
const entry = join(root, 'dist-cli', 'pigbom.mjs')
const source = readFileSync(entry, 'utf8')
if (!source.startsWith('#!')) writeFileSync(entry, `#!/usr/bin/env node\n${source}`)
