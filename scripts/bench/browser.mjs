#!/usr/bin/env node
/**
 * Browser end-to-end benchmark against the production build: home load, real
 * archive scan, vulnerability query, and table virtualization on the deployed
 * assets. Requires `dist/` (npm run build), playwright-core and a Chromium
 * binary (CHROMIUM_PATH overrides the default paths).
 *
 * Usage: node scripts/bench/browser.mjs
 * Env: BENCH_BROWSER_PROJECTS (comma separated ids, default vite,pipenv,commons-lang,demo)
 *      CHROMIUM_PATH
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:net'
import { join } from 'node:path'
import { spawn } from 'node:child_process'

const ROOT = process.cwd()
const RESULTS = join(ROOT, 'benchmarks', 'results')
const DEFAULT_PROJECTS = ['vite', 'pipenv', 'commons-lang', 'demo']
const selected = (process.env.BENCH_BROWSER_PROJECTS ?? DEFAULT_PROJECTS.join(','))
  .split(',')
  .map((value) => value.trim())
  .filter(Boolean)

function fail(message) {
  console.error(message)
  process.exit(1)
}

if (!existsSync(join(ROOT, 'dist', 'index.html'))) fail('dist/index.html missing; run `npm run build` first')

let chromium
try {
  ;({ chromium } = await import('playwright-core'))
} catch {
  console.log('playwright-core not installed; skip browser benchmark (`npm install` first)')
  process.exit(0)
}

const chromiumCandidates = [process.env.CHROMIUM_PATH, '/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome', '/usr/bin/google-chrome-stable'].filter(Boolean)
const executablePath = chromiumCandidates.find((candidate) => existsSync(candidate))
if (!executablePath) {
  console.log('no Chromium binary found (set CHROMIUM_PATH); skip browser benchmark')
  process.exit(0)
}

function freePort() {
  return new Promise((resolvePort, reject) => {
    const probe = createServer()
    probe.once('error', reject)
    probe.listen(0, '127.0.0.1', () => {
      const address = probe.address()
      const port = typeof address === 'object' && address ? address.port : 0
      probe.close(() => resolvePort(port))
    })
  })
}

async function waitForServer(url, timeoutMs = 30_000) {
  const started = Date.now()
  while (Date.now() - started < timeoutMs) {
    try {
      const response = await fetch(url)
      if (response.ok) return
    } catch {
      /* not up yet */
    }
    await new Promise((resolveWait) => setTimeout(resolveWait, 250))
  }
  throw new Error(`preview server did not become ready: ${url}`)
}

const projects = JSON.parse(readFileSync(join(ROOT, 'benchmarks', 'projects.json'), 'utf8')).projects
const chosen = projects.filter((project) => selected.includes(project.id))
if (chosen.length === 0) fail(`no matching projects for BENCH_BROWSER_PROJECTS=${selected.join(',')}`)

const port = await freePort()
const baseUrl = `http://127.0.0.1:${port}/pigbom/`
const preview = spawn(
  process.execPath,
  [join(ROOT, 'node_modules', 'vite', 'bin', 'vite.js'), 'preview', '--port', String(port), '--strictPort', '--host', '127.0.0.1'],
  { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] },
)
let previewLog = ''
preview.stdout.on('data', (chunk) => { previewLog += chunk.toString() })
preview.stderr.on('data', (chunk) => { previewLog += chunk.toString() })

const browser = await chromium.launch({ executablePath, args: ['--no-sandbox', '--disable-gpu'] })
const results = []
const errors = []
try {
  await waitForServer(baseUrl)
  for (const project of chosen) {
    const archivePath = project.localPath ? join(ROOT, project.localPath) : join(ROOT, '.bench-cache', project.archive)
    if (!existsSync(archivePath)) {
      console.log(`skip ${project.id}: archive missing (run npm run bench:prepare)`)
      continue
    }
    const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } })
    const page = await context.newPage()
    page.on('pageerror', (error) => errors.push(`${project.id}: ${error.message}`))
    page.on('console', (message) => {
      if (message.type() === 'error') errors.push(`${project.id} console: ${message.text()}`)
    })
    const loadStart = Date.now()
    await page.goto(baseUrl, { waitUntil: 'networkidle', timeout: 60_000 })
    await page.waitForSelector('[data-testid="home"]', { timeout: 20_000 })
    const loadMs = Date.now() - loadStart

    const scanStart = Date.now()
    await page.setInputFiles('[data-testid="file-input"]', archivePath)
    await page.waitForSelector('[data-testid="workspace"]', { timeout: 300_000 })
    const scanMs = Date.now() - scanStart
    const workspaceText = await page.locator('[data-testid="workspace"]').innerText()
    const componentMatch = workspaceText.match(/([\d,]+)\s+components/i)
    const components = componentMatch ? Number(componentMatch[1].replace(/,/g, '')) : 0

    let vulnMs = 0
    const vulnStart = Date.now()
    for (let attempt = 0; attempt < 300; attempt += 1) {
      const summary = await page.locator('[data-testid="vuln-summary"]').innerText().catch(() => '')
      if (summary && !/checking/i.test(summary) && /\d/.test(summary)) break
      await page.waitForTimeout(200)
    }
    vulnMs = Date.now() - vulnStart

    const tableStart = Date.now()
    await page.locator('[data-testid="view-table"]').click()
    await page.waitForTimeout(100)
    for (let attempt = 0; attempt < 100; attempt += 1) {
      const rows = await page.locator('[data-testid="component-row"]').count()
      if (rows > 0) break
      await page.waitForTimeout(100)
    }
    const tableSwitchMs = Date.now() - tableStart
    const tableRows = await page.locator('[data-testid="component-row"]').count()

    results.push({
      id: project.id,
      name: project.name,
      archiveMiB: Math.round((project.bytes / 1024 / 1024) * 100) / 100,
      components,
      loadMs,
      scanMs,
      vulnMs,
      tableSwitchMs,
      tableRows,
    })
    console.log(
      `browser ${project.id.padEnd(14)} load ${String(loadMs).padStart(5)} ms  scan ${String(scanMs).padStart(6)} ms  ` +
        `vuln ${String(vulnMs).padStart(5)} ms  table ${String(tableSwitchMs).padStart(4)} ms / ${tableRows} rows  (${components} components)`,
    )
    await context.close()
  }

  const report = {
    schema: 1,
    kind: 'browser',
    generatedAt: new Date().toISOString(),
    environment: { chromium: executablePath, viewport: '1440x1000' },
    projects: results,
    errors: errors.slice(0, 20),
  }
  mkdirSync(RESULTS, { recursive: true })
  writeFileSync(join(RESULTS, 'browser.json'), `${JSON.stringify(report, null, 2)}\n`)
  console.log(`browser benchmark written to benchmarks/results/browser.json (${results.length} projects)`)
} finally {
  await browser.close()
  preview.kill('SIGTERM')
  if (errors.length > 0) console.error(`page errors: ${errors.slice(0, 5).join(' | ')}`)
  if (!previewLog.includes('Local:')) console.error(previewLog.slice(-500))
}
