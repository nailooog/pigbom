#!/usr/bin/env node
/**
 * CLI smoke test used by CI after `npm run cli:build`.
 *
 * Runs the bundled CLI against the bundled demo project and the repository
 * itself, checking output formats, offline database resolution and exit codes.
 */
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

const root = resolve(new URL('../..', import.meta.url).pathname)
const cli = join(root, 'dist-cli', 'pigbom.mjs')
const demo = join(root, 'public', 'samples', 'demo-project.zip')
const work = mkdtempSync(join(tmpdir(), 'pigbom-cli-smoke-'))
let failures = 0

function check(name, condition, detail = '') {
  if (condition) {
    console.log(`PASS  ${name}${detail ? ` — ${detail}` : ''}`)
  } else {
    failures += 1
    console.error(`FAIL  ${name}${detail ? ` — ${detail}` : ''}`)
  }
}

function run(args, options = {}) {
  return spawnSync(process.execPath, [cli, ...args], { cwd: root, encoding: 'utf8', ...options })
}

try {
  const version = run(['--version'])
  check('version', version.status === 0 && /pigbom \d+\.\d+\.\d+/.test(version.stdout), version.stdout.trim())

  const jsonPath = join(work, 'report.json')
  const scan = run(['scan', demo, '--offline', '--format', 'json', '--output', jsonPath, '--quiet'])
  check('offline JSON scan', scan.status === 0, scan.stderr.trim())
  if (scan.status === 0) {
    const report = JSON.parse(readFileSync(jsonPath, 'utf8'))
    check('components', report.summary.components === 111, String(report.summary.components))
    check('advisories', report.summary.advisories > 0, String(report.summary.advisories))
    check('database meta', report.vulnerabilities?.meta?.totalRecords > 0, String(report.vulnerabilities?.meta?.totalRecords))
    check('ecosystems', Object.keys(report.summary.ecosystems).length >= 8, String(Object.keys(report.summary.ecosystems).length))
  }

  const cdxPath = join(work, 'bom.cdx.json')
  const cdx = run(['scan', demo, '--no-vuln', '--format', 'cyclonedx', '--output', cdxPath, '--quiet'])
  check('CycloneDX export', cdx.status === 0, cdx.stderr.trim())
  if (cdx.status === 0) {
    const bom = JSON.parse(readFileSync(cdxPath, 'utf8'))
    check('CycloneDX header', bom.bomFormat === 'CycloneDX' && bom.specVersion === '1.5', `${bom.specVersion}`)
    check('CycloneDX components', Array.isArray(bom.components) && bom.components.length === 111, String(bom.components?.length))
  }

  const failOn = run(['scan', demo, '--offline', '--fail-on', 'critical', '--quiet'])
  check('--fail-on exit code', failOn.status === 3, `status=${failOn.status}`)

  const directory = run(['scan', '.', '--no-vuln', '--format', 'json', '--quiet'])
  check('directory scan', directory.status === 0 && directory.stdout.includes('"components"'), directory.stderr.trim())

  const dbPath = run(['db', 'path', '--offline'])
  check('db path --offline', dbPath.status === 0 && /committed seed|local cache/.test(dbPath.stdout), dbPath.stdout.trim())
} finally {
  rmSync(work, { recursive: true, force: true })
}

if (failures > 0) {
  console.error(`\n${failures} CLI smoke check(s) failed`)
  process.exit(1)
}
console.log('\nCLI smoke test passed')
