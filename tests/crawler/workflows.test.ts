import { describe, expect, it } from 'vitest'
import { readFile, readdir } from 'node:fs/promises'
import path from 'node:path'
import { parse as parseYaml } from 'yaml'

const WORKFLOW_DIR = path.join(process.cwd(), '.github', 'workflows')

async function loadWorkflows(): Promise<Map<string, { text: string; document: Record<string, unknown> }>> {
  const result = new Map()
  const files = await readdir(WORKFLOW_DIR)
  for (const file of files) {
    if (!/\.ya?ml$/.test(file)) continue
    const text = await readFile(path.join(WORKFLOW_DIR, file), 'utf8')
    result.set(file, { text, document: parseYaml(text) as Record<string, unknown> })
  }
  return result
}

describe('GitHub Actions workflows', () => {
  it('all workflows parse as valid YAML with jobs', async () => {
    const workflows = await loadWorkflows()
    expect(workflows.size).toBeGreaterThanOrEqual(3)
    for (const [file, { document }] of workflows) {
      expect(document, `${file} must be an object`).toBeTypeOf('object')
      expect(document.name, `${file} needs a name`).toBeTypeOf('string')
      expect(document.jobs, `${file} needs jobs`).toBeTypeOf('object')
      expect(Object.keys(document.jobs as object).length).toBeGreaterThan(0)
    }
  })

  it('sync-vulns.yml schedules the daily crawl and publishes the release asset', async () => {
    const workflows = await loadWorkflows()
    const { document, text } = workflows.get('sync-vulns.yml')!
    expect(document.name).toBe('Sync vulnerability data')
    const on = document.on as Record<string, unknown>
    expect(on.schedule).toEqual([{ cron: '17 3 * * *' }])
    expect('workflow_dispatch' in on).toBe(true)
    const permissions = document.permissions as Record<string, string>
    expect(permissions.contents).toBe('write')
    expect(permissions.actions).toBe('read')
    expect((document.concurrency as Record<string, unknown>).group).toBeTruthy()
    const job = (Object.values(document.jobs as Record<string, unknown>)[0] as Record<string, unknown>)
    const steps = job.steps as Array<Record<string, unknown>>
    const serialized = JSON.stringify(steps)
    expect(serialized).toContain('actions/checkout@')
    expect(serialized).toContain('actions/setup-node@')
    expect(serialized).toContain('actions/cache@')
    expect(serialized).toContain('actions/upload-artifact@')
    expect(serialized).toContain('node scripts/crawler/run.mjs')
    expect(text).toContain('--strict')
    expect(text).toContain('node scripts/crawler/gate.mjs')
    expect(text).toContain('--required-sources')
    expect(text).toContain('public/data/vuln/meta.json')
    expect(text).toContain('public/data/vuln/build.json')
    expect(serialized).toContain('node scripts/data/build.mjs')
    expect(serialized).toContain('node scripts/crawler/verify.mjs')
    expect(text).toContain('gh release view')
    expect(text).toContain('gh release create')
    expect(text).toContain('gh release upload')
    expect(text).toContain('--clobber')
    expect(text).toContain('NVD_API_KEY')
    // Node 22 + npm cache as required by the project.
    expect(text).toMatch(/NODE_VERSION:\s*['"]22['"]/)
    const setupNode = steps.find((step) => String(step.uses ?? '').includes('actions/setup-node'))!
    expect(JSON.stringify(setupNode.with)).toContain('npm')
  })

  it('deploy.yml deploys Pages from main, dispatch and successful sync runs', async () => {
    const workflows = await loadWorkflows()
    const { document, text } = workflows.get('deploy.yml')!
    expect(document.name).toBe('Deploy')
    const on = document.on as Record<string, unknown>
    expect('workflow_dispatch' in on).toBe(true)
    expect(on.push).toMatchObject({ branches: ['main'] })
    expect(on.workflow_run).toMatchObject({
      workflows: ['Sync vulnerability data'],
      types: ['completed'],
    })
    const permissions = document.permissions as Record<string, string>
    expect(permissions.pages).toBe('write')
    expect(permissions['id-token']).toBe('write')
    expect(permissions.contents).toBe('read')
    expect((document.concurrency as Record<string, unknown>).group).toBe('pages')
    const serialized = JSON.stringify(document.jobs)
    expect(serialized).toContain('actions/configure-pages@')
    expect(serialized).toContain('actions/upload-pages-artifact@')
    expect(serialized).toContain('actions/deploy-pages@')
    expect(serialized).toContain('gh release download vuln-db')
    expect(serialized).toContain('vuln-db.tar.gz')
    expect(text).toContain('npm test')
    expect(text).toContain('npm run build')
    // Trigger guard: workflow_run only proceeds on success.
    expect(text).toContain("github.event.workflow_run.conclusion == 'success'")
    const jobEntries = Object.values(document.jobs as Record<string, unknown>) as Array<Record<string, unknown>>
    const deployJob = jobEntries.find((job) => job.environment)
    expect(deployJob).toBeTruthy()
    expect((deployJob!.environment as Record<string, string>).name).toBe('github-pages')
  })

  it('does not contain committed secrets or hardcoded API keys', async () => {
    const workflows = await loadWorkflows()
    for (const [file, { text }] of workflows) {
      expect(text, `${file} must reference NVD_API_KEY through secrets`).not.toMatch(/NVD_API_KEY:\s*["']?[A-Za-z0-9-]{20,}/)
      expect(text, `${file} must not contain a GitHub token literal`).not.toMatch(/gh[pousr]_[A-Za-z0-9]{20,}/)
      expect(text, `${file} must not contain an NVD key literal`).not.toMatch(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i)
    }
  })
})
