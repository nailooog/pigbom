import { describe, expect, it } from 'vitest'
import { scanFiles } from '@/core/scan'
import { createPlainFile } from './helpers'

/**
 * Synthetic benchmarks. Limits are intentionally generous (CI machines vary);
 * the goal is to catch algorithmic regressions and unbounded memory growth,
 * not to measure exact wall-clock performance.
 */

function packageName(index: number): string {
  return index % 5 === 0 ? `@scope/package-${index}` : `package-${index}`
}

function buildNpmLock(componentCount: number): string {
  const rootDependencies = Object.fromEntries(
    Array.from({ length: 20 }, (_, index) => [packageName(index), '^1.0.0']),
  )
  const packages: Record<string, unknown> = {
    '': {
      name: 'monorepo-root',
      version: '1.0.0',
      dependencies: rootDependencies,
    },
  }
  for (let index = 0; index < componentCount; index += 1) {
    const name = packageName(index)
    const dependencies =
      index + 1 < componentCount ? { [packageName(index + 1)]: '^1.0.0' } : {}
    packages[`node_modules/${name}`] = {
      version: '1.0.0',
      resolved: `https://registry.npmjs.org/${name}/-/${name}-1.0.0.tgz`,
      integrity: 'sha512-AAAA',
      license: 'MIT',
      dependencies,
      dev: index % 7 === 0,
    }
  }
  return JSON.stringify({
    name: 'monorepo-root',
    version: '1.0.0',
    lockfileVersion: 3,
    requires: true,
    packages,
  })
}

describe('performance and memory bounds', () => {
  it('parses and assembles a 5,000 component npm lockfile quickly', async () => {
    const componentCount = 5000
    const lock = buildNpmLock(componentCount)
    const files = [
      createPlainFile('package-lock.json', lock),
      createPlainFile(
        'package.json',
        JSON.stringify({
          name: 'monorepo-root',
          version: '1.0.0',
          dependencies: Object.fromEntries(
            Array.from({ length: 20 }, (_, index) => [packageName(index), '^1.0.0']),
          ),
        }),
      ),
    ]
    const startedAt = performance.now()
    const document = await scanFiles(files)
    const durationMs = performance.now() - startedAt
    expect(document.stats.components).toBe(componentCount)
    expect(document.stats.manifests).toBe(2)
    // Target for a normal laptop is < 1.5s; keep a wide margin for CI.
    expect(durationMs).toBeLessThan(5000)
    expect(document.stats.durationMs).toBeLessThan(5000)
  }, 60_000)

  it('handles a 20,000 component lockfile without unbounded memory', async () => {
    const componentCount = 20_000
    const lock = buildNpmLock(componentCount)
    const document = await scanFiles([createPlainFile('package-lock.json', lock)], {
      maxBytes: 512 * 1024 * 1024,
    })
    expect(document.stats.components).toBe(componentCount)
    expect(document.stats.direct).toBe(20)
  }, 120_000)

  it('caps a 50,000 component lockfile when maxComponents is configured', async () => {
    const lock = buildNpmLock(50_000)
    const document = await scanFiles([createPlainFile('package-lock.json', lock)], {
      maxComponents: 1000,
    })
    expect(document.stats.components).toBe(1000)
    expect(document.warnings.some((warning) => warning.includes('component limit'))).toBe(true)
  }, 180_000)
})
