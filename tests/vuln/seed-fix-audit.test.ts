import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import type { Ecosystem } from '@/types/bom'
import type { VulnAffected, VulnRecord } from '@/types/vuln'
import {
  collectFixCandidates,
  compareVersions,
  nearestSafeFix,
  versionInAffected,
} from '@/core/version'

/**
 * R-01 regression audit (seed-wide, matcher-only).
 *
 * The reported `fixedVersion` must be the **union-safe nearest fix**: the first
 * `fixed` candidate after the matched version that is not itself flagged by any
 * range of the same advisory.  For every synthetic (record, affected version)
 * pair derived from the shipped seed we verify:
 *   - no "false escalation": a smaller union-safe candidate exists but a larger
 *     version is reported, and
 *   - no "false safe": the reported fix is still affected by the same record.
 *
 * The previous branch-filter heuristic produced 652 false escalations and 52
 * false-safe cases across 10,600 pairs; this test requires 0/0.
 */

const SEED_DIR = path.join(process.cwd(), 'public', 'data', 'vuln')

interface SeedEntry {
  ecosystem: Ecosystem
  packageName: string
  record: VulnRecord
}

function loadSeedRecords(): SeedEntry[] {
  const meta = JSON.parse(readFileSync(path.join(SEED_DIR, 'meta.json'), 'utf8')) as {
    ecosystems: Record<string, { buckets: number }>
  }
  const seen = new Set<string>()
  const entries: SeedEntry[] = []
  for (const ecosystem of Object.keys(meta.ecosystems)) {
    for (let bucket = 0; bucket < meta.ecosystems[ecosystem]!.buckets; bucket += 1) {
      const shard = JSON.parse(
        readFileSync(path.join(SEED_DIR, ecosystem, `${bucket}.json`), 'utf8'),
      ) as { packages: Record<string, VulnRecord[]> }
      for (const [packageName, records] of Object.entries(shard.packages)) {
        for (const record of records) {
          const key = `${ecosystem}:${packageName}:${record.id}`
          if (seen.has(key)) continue
          seen.add(key)
          entries.push({ ecosystem: ecosystem as Ecosystem, packageName, record })
        }
      }
    }
  }
  return entries
}

function isStartLike(introduced: string | undefined): boolean {
  if (introduced === undefined) return true
  const text = introduced.trim()
  return text === '' || text === '0' || text === '0.0.0' || /^0\.0\.0-0(?:\.0)*$/.test(text)
}

/** Build versions that lie inside some range of the record (one per event). */
function synthesiseAffectedVersions(ecosystem: Ecosystem, record: VulnRecord): string[] {
  const decrement = (version: string): string | undefined => {
    const match = /^(.*?)(\d+)([^\d]*)$/.exec(version)
    if (!match) return undefined
    const value = Number.parseInt(match[2] as string, 10)
    if (!Number.isFinite(value) || value <= 0) return undefined
    return `${match[1]}${value - 1}${match[3]}`
  }
  const versions = new Set<string>()
  for (const entry of record.affected ?? []) {
    for (const range of entry.ranges ?? []) {
      if (!range || range.type === 'GIT') continue
      for (const event of range.events ?? []) {
        if (event.introduced !== undefined && !isStartLike(event.introduced)) {
          const candidate = String(event.introduced).trim()
          if (versionInAffected(ecosystem, candidate, entry).affected) versions.add(candidate)
        }
      }
      for (const event of range.events ?? []) {
        if (event.fixed !== undefined) {
          const candidate = decrement(String(event.fixed))
          if (candidate && versionInAffected(ecosystem, candidate, entry).affected) versions.add(candidate)
        }
      }
    }
    for (const listed of entry.versions ?? []) if (listed) versions.add(String(listed))
  }
  return [...versions]
}

describe('seed-wide remediation safety (R-01)', () => {
  it('reports union-safe nearest fixes and never a fix the record still matches', () => {
    const seedEntries = loadSeedRecords()
    let checked = 0
    const falseEscalations: unknown[] = []
    const falseSafe: unknown[] = []
    for (const { ecosystem, packageName, record } of seedEntries) {
      const entries = (record.affected ?? []).filter(
        (entry): entry is VulnAffected => Boolean(entry?.package) && entry.package.ecosystem === ecosystem,
      )
      if (entries.length === 0) continue
      for (const version of synthesiseAffectedVersions(ecosystem, record)) {
        if (/^0\.0\.0-/.test(version)) continue
        if (!entries.some((entry) => versionInAffected(ecosystem, version, entry).affected)) continue
        checked += 1
        const candidates = collectFixCandidates(ecosystem, version, entries)
        const unionSafe = candidates.find(
          (fix) => !entries.some((entry) => versionInAffected(ecosystem, fix, entry).affected),
        )
        const actual = nearestSafeFix(ecosystem, version, entries)
        if (unionSafe && (!actual || compareVersions(ecosystem, actual, unionSafe) > 0)) {
          falseEscalations.push({ id: record.id, ecosystem, packageName, version, unionSafe, actual: actual ?? null })
        }
        if (actual) {
          const affecting = entries.filter((entry) => versionInAffected(ecosystem, actual, entry).affected)
          if (affecting.length > 0) {
            falseSafe.push({ id: record.id, ecosystem, packageName, version, actual, affecting: affecting.length })
          }
        }
      }
    }
    // The same synthetic corpus the independent re-audit used is >10k pairs.
    expect(checked).toBeGreaterThan(10_000)
    expect(falseEscalations, JSON.stringify(falseEscalations.slice(0, 5))).toHaveLength(0)
    expect(falseSafe, JSON.stringify(falseSafe.slice(0, 5))).toHaveLength(0)
  })

  it('resolves the concrete R-01 cases to the union-safe fixes', () => {
    // Guzzle: broad 0->7.15.2 plus a separate 8.x branch; 7.15.2 is union-safe.
    const guzzle: VulnAffected[] = [
      {
        package: { ecosystem: 'composer', name: 'guzzlehttp/guzzle' },
        ranges: [
          { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '7.15.2' }] },
          { type: 'ECOSYSTEM', events: [{ introduced: '8.0.0' }, { fixed: '8.0.1' }] },
        ],
      },
    ]
    expect(nearestSafeFix('composer', '7.4.0', guzzle)).toBe('7.15.2')

    // Docker-style false safe: 19.03.1 is reported by one range but a second
    // range still flags it, so the next union-safe candidate is chosen.
    const docker: VulnAffected[] = [
      {
        package: { ecosystem: 'golang', name: 'github.com/docker/docker' },
        ranges: [
          { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '19.03.1' }] },
          { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '20.10.0' }] },
        ],
      },
    ]
    const dockerFix = nearestSafeFix('golang', '19.03.0', docker)
    expect(dockerFix).toBe('20.10.0')
    expect(docker.some((entry) => versionInAffected('golang', dockerFix!, entry).affected)).toBe(false)
  })
})
