// Placeholder contract implementation — replaced by the vulnerability engine owner.
import type { BomComponent } from '@/types'
import type { VulnDbMeta, VulnQueryOptions, VulnQueryResult } from '@/types/vuln'

export async function loadVulnMeta(_dataUrl?: string, _signal?: AbortSignal): Promise<VulnDbMeta | null> {
  return null
}

export async function queryVulnerabilities(
  _components: BomComponent[],
  _options?: VulnQueryOptions,
): Promise<VulnQueryResult> {
  return {
    matches: [],
    meta: null,
    warnings: ['Vulnerability engine is not ready yet'],
    stats: { requestedShards: 0, fetchedShards: 0, cacheHits: 0, durationMs: 0, matchedPackages: 0, matchedVulnerabilities: 0 },
  }
}
