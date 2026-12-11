/**
 * Registry of crawler sources.  `run.mjs` loads these lazily so a failure or a
 * missing optional dependency in one source cannot prevent the others from
 * running.
 */

import * as osv from './osv.mjs'
import * as nvd from './nvd.mjs'
import * as rustsec from './rustsec.mjs'
import * as govulndb from './govulndb.mjs'
import * as pypa from './pypa.mjs'
import * as rubysec from './rubysec.mjs'
import * as php from './php.mjs'

/** Execution order matters for the merge priority (earlier wins). */
export const SOURCES = [osv, nvd, rustsec, govulndb, pypa, rubysec, php]

/** Map of id -> source module. */
export const SOURCE_MODULES = Object.fromEntries(SOURCES.map((source) => [source.id, source]))

/** Source ids in default full-crawl order. */
export const DEFAULT_SOURCE_IDS = ['osv', 'nvd', 'rustsec', 'govulndb', 'pypa', 'rubysec', 'php']

/** Source ids used for the committed seed database (no NVD to keep it fast). */
export const SEED_SOURCE_IDS = ['osv', 'rustsec', 'govulndb', 'pypa', 'rubysec', 'php']

/** Resolve a comma separated source list, throwing on unknown ids. */
export function resolveSources(spec) {
  if (!spec) return [...DEFAULT_SOURCE_IDS]
  const ids = String(spec)
    .split(',')
    .map((id) => id.trim().toLowerCase())
    .filter(Boolean)
  const unknown = ids.filter((id) => !SOURCE_MODULES[id])
  if (unknown.length > 0) throw new Error(`unknown source(s): ${unknown.join(', ')}`)
  return ids
}
