/**
 * CVSS base score calculation.
 *
 * Advisory feeds usually publish CVSS *vectors* (OSV `severity[]`, RustSec
 * `cvss`, NVD metrics) rather than numeric scores.  The DB builder derives the
 * numeric base score locally so records can be severity-sorted even when a feed
 * only ships a vector.
 *
 * CVSS v3.x and v2 are supported.  CVSS v4 vectors are recognised but not
 * scored (the v4 lookup tables are too large to be worth duplicating here);
 * records still get a severity from their `database_specific` labels.
 */

const roundUp1 = (value) => Math.ceil(value * 10) / 10
const round1 = (value) => Math.round(value * 10) / 10

function parseVector(vector) {
  const text = String(vector ?? '').trim()
  const prefixMatch = /^CVSS:(\d+\.\d+)\//.exec(text)
  const version = prefixMatch ? prefixMatch[1] : '2.0'
  const metrics = {}
  const body = prefixMatch ? text.slice(prefixMatch[0].length) : text
  for (const part of body.split('/')) {
    const equals = part.indexOf(':')
    if (equals === -1) continue
    metrics[part.slice(0, equals)] = part.slice(equals + 1)
  }
  return { version, metrics }
}

/** Compute a CVSS v3.x base score from a vector; returns null when incomplete. */
export function cvssV3Score(vector) {
  const { metrics } = parseVector(vector)
  const avTable = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }
  const acTable = { L: 0.77, H: 0.44 }
  const uiTable = { N: 0.85, R: 0.62 }
  const ciaTable = { H: 0.56, L: 0.22, N: 0 }
  const av = avTable[metrics.AV]
  const ac = acTable[metrics.AC]
  const ui = uiTable[metrics.UI]
  const scopeChanged = metrics.S === 'C'
  const prTable = scopeChanged
    ? { N: 0.85, L: 0.68, H: 0.5 }
    : { N: 0.85, L: 0.62, H: 0.27 }
  const pr = prTable[metrics.PR]
  const c = ciaTable[metrics.C]
  const i = ciaTable[metrics.I]
  const a = ciaTable[metrics.A]
  if ([av, ac, ui, pr, c, i, a].some((value) => value === undefined)) return null
  const iscBase = 1 - (1 - c) * (1 - i) * (1 - a)
  const impact = scopeChanged
    ? 7.52 * (iscBase - 0.029) - 3.25 * Math.pow(iscBase - 0.02, 15)
    : 6.42 * iscBase
  const exploitability = 8.22 * av * ac * pr * ui
  if (impact <= 0) return 0
  const raw = scopeChanged ? Math.min(1.08 * (impact + exploitability), 10) : Math.min(impact + exploitability, 10)
  return roundUp1(raw)
}

/** Compute a CVSS v2 base score from a vector; returns null when incomplete. */
export function cvssV2Score(vector) {
  const { metrics } = parseVector(vector)
  const avTable = { L: 0.395, A: 0.646, N: 1.0 }
  const acTable = { H: 0.35, M: 0.61, L: 0.71 }
  const auTable = { M: 0.45, S: 0.56, N: 0.704 }
  const ciaTable = { N: 0, P: 0.275, C: 0.66 }
  const av = avTable[metrics.AV]
  const ac = acTable[metrics.AC]
  const au = auTable[metrics.Au]
  const c = ciaTable[metrics.C]
  const i = ciaTable[metrics.I]
  const a = ciaTable[metrics.A]
  if ([av, ac, au, c, i, a].some((value) => value === undefined)) return null
  const impact = 10.41 * (1 - (1 - c) * (1 - i) * (1 - a))
  const exploitability = 20 * av * ac * au
  const fImpact = impact <= 0 ? 0 : 1.176
  const raw = ((0.6 * impact + 0.4 * exploitability - 1.5) * fImpact)
  return round1(Math.max(0, Math.min(raw, 10)))
}

/**
 * Parse any CVSS vector and return `{ score, version }` when the score can be
 * computed.
 */
export function scoreFromVector(vector) {
  const text = String(vector ?? '').trim()
  if (!text) return null
  if (text.startsWith('CVSS:3')) {
    const score = cvssV3Score(text)
    return score === null ? null : { score, version: text.slice(5, 8) }
  }
  if (text.startsWith('CVSS:4')) return null
  // CVSS v2 vectors have no prefix.
  const score = cvssV2Score(text)
  return score === null ? null : { score, version: '2.0' }
}

/** Map a numeric CVSS score to a Pig BOM severity band. */
export function severityFromScore(score) {
  const value = Number(score)
  if (!Number.isFinite(value) || value < 0) return undefined
  if (value >= 9) return 'critical'
  if (value >= 7) return 'high'
  if (value >= 4) return 'medium'
  if (value > 0) return 'low'
  return 'info'
}

/**
 * Normalize a CVSS vector to `{ score?, vector, version }` for storage.
 * Unknown formats are dropped to keep shards small.
 */
export function normalizeCvss(vector) {
  const text = String(vector ?? '').trim()
  if (!text || !/^CVSS:/i.test(text)) return null
  const scored = scoreFromVector(text)
  return {
    ...(scored ? { score: scored.score, version: scored.version } : {}),
    vector: text,
  }
}
