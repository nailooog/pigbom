/**
 * Client version metadata used for database forward-compatibility checks.
 *
 * `meta.json` may declare `minClientVersion`; when a deployed database requires
 * a newer client than the one running in the browser, the engine refuses to use
 * it and reports a `VULN_DB_TOO_NEW` warning instead of silently misreading a
 * newer schema/generation.  Keep this in sync with `package.json` ("version").
 */
export const CLIENT_VERSION = '1.0.0'

/** Parse a dotted numeric version into comparable components. */
function parseVersion(value: string): number[] {
  return String(value ?? '')
    .trim()
    .replace(/^v/i, '')
    .split(/[.+-]/)
    .map((part) => Number.parseInt(part, 10))
    .filter((part) => Number.isFinite(part))
}

/**
 * Compare two dotted versions (missing components count as 0).
 * Returns -1 when a < b, 0 when equal and 1 when a > b.
 */
export function compareClientVersions(a: string, b: string): number {
  const left = parseVersion(a)
  const right = parseVersion(b)
  const limit = Math.max(left.length, right.length)
  for (let i = 0; i < limit; i += 1) {
    const l = left[i] ?? 0
    const r = right[i] ?? 0
    if (l !== r) return l < r ? -1 : 1
  }
  return 0
}

/** Whether this client can consume a database declaring `minClientVersion`. */
export function isClientVersionCompatible(minClientVersion?: string | null): boolean {
  if (!minClientVersion || typeof minClientVersion !== 'string' || !minClientVersion.trim()) return true
  return compareClientVersions(minClientVersion, CLIENT_VERSION) <= 0
}
