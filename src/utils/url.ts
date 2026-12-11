/**
 * Only http(s) URLs may be rendered as external links. Advisory data and
 * lockfile metadata are untrusted input, so anything else (`javascript:`,
 * `data:`, `file:`, …) is rejected and rendered as plain text instead.
 */
export function safeHttpUrl(value: string | undefined | null): string | undefined {
  if (typeof value !== 'string') return undefined
  const trimmed = value.trim()
  if (trimmed.length === 0) return undefined
  try {
    const url = new URL(trimmed)
    if (url.protocol === 'http:' || url.protocol === 'https:') return url.href
  } catch {
    /* Not an absolute URL — not linkable from advisory/lockfile data. */
  }
  return undefined
}
