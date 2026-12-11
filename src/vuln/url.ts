/**
 * Resolution of the vulnerability database base URL.
 *
 * In the browser the database is served from the app's public directory, so the
 * default is `${import.meta.env.BASE_URL}data/vuln/` (e.g. `/pigbom/data/vuln/`
 * on GitHub Pages).  Callers such as tests or the "use a mirror" setting can
 * pass an absolute or relative override, which is normalized to end with `/`.
 */

/** Default base URL of the vulnerability database for the current deployment. */
export function defaultVulnDataUrl(): string {
  let base = '/'
  try {
    const env = (import.meta as ImportMeta & { env?: { BASE_URL?: string } }).env
    if (env && typeof env.BASE_URL === 'string') base = env.BASE_URL
  } catch {
    /* non-Vite environment (plain Node / tests): serve from root */
  }
  if (!base.endsWith('/')) base = `${base}/`
  return `${base}data/vuln/`
}

/**
 * Resolve the database base URL, ensuring a trailing slash.
 * `dataUrl` defaults to {@link defaultVulnDataUrl}.
 */
export function resolveDataUrl(dataUrl?: string): string {
  const raw = typeof dataUrl === 'string' ? dataUrl.trim() : ''
  const base = raw === '' ? defaultVulnDataUrl() : raw
  return base.endsWith('/') ? base : `${base}/`
}
