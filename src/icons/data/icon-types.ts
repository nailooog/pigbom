/**
 * Shape of a single monochrome icon: one or more SVG path commands normalised
 * to a 24x24 viewBox, plus optional attribution metadata.
 */
export interface IconData {
  /** SVG path data, normalised to a 24x24 viewBox. */
  path: string
  /** Human-readable brand title from the source. */
  title: string
  /** Upstream Simple Icons slug, when the icon comes from Simple Icons. */
  slug?: string
  /** Official brand colour as a CSS hex string. */
  color?: string
  /** Fill rule for glyphs that use even-odd cut-outs. */
  fillRule?: 'nonzero' | 'evenodd'
}
