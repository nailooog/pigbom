/**
 * Shared props for the Pig BOM icon set.
 *
 * Every icon is an inline SVG, so no network request is ever required and the
 * marks inherit the surrounding text colour through `currentColor`.
 */
export interface IconProps {
  /** Rendered width and height in CSS pixels. Defaults to 24. */
  size?: number
  /** Optional class name forwarded to the root `<svg>`. */
  className?: string
  /**
   * Accessible name. When omitted the icon is decorative and hidden from
   * assistive technology; pass a label only for meaningful, standalone icons.
   */
  title?: string
}

/** Visual style of the brand mark. */
export type BrandMarkVariant = 'color' | 'mono'
