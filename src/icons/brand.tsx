import type { ReactNode } from 'react'
import { BRAND } from './data/brand-paths'
import type { BrandMarkVariant, IconProps } from './types'

const VIEW_BOX = `0 0 ${BRAND.lockup.width} ${BRAND.lockup.height}`
const LOCKUP_ASPECT = BRAND.lockup.width / BRAND.lockup.height

function a11yProps(title?: string): {
  role?: 'img'
  'aria-hidden'?: true
  focusable: 'false'
} {
  return title
    ? { role: 'img', focusable: 'false' }
    : { 'aria-hidden': true, focusable: 'false' }
}

/** Colour mark: rose snout, deeper rose parcel flap, ink nostrils. */
function ColorMark(): ReactNode {
  return (
    <>
      <path d={BRAND.snout} fill={BRAND.palette.pink} />
      <path d={BRAND.fold} fill={BRAND.palette.pinkDeep} />
      <path d={BRAND.nostrils} fill={BRAND.palette.ink} />
    </>
  )
}

/** Single-colour mark: nostrils and flap are cut out of the silhouette. */
function MonoMark(): ReactNode {
  return (
    <>
      <path d={BRAND.mono} fill='currentColor' fillRule='evenodd' />
      <path d={BRAND.fold} fill='currentColor' opacity={0.32} />
    </>
  )
}

export interface BrandMarkProps extends IconProps {
  /**
   * `color` renders the standalone brand palette (default); `mono` renders a
   * one-colour mark that inherits `currentColor`, for headers and tight UI.
   */
  variant?: BrandMarkVariant
}

/**
 * The pig-snout mark: a rounded parcel with a folded top-right flap and two
 * tapered nostrils. Standalone brand artwork — usable from 16px to billboard
 * sizes.
 */
export function BrandMark({ size = 24, className, title, variant = 'color' }: BrandMarkProps): ReactNode {
  return (
    <svg
      xmlns='http://www.w3.org/2000/svg'
      viewBox='0 0 64 64'
      width={size}
      height={size}
      className={className}
      {...a11yProps(title)}
    >
      {title ? <title>{title}</title> : null}
      {variant === 'mono' ? <MonoMark /> : <ColorMark />}
    </svg>
  )
}

export interface BrandLockupProps extends IconProps {
  /** Optional accessible name for the whole lockup. Defaults to "Pig BOM". */
  title?: string
}

/**
 * Mark plus wordmark. `size` is the rendered height of the lockup; the width is
 * derived from the intrinsic aspect ratio, so the wordmark can never be
 * squashed.
 */
export function BrandLockup({ size = 28, className, title = 'Pig BOM' }: BrandLockupProps): ReactNode {
  return (
    <svg
      xmlns='http://www.w3.org/2000/svg'
      viewBox={VIEW_BOX}
      width={Math.round(size * LOCKUP_ASPECT * 100) / 100}
      height={size}
      className={className}
      role={title ? 'img' : undefined}
      aria-hidden={title ? undefined : true}
      focusable='false'
    >
      {title ? <title>{title}</title> : null}
      <g
        transform={`translate(${BRAND.lockup.markX} ${BRAND.lockup.markY}) scale(${BRAND.lockup.markScale})`}
      >
        <ColorMark />
      </g>
      {BRAND.wordmark.map((glyph, index) => (
        <path
          key={index}
          d={glyph.d}
          fill={glyph.accent ? BRAND.palette.pink : 'currentColor'}
          transform={`translate(${BRAND.lockup.textX} ${BRAND.lockup.textBaseline}) scale(${BRAND.lockup.textScale} -${BRAND.lockup.textScale})`}
        />
      ))}
    </svg>
  )
}

/** Wordmark only, for places where the mark already appears elsewhere. */
export function BrandWordmark({ size = 24, className, title = 'Pig BOM' }: IconProps): ReactNode {
  const width = BRAND.lockup.width - BRAND.lockup.textX
  return (
    <svg
      xmlns='http://www.w3.org/2000/svg'
      viewBox={`${BRAND.lockup.textX} 0 ${width} 64`}
      width={Math.round((size * width) / 64 * 100) / 100}
      height={size}
      className={className}
      role={title ? 'img' : undefined}
      aria-hidden={title ? undefined : true}
      focusable='false'
    >
      {title ? <title>{title}</title> : null}
      {BRAND.wordmark.map((glyph, index) => (
        <path
          key={index}
          d={glyph.d}
          fill={glyph.accent ? BRAND.palette.pink : 'currentColor'}
          transform={`translate(${BRAND.lockup.textX} ${BRAND.lockup.textBaseline}) scale(${BRAND.lockup.textScale} -${BRAND.lockup.textScale})`}
        />
      ))}
    </svg>
  )
}
