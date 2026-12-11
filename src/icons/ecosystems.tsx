import type { ReactNode } from 'react'
import type { Ecosystem } from '@/types'
import { ECOSYSTEM_ICONS } from './data/ecosystem-icons'
import type { IconProps } from './types'

export interface EcosystemIconProps extends IconProps {
  /** Package ecosystem whose logo should be rendered. */
  ecosystem: Ecosystem
}

/**
 * Monochrome ecosystem logo, normalised to a 24x24 grid.
 *
 * Icons come from Simple Icons (CC0 1.0) where the project publishes an
 * official mark; the remaining ecosystems use hand-drawn glyphs in the same
 * style. See THIRD_PARTY_NOTICES.md.
 */
export function EcosystemIcon({ ecosystem, size = 24, className, title }: EcosystemIconProps): ReactNode {
  const icon = ECOSYSTEM_ICONS[ecosystem]
  return (
    <svg
      xmlns='http://www.w3.org/2000/svg'
      viewBox='0 0 24 24'
      width={size}
      height={size}
      className={className}
      role={title ? 'img' : undefined}
      aria-hidden={title ? undefined : true}
      focusable='false'
    >
      {title ? <title>{title}</title> : null}
      <path d={icon.path} fill='currentColor' fillRule={icon.fillRule} />
    </svg>
  )
}
