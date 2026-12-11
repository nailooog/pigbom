import type { ComponentType } from 'react'
import type { Ecosystem } from '@/types'
import { BrandLockup, BrandMark, BrandWordmark } from './brand'
import { EcosystemIcon } from './ecosystems'
import { PackageIcon } from './packages'
import type { IconProps } from './types'

export type { IconProps, BrandMarkVariant } from './types'
export type { BrandMarkProps, BrandLockupProps } from './brand'
export type { EcosystemIconProps } from './ecosystems'
export type { PackageIconProps, PackageFallbackIconProps } from './packages'
export { BrandLockup, BrandMark, BrandWordmark } from './brand'
export { EcosystemIcon } from './ecosystems'
export { PackageFallbackIcon, PackageIcon, findPackageIcon, packageInitials } from './packages'
export { BRAND } from './data/brand-paths'
export { ECOSYSTEM_ICONS } from './data/ecosystem-icons'
export { PACKAGE_ICONS } from './data/package-icons'

/** Ecosystems in the order the product presents them. */
const ECOSYSTEM_ORDER: readonly Ecosystem[] = [
  'npm',
  'pypi',
  'golang',
  'cargo',
  'maven',
  'nuget',
  'gem',
  'composer',
  'cocoapods',
  'swift',
  'pub',
  'hex',
  'conan',
  'vcpkg',
  'luarocks',
  'cran',
  'hackage',
  'conda',
  'other',
]

function ecosystemComponent(ecosystem: Ecosystem): ComponentType<IconProps> {
  function EcosystemGlyph({ size, className, title }: IconProps) {
    return <EcosystemIcon ecosystem={ecosystem} size={size} className={className} title={title} />
  }
  EcosystemGlyph.displayName = `EcosystemIcon(${ecosystem})`
  return EcosystemGlyph
}

/**
 * Registry of ready-to-render icon components keyed by a stable id.
 * Kept for consumers that want to look icons up dynamically.
 */
export const ICON_COMPONENTS: Record<string, ComponentType<IconProps>> = {
  'brand-mark': BrandMark,
  'brand-lockup': BrandLockup,
  'brand-wordmark': BrandWordmark,
  ...Object.fromEntries(ECOSYSTEM_ORDER.map((ecosystem) => [`ecosystem:${ecosystem}`, ecosystemComponent(ecosystem)])),
}

/** Brand palette shared with CSS custom properties. */
export const BRAND_PALETTE = {
  pink: '#E07A90',
  pinkLight: '#F2A7B6',
  pinkDeep: '#B95D73',
  ink: '#17161A',
  paper: '#F7F6F3',
} as const
