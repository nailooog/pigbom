// Placeholder icon components — replaced by the brand owner.
import type { ComponentType } from 'react'
import type { Ecosystem } from '@/types'

export interface IconProps {
  size?: number
  className?: string
}

export function BrandMark(_props: IconProps & { size?: number }) {
  return null
}

export function BrandLockup(_props: IconProps) {
  return null
}

export function EcosystemIcon(_props: IconProps & { ecosystem: Ecosystem }) {
  return null
}

export function PackageIcon(_props: IconProps & { name: string; ecosystem?: Ecosystem }) {
  return null
}

export const ICON_COMPONENTS: Record<string, ComponentType<IconProps>> = {}
