import type { ReactNode } from 'react'
import type { Ecosystem } from '@/types'
import { PACKAGE_ICONS } from './data/package-icons'
import type { IconData } from './data/icon-types'
import type { IconProps } from './types'

/**
 * Find the brand icon for a package name.
 *
 * Names arrive in many shapes — `react`, `@babel/core`,
 * `org.springframework:spring-core`, `golang.org/x/net` — so lookups try the
 * ecosystem-qualified full name first, then the ecosystem-qualified short name,
 * then bare keys. Returns `undefined` when no curated brand mark exists.
 */
export function findPackageIcon(name: string, ecosystem?: Ecosystem): IconData | undefined {
  const full = name.trim().toLowerCase()
  if (full.length === 0) return undefined
  const short = full.split('/').pop()?.split(':').pop() ?? full
  const scope = full.startsWith('@') ? full.slice(1).split('/')[0] : undefined
  // `@angular/core` and `@nestjs/core` must not resolve to each other, so a
  // scoped name is matched through its scope before its (ambiguous) basename.
  const ordered: string[] = []
  if (ecosystem !== undefined) {
    ordered.push(`${ecosystem}:${full}`)
    if (scope !== undefined) ordered.push(`${ecosystem}:${scope}`)
    ordered.push(`${ecosystem}:${short}`)
  }
  ordered.push(full, short)
  for (const key of ordered) {
    const icon = PACKAGE_ICONS[key]
    if (icon !== undefined) return icon
  }
  return undefined
}

/* -------------------------------------------------------------------------- */
/* Deterministic identicon fallback                                            */
/* -------------------------------------------------------------------------- */

/** Hues chosen to stay legible as a 20%-opacity tint in both themes. */
const HUES = [346, 18, 38, 52, 90, 148, 168, 190, 206, 224, 258, 292] as const

/** FNV-1a, 32-bit: fast, stable across platforms and runs. */
function hash(value: string): number {
  let h = 0x811c9dc5
  for (let i = 0; i < value.length; i += 1) {
    h ^= value.charCodeAt(i)
    h = Math.imul(h, 0x01000193)
  }
  return h >>> 0
}

function firstGlyph(value: string): string {
  const match = value.match(/[a-z0-9]/)
  return match ? match[0].toUpperCase() : ''
}

/**
 * Short, human-sensible label for arbitrary package names:
 * `@babel/core` -> BC, `spring-core` -> SC, `lodash` -> L,
 * `org.springframework:spring-core` -> SC, `golang.org/x/net` -> XN.
 */
export function packageInitials(name: string): string {
  const cleaned = name.trim().toLowerCase().replace(/^@/, '')
  const segments = cleaned.split(/[/:]/).map((part) => part.trim()).filter((part) => part.length > 0)
  if (segments.length > 1 && segments[0] !== undefined && segments[0].includes('.')) {
    segments.shift() // drop registry domains such as golang.org
  }
  const first = segments[0]
  const last = segments[segments.length - 1]
  if (first === undefined || last === undefined) return '?'
  const words = last.split(/[._-]+/).filter((word) => word.length > 0)
  if (words.length >= 2) {
    return firstGlyph(words[0] ?? '') + firstGlyph(words[1] ?? '')
  }
  if (segments.length >= 2) {
    const left = firstGlyph(first)
    const right = firstGlyph(last)
    if (left !== '' && right !== '' && left !== right) return left + right
    return right || left
  }
  return firstGlyph(last) || '?'
}

export interface PackageFallbackIconProps extends IconProps {
  /** Package name used to derive the initials and colour. */
  name: string
}

/**
 * Generated fallback mark: a rounded square tinted by a stable hue with one or
 * two initials. Fully deterministic and theme-aware (the label inherits
 * `currentColor`; the tint is a translucent wash that works on light and dark).
 */
export function PackageFallbackIcon({ name, size = 24, className, title }: PackageFallbackIconProps): ReactNode {
  const key = name.trim().toLowerCase() || 'package'
  const hue = HUES[hash(key) % HUES.length] ?? 346
  const initials = packageInitials(name)
  const fontSize = initials.length >= 2 ? 9 : 11.2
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
      <rect width='24' height='24' rx='6' fill={`hsl(${hue} 68% 58%)`} fillOpacity={0.2} />
      <text
        x='12'
        y='12.4'
        textAnchor='middle'
        dominantBaseline='central'
        fontSize={fontSize}
        fontWeight={700}
        letterSpacing='-0.02em'
        fill='currentColor'
        fillOpacity={0.86}
      >
        {initials}
      </text>
    </svg>
  )
}

export interface PackageIconProps extends IconProps {
  /** Package name as it appears in the BOM (may include scope/namespace). */
  name: string
  /** Ecosystem, used to disambiguate names that exist across registries. */
  ecosystem?: Ecosystem
}

/**
 * Icon for a package: a curated brand mark when one exists, otherwise a
 * deterministic generated fallback. Never performs network requests.
 */
export function PackageIcon({ name, ecosystem, size = 24, className, title }: PackageIconProps): ReactNode {
  const icon = findPackageIcon(name, ecosystem)
  if (icon === undefined) {
    return <PackageFallbackIcon name={name} size={size} className={className} title={title} />
  }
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
