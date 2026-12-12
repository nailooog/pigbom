import type { SVGProps } from 'react'

export interface UiIconProps extends Omit<SVGProps<SVGSVGElement>, 'children'> {
  size?: number
}

function Svg({ size = 16, ...props }: UiIconProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.7}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
      {...props}
    />
  )
}

export function SearchIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <circle cx="11" cy="11" r="7" />
      <path d="m20 20-3.7-3.7" />
    </Svg>
  )
}

export function CloseIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="M6 6l12 12M18 6 6 18" />
    </Svg>
  )
}

export function ChevronRightIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="m9 6 6 6-6 6" />
    </Svg>
  )
}

export function ChevronLeftIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="m15 6-6 6 6 6" />
    </Svg>
  )
}

export function ChevronDownIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="m6 9 6 6 6-6" />
    </Svg>
  )
}

export function ChevronUpDownIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="m8 9 4-4 4 4M8 15l4 4 4-4" />
    </Svg>
  )
}

export function ArrowRightIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="M4 12h15m-5-6 6 6-6 6" />
    </Svg>
  )
}

export function ArrowLeftIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="M20 12H5m5 6-6-6 6-6" />
    </Svg>
  )
}

export function ArrowUpIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="M12 20V5m-6 6 6-6 6 6" />
    </Svg>
  )
}

export function ArrowDownIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="M12 4v15m6-6-6 6-6-6" />
    </Svg>
  )
}

export function SunIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2v2m0 16v2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4M2 12h2m16 0h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" />
    </Svg>
  )
}

export function MoonIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="M21 12.8A8.5 8.5 0 1 1 11.2 3a6.9 6.9 0 0 0 9.8 9.8Z" />
    </Svg>
  )
}

export function MonitorIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <rect x="3" y="4" width="18" height="12" rx="2" />
      <path d="M8 20h8m-4-4v4" />
    </Svg>
  )
}

export function GlobeIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <circle cx="12" cy="12" r="9" />
      <path d="M3.5 9h17M3.5 15h17M12 3a15 15 0 0 1 0 18 15 15 0 0 1 0-18Z" />
    </Svg>
  )
}

export function UploadIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="M12 16V4m-5 5 5-5 5 5" />
      <path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" />
    </Svg>
  )
}

export function FolderIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="M3 7.5A2.5 2.5 0 0 1 5.5 5h3.4c.6 0 1.2.2 1.6.7l1 1.1h7A2.5 2.5 0 0 1 21 9.3v7.2a2.5 2.5 0 0 1-2.5 2.5h-13A2.5 2.5 0 0 1 3 16.5v-9Z" />
    </Svg>
  )
}

export function FileIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8l-5-5Z" />
      <path d="M14 3v5h5" />
    </Svg>
  )
}

export function PackageBoxIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="m12 3 8.5 4.7v8.6L12 21l-8.5-4.7V7.7L12 3Z" />
      <path d="m3.5 7.7 8.5 4.8 8.5-4.8M12 12.5V21" />
    </Svg>
  )
}

export function LayersIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="m12 3 9 5-9 5-9-5 9-5Z" />
      <path d="m3 13 9 5 9-5" />
    </Svg>
  )
}

export function RowsIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <rect x="3" y="4" width="18" height="16" rx="2" />
      <path d="M3 10h18M3 15h18" />
    </Svg>
  )
}

export function ExternalLinkIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="M14 4h6v6M20 4l-9 9" />
      <path d="M18 13.5V18a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4.5" />
    </Svg>
  )
}

export function CopyIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <rect x="9" y="9" width="12" height="12" rx="2" />
      <path d="M5 15V5a2 2 0 0 1 2-2h10" />
    </Svg>
  )
}

export function CheckIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="m5 12.5 4.5 4.5L19 7" />
    </Svg>
  )
}

export function DownloadIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="M12 4v12m-5-5 5 5 5-5M5 20h14" />
    </Svg>
  )
}

export function MenuIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="M4 7h16M4 12h16M4 17h16" />
    </Svg>
  )
}

export function AlertTriangleIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="M12 4 2.8 20h18.4L12 4Z" />
      <path d="M12 10v4.5" />
      <path d="M12 17.6h.01" />
    </Svg>
  )
}

export function ShieldIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="M12 3 20 6v5.4c0 4.8-3.4 8.3-8 9.6-4.6-1.3-8-4.8-8-9.6V6l8-3Z" />
      <path d="M12 9v4" />
      <path d="M12 16h.01" />
    </Svg>
  )
}

export function ShieldCheckIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="M12 3 20 6v5.4c0 4.8-3.4 8.3-8 9.6-4.6-1.3-8-4.8-8-9.6V6l8-3Z" />
      <path d="m8.5 12 2.5 2.5 4.5-4.5" />
    </Svg>
  )
}

export function InfoIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 11v5" />
      <path d="M12 8h.01" />
    </Svg>
  )
}

export function LockIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <rect x="5" y="10.5" width="14" height="9.5" rx="2" />
      <path d="M8 10.5V8a4 4 0 0 1 8 0v2.5" />
    </Svg>
  )
}

export function DatabaseIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <ellipse cx="12" cy="5.5" rx="8" ry="3" />
      <path d="M4 5.5v13c0 1.7 3.6 3 8 3s8-1.3 8-3v-13" />
      <path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3" />
    </Svg>
  )
}

export function ClockIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 7.5V12l3 2" />
    </Svg>
  )
}

export function FilterIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="M4 6h16M7 12h10M10 18h4" />
    </Svg>
  )
}

export function HashIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="M4 9h16M3 15h16M10 3 8 21M16 3l-2 18" />
    </Svg>
  )
}

export function LinkIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="M10 13.5a4 4 0 0 0 5.7 0l2.8-2.8a4 4 0 0 0-5.7-5.7L11.4 6.4" />
      <path d="M14 10.5a4 4 0 0 0-5.7 0l-2.8 2.8a4 4 0 0 0 5.7 5.7l1.4-1.4" />
    </Svg>
  )
}

export function PlusIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="M12 5v14M5 12h14" />
    </Svg>
  )
}

export function MinusIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="M5 12h14" />
    </Svg>
  )
}

export function RefreshIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="M20 11.5A8 8 0 0 0 6.2 6.6L4 9" />
      <path d="M4 4v5h5" />
      <path d="M4 12.5a8 8 0 0 0 13.8 4.9L20 15" />
      <path d="M20 20v-5h-5" />
    </Svg>
  )
}

export function SpinnerIcon({ size = 16, className, ...props }: UiIconProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2.2}
      strokeLinecap="round"
      className={className}
      aria-hidden="true"
      focusable="false"
      {...props}
    >
      <path d="M12 3a9 9 0 1 0 9 9" />
    </svg>
  )
}

export function TranslateIcon(props: UiIconProps) {
  return (
    <Svg {...props}>
      <path d="M4 5h9M8.5 5v2.2c0 3.6-1.8 6-4.5 7.3M5.4 10.2c1 2.1 2.9 3.4 5.1 4.1" />
      <path d="m13.4 20 3.3-7.5L20 20M14.7 17.2h4" />
    </Svg>
  )
}
