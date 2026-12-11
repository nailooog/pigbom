import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode } from 'react'
import { useId, useLayoutEffect, useRef, useState } from 'react'
import { useI18n } from '@/i18n'
import { useAppStore } from '@/state/app-store'
import type { Severity } from '@/types'
import { copyText } from '@/utils/download'
import { cx } from '@/utils/cx'
import type { SeverityCounts } from '@/utils/derive'
import { SEVERITY_ORDER } from '@/types'
import {
  AlertTriangleIcon,
  CheckIcon,
  CloseIcon,
  CopyIcon,
  DatabaseIcon,
  PackageBoxIcon,
  SearchIcon,
  ShieldCheckIcon,
  SpinnerIcon,
} from './icons'

/* -------------------------------------------------------------------------- */
/* Buttons                                                                    */
/* -------------------------------------------------------------------------- */

export type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger'
export type ButtonSize = 'sm' | 'md' | 'lg'

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant
  size?: ButtonSize
  icon?: ReactNode
  iconEnd?: ReactNode
  loading?: boolean
}

export function Button({
  variant = 'secondary',
  size = 'md',
  icon,
  iconEnd,
  loading = false,
  className,
  children,
  type = 'button',
  disabled,
  ...rest
}: ButtonProps) {
  return (
    <button
      type={type}
      className={cx('btn', `btn--${variant}`, `btn--${size}`, className)}
      disabled={disabled === true || loading}
      {...rest}
    >
      {loading ? <SpinnerIcon size={14} className="spin" /> : icon ? <span className="btn__icon">{icon}</span> : null}
      {children !== undefined ? <span className="btn__label">{children}</span> : null}
      {iconEnd ? <span className="btn__icon">{iconEnd}</span> : null}
    </button>
  )
}

export interface IconButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  label: string
  size?: 'sm' | 'md'
  tone?: 'default' | 'accent'
}

export function IconButton({ label, size = 'md', tone = 'default', className, children, type = 'button', ...rest }: IconButtonProps) {
  return (
    <button
      type={type}
      className={cx('icon-btn', `icon-btn--${size}`, tone === 'accent' && 'icon-btn--accent', className)}
      aria-label={label}
      title={label}
      {...rest}
    >
      {children}
    </button>
  )
}

/* -------------------------------------------------------------------------- */
/* Inputs                                                                     */
/* -------------------------------------------------------------------------- */

export interface SearchInputProps extends Omit<InputHTMLAttributes<HTMLInputElement>, 'onChange' | 'value'> {
  value: string
  onChange: (value: string) => void
  ariaLabel: string
  testId?: string
}

export function SearchInput({ value, onChange, ariaLabel, testId, className, ...rest }: SearchInputProps) {
  const { t } = useI18n()
  return (
    <div className={cx('search-input', className)} data-testid={testId}>
      <span className="search-input__icon" aria-hidden="true">
        <SearchIcon size={15} />
      </span>
      <input
        type="search"
        className="search-input__field"
        value={value}
        aria-label={ariaLabel}
        spellCheck={false}
        autoComplete="off"
        onChange={(event) => onChange(event.target.value)}
        {...rest}
      />
      {value.length > 0 ? (
        <button
          type="button"
          className="search-input__clear"
          aria-label={t('common.clear')}
          onClick={() => onChange('')}
        >
          <CloseIcon size={13} />
        </button>
      ) : null}
    </div>
  )
}

export interface PressToggleProps {
  pressed: boolean
  onToggle: () => void
  children: ReactNode
  testId?: string
}

export function PressToggle({ pressed, onToggle, children, testId }: PressToggleProps) {
  return (
    <button
      type="button"
      className="press-toggle"
      aria-pressed={pressed}
      data-active={pressed || undefined}
      onClick={onToggle}
      data-testid={testId}
    >
      {children}
    </button>
  )
}

export interface CheckboxItemProps {
  checked: boolean
  onChange: () => void
  label: string
  count?: number
  testId?: string
}

export function CheckboxItem({ checked, onChange, label, count, testId }: CheckboxItemProps) {
  const id = useId()
  return (
    <label className="check-item" htmlFor={id} data-testid={testId}>
      <input id={id} type="checkbox" className="check-item__input" checked={checked} onChange={onChange} />
      <span className="check-item__box" aria-hidden="true">
        {checked ? <CheckIcon size={11} /> : null}
      </span>
      <span className="check-item__label">{label}</span>
      {count !== undefined ? <span className="check-item__count">{count}</span> : null}
    </label>
  )
}

/* -------------------------------------------------------------------------- */
/* Segmented control                                                          */
/* -------------------------------------------------------------------------- */

export interface SegmentedOption<T extends string> {
  value: T
  label: ReactNode
  testId?: string
  count?: number
}

export interface SegmentedProps<T extends string> {
  value: T
  onChange: (value: T) => void
  options: readonly SegmentedOption<T>[]
  ariaLabel: string
  className?: string
}

export function Segmented<T extends string>({ value, onChange, options, ariaLabel, className }: SegmentedProps<T>) {
  return (
    <div className={cx('segmented', className)} role="group" aria-label={ariaLabel}>
      {options.map((option) => {
        const active = option.value === value
        return (
          <button
            key={option.value}
            type="button"
            className="segmented__item"
            data-active={active || undefined}
            aria-pressed={active}
            onClick={() => onChange(option.value)}
            data-testid={option.testId}
          >
            {option.label}
            {option.count !== undefined ? <span className="segmented__count">{option.count}</span> : null}
          </button>
        )
      })}
    </div>
  )
}

/* -------------------------------------------------------------------------- */
/* Progress, skeletons, spinner                                               */
/* -------------------------------------------------------------------------- */

export interface ProgressBarProps {
  /** 0..1; omit for an indeterminate bar. */
  value?: number
  label: string
  className?: string
}

export function ProgressBar({ value, label, className }: ProgressBarProps) {
  const indeterminate = value === undefined || !Number.isFinite(value)
  const pct = indeterminate ? 0 : Math.max(0, Math.min(1, value))
  return (
    <div
      className={cx('progress', indeterminate && 'progress--indeterminate', className)}
      role="progressbar"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={indeterminate ? undefined : Math.round(pct * 100)}
    >
      <div className="progress__fill" style={indeterminate ? undefined : { width: `${pct * 100}%` }} />
    </div>
  )
}

export interface SkeletonProps {
  width?: number | string
  height?: number | string
  radius?: number | string
  className?: string
}

export function Skeleton({ width = '100%', height = 12, radius = 4, className }: SkeletonProps) {
  return <span className={cx('skeleton', className)} style={{ width, height, borderRadius: radius }} aria-hidden="true" />
}

export function Spinner({ size = 16, className }: { size?: number; className?: string }) {
  return <SpinnerIcon size={size} className={cx('spin', className)} />
}

/* -------------------------------------------------------------------------- */
/* Severity                                                                   */
/* -------------------------------------------------------------------------- */

const SEVERITY_KEYS: Record<Severity, string> = {
  critical: 'severity.critical',
  high: 'severity.high',
  medium: 'severity.medium',
  low: 'severity.low',
  info: 'severity.info',
  unknown: 'severity.unknown',
}

export function SeverityPill({ severity }: { severity: Severity }) {
  const { t } = useI18n()
  return (
    <span className={cx('sev-pill', `sev-pill--${severity}`)}>
      <span className="sev-dot" aria-hidden="true" />
      <span>{t(SEVERITY_KEYS[severity])}</span>
    </span>
  )
}

/** Compact "dot + count" chips for a component's whole advisory set. */
export function SeverityBadges({
  counts,
  mutedDash = true,
  max,
}: {
  counts: SeverityCounts
  mutedDash?: boolean
  /** Collapse extra severity levels into a muted "+N" chip. */
  max?: number
}) {
  const { t, formatNumber } = useI18n()
  const entries = SEVERITY_ORDER.filter((severity) => (counts[severity] ?? 0) > 0)
  if (entries.length === 0) {
    return mutedDash ? <span className="muted-dash" aria-hidden="true">—</span> : null
  }
  const overflow = max !== undefined && entries.length > max ? entries.length - max : 0
  const visible = overflow > 0 ? entries.slice(0, max) : entries
  return (
    <span className="sev-badges">
      {visible.map((severity) => (
        <span
          key={severity}
          className={cx('sev-chip', `sev-chip--${severity}`)}
          title={`${t(SEVERITY_KEYS[severity])}: ${formatNumber(counts[severity] ?? 0)}`}
        >
          <span className="sev-dot" aria-hidden="true" />
          <span>{formatNumber(counts[severity] ?? 0)}</span>
        </span>
      ))}
      {overflow > 0 ? <span className="sev-chip sev-chip--more">{`+${formatNumber(overflow)}`}</span> : null}
    </span>
  )
}

/**
 * Renders an icon and collapses its layout slot when the icon component renders
 * nothing (the brand icon package can be swapped in without layout gaps).
 */
export function IconSlot({
  children,
  className,
  size,
}: {
  children: ReactNode
  className?: string
  size?: number
}) {
  const ref = useRef<HTMLSpanElement>(null)
  const [empty, setEmpty] = useState(false)
  useLayoutEffect(() => {
    const next = (ref.current?.childElementCount ?? 0) === 0
    setEmpty((previous) => (previous === next ? previous : next))
  }, [children])
  return (
    <span
      ref={ref}
      className={cx('icon-slot', empty && 'icon-slot--empty', className)}
      style={size ? { width: size, height: size } : undefined}
      aria-hidden="true"
    >
      {children}
    </span>
  )
}

/* -------------------------------------------------------------------------- */
/* Empty state                                                                */
/* -------------------------------------------------------------------------- */

type EmptyMark = 'package' | 'shield' | 'search' | 'database' | 'error'

const EMPTY_ICONS: Record<EmptyMark, ReactNode> = {
  package: <PackageBoxIcon size={22} />,
  shield: <ShieldCheckIcon size={22} />,
  search: <SearchIcon size={22} />,
  database: <DatabaseIcon size={22} />,
  error: <AlertTriangleIcon size={22} />,
}

export function EmptyState({
  mark = 'package',
  title,
  body,
  action,
}: {
  mark?: EmptyMark
  title: string
  body?: string
  action?: ReactNode
}) {
  return (
    <div className="empty-state" role="status">
      <span className={cx('empty-state__mark', mark === 'error' && 'empty-state__mark--error')} aria-hidden="true">
        {EMPTY_ICONS[mark]}
      </span>
      <h3 className="empty-state__title">{title}</h3>
      {body ? <p className="empty-state__body">{body}</p> : null}
      {action ? <div className="empty-state__action">{action}</div> : null}
    </div>
  )
}

/* -------------------------------------------------------------------------- */
/* Copy button                                                                */
/* -------------------------------------------------------------------------- */

export function CopyButton({ value, label, className }: { value: string; label: string; className?: string }) {
  const { t } = useI18n()
  const pushToast = useAppStore((state) => state.pushToast)
  const [done, setDone] = useState(false)

  const handleCopy = async () => {
    const copied = await copyText(value)
    pushToast(copied ? t('toast.copied') : t('toast.copyError'), copied ? 'default' : 'error')
    if (!copied) return
    setDone(true)
    window.setTimeout(() => setDone(false), 1500)
  }

  return (
    <button type="button" className={cx('copy-btn', className)} aria-label={label} title={label} onClick={() => void handleCopy()}>
      {done ? <CheckIcon size={13} /> : <CopyIcon size={13} />}
    </button>
  )
}

/* -------------------------------------------------------------------------- */
/* Switch                                                                     */
/* -------------------------------------------------------------------------- */

export function SwitchRow({
  checked,
  onChange,
  label,
  description,
  testId,
}: {
  checked: boolean
  onChange: (checked: boolean) => void
  label: string
  description?: string
  testId?: string
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      className="switch-row"
      onClick={() => onChange(!checked)}
      data-testid={testId}
    >
      <span className="switch-row__text">
        <span className="switch-row__label">{label}</span>
        {description ? <span className="switch-row__desc">{description}</span> : null}
      </span>
      <span className="switch" data-on={checked || undefined} aria-hidden="true">
        <span className="switch__thumb" />
      </span>
    </button>
  )
}
