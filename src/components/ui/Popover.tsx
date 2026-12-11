import { useCallback, useEffect, useId, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { cx } from '@/utils/cx'

export interface PopoverTriggerProps {
  open: boolean
  toggle: () => void
  controls: string
}

export interface PopoverProps {
  trigger: (props: PopoverTriggerProps) => ReactNode
  children: (props: { close: () => void }) => ReactNode
  align?: 'start' | 'end'
  className?: string
  panelClassName?: string
  testId?: string
}

/** Lightweight anchored popover: click outside or Escape to dismiss. */
export function Popover({ trigger, children, align = 'start', className, panelClassName, testId }: PopoverProps) {
  const [open, setOpen] = useState(false)
  const id = useId()
  const rootRef = useRef<HTMLDivElement>(null)

  const toggle = useCallback(() => setOpen((value) => !value), [])
  const close = useCallback(() => setOpen(false), [])

  useEffect(() => {
    if (!open) return
    const onPointerDown = (event: MouseEvent) => {
      if (rootRef.current && event.target instanceof Node && !rootRef.current.contains(event.target)) {
        setOpen(false)
      }
    }
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.stopPropagation()
        setOpen(false)
      }
    }
    document.addEventListener('mousedown', onPointerDown)
    document.addEventListener('keydown', onKeyDown)
    return () => {
      document.removeEventListener('mousedown', onPointerDown)
      document.removeEventListener('keydown', onKeyDown)
    }
  }, [open])

  useEffect(() => {
    if (!open) return
    const panel = rootRef.current?.querySelector<HTMLElement>('[data-popover-panel]')
    const first = panel?.querySelector<HTMLElement>('button, [href], input, select')
    first?.focus({ preventScroll: true })
  }, [open])

  return (
    <div className={cx('popover', className)} ref={rootRef} data-testid={testId}>
      {trigger({ open, toggle, controls: id })}
      {open ? (
        <div
          id={id}
          data-popover-panel=""
          className={cx('popover__panel', align === 'end' && 'popover__panel--end', panelClassName)}
          role="dialog"
        >
          {children({ close })}
        </div>
      ) : null}
    </div>
  )
}
