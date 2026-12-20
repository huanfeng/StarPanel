import { useRef, type KeyboardEvent } from 'react'
import { cn } from '@star/ui'

export interface TabItem<T extends string> {
  value: T
  label: string
}

/** 页内标签切换(role=tablist),支持左右方向键。面板用 id `${id}-${value}` 关联。 */
export function Tabs<T extends string>({
  id,
  items,
  value,
  onChange,
  className,
}: {
  id: string
  items: TabItem<T>[]
  value: T
  onChange: (v: T) => void
  className?: string
}) {
  const refs = useRef<(HTMLButtonElement | null)[]>([])
  const onKey = (e: KeyboardEvent, i: number) => {
    const step = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0
    if (!step) return
    e.preventDefault()
    const next = (i + step + items.length) % items.length
    onChange(items[next]!.value)
    refs.current[next]?.focus()
  }
  return (
    <div role="tablist" className={cn('inline-flex max-w-full justify-self-start gap-1 overflow-x-auto rounded-xl bg-surface-2 p-1', className)}>
      {items.map((t, i) => {
        const active = t.value === value
        return (
          <button
            key={t.value}
            ref={(el) => {
              refs.current[i] = el
            }}
            type="button"
            role="tab"
            id={`${id}-tab-${t.value}`}
            aria-selected={active}
            aria-controls={`${id}-${t.value}`}
            tabIndex={active ? 0 : -1}
            onClick={() => onChange(t.value)}
            onKeyDown={(e) => onKey(e, i)}
            className={cn(
              'shrink-0 rounded-lg px-3 py-1.5 text-sm font-medium transition-colors',
              active ? 'bg-surface text-text shadow-sm' : 'text-muted hover:text-text',
            )}
          >
            {t.label}
          </button>
        )
      })}
    </div>
  )
}
