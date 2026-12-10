import { onBeforeUnmount, onMounted, ref, watch, type Ref } from 'vue'

// The width of an element, kept up to date.
export function useWidth(host: Ref<HTMLElement | undefined>, fallback = 480) {
  const width = ref(fallback)
  let observer: ResizeObserver | undefined
  onMounted(() => {
    observer = new ResizeObserver(([entry]) => {
      if (entry) width.value = Math.max(200, Math.round(entry.contentRect.width))
    })
    watch(
      host,
      (element) => {
        observer?.disconnect()
        if (element) observer?.observe(element)
      },
      { immediate: true },
    )
  })
  onBeforeUnmount(() => observer?.disconnect())
  return width
}

export interface Tip {
  x: number
  y: number
  title: string
  lines: { label: string; value: string; colour?: string }[]
}

// The tooltip of a chart, placed in the page from a pointer or an element.
export function useTip() {
  const tip = ref<Tip>()
  function at(event: PointerEvent | FocusEvent, content: Omit<Tip, 'x' | 'y'>) {
    let x: number
    let y: number
    if ('clientX' in event) {
      x = event.clientX
      y = event.clientY
    } else {
      const box = (event.target as Element).getBoundingClientRect()
      x = box.left + box.width / 2
      y = box.top
    }
    tip.value = { x: x + 12, y: y + 12, ...content }
  }
  const hide = () => (tip.value = undefined)
  return { tip, at, hide }
}
