<script setup lang="ts">
import { computed, ref } from 'vue'

import type { CardResult, DashboardCard } from '../../api/client'
import { foldSplits, formatValue, measureLabel, orderSplits, palette, splitLabel } from '../../dashboard/model'
import { useTip, useWidth } from '../../dashboard/useChart'
import { useI18n } from '../../i18n'
import ChartTip from './ChartTip.vue'

// A line or a stacked area over the days of the period.
const props = defineProps<{ card: DashboardCard; result: CardResult; extras: CardResult[]; label: string }>()
const i18n = useI18n()
const { t } = i18n
const host = ref<HTMLElement>()
const width = useWidth(host)
const { tip, at, hide } = useTip()
const HEIGHT = 220
const M = { top: 14, right: 56, bottom: 26, left: 40 }

interface Series {
  key: string
  label: string
  colour: string
  dashed: boolean
  values: number[]
}

const area = computed(() => props.card.visual === 'area')
const days = computed(() => [...new Set(props.result.rows.map((row) => row.key))].sort())

const series = computed<Series[]>(() => {
  const q = props.card.query
  const index = new Map(days.value.map((day, i) => [day, i]))
  if (q.split) {
    const rows = foldSplits(props.result.rows, q.split)
    const splits = orderSplits(q.split, [...new Set(rows.map((row) => row.split ?? ''))])
    const colours = palette(q.dataset, q.split, splits)
    return splits.map((split) => {
      const values = days.value.map(() => 0)
      for (const row of rows) if (row.split === split) values[index.get(row.key) ?? 0] = row.value
      const sample = rows.find((row) => row.split === split)
      return { key: split, label: sample ? splitLabel(i18n, q, sample) : split, colour: colours.get(split) ?? 'var(--series)', dashed: false, values }
    })
  }
  const make = (result: CardResult, measure: string, dashed: boolean): Series => {
    const values = days.value.map(() => Number.NaN)
    for (const row of result.rows) values[index.get(row.key) ?? 0] = row.value
    return { key: measure, label: t(measureLabel(q.dataset, measure)), colour: 'var(--series)', dashed, values }
  }
  return [make(props.result, q.measure, false), ...props.extras.map((extra, i) => make(extra, props.card.extraMeasures?.[i] ?? '', true))]
})

const chart = computed(() => {
  const n = days.value.length
  if (n === 0) return undefined
  const stacks = area.value ? days.value.map((_, i) => series.value.reduce((sum, s) => sum + (s.values[i] || 0), 0)) : []
  const all = area.value ? stacks : series.value.flatMap((s) => s.values.filter((v) => !Number.isNaN(v)))
  if (props.card.target !== undefined) all.push(props.card.target)
  const percent = props.result.unit === 'percent'
  let lo = area.value ? 0 : Math.min(...all)
  let hi = Math.max(...all, 1)
  if (percent) {
    lo = Math.max(0, lo - 2)
    hi = Math.min(100, hi + 2)
  } else lo = Math.min(0, lo)
  const step = niceStep((hi - lo) / 4)
  lo = Math.floor(lo / step) * step
  hi = Math.max(lo + step, Math.ceil(hi / step) * step)
  // A single day stands at the right, where the latest value always is.
  const x = (i: number) => (n === 1 ? width.value - M.right : M.left + (i / (n - 1)) * (width.value - M.left - M.right))
  const y = (v: number) => M.top + ((hi - v) / Math.max(1e-9, hi - lo)) * (HEIGHT - M.top - M.bottom)
  const ticks: number[] = []
  for (let v = lo; v <= hi + step / 2; v += step) ticks.push(v)
  const paths = []
  const base = days.value.map(() => 0)
  for (const s of series.value) {
    if (area.value) {
      const top = base.map((b, i) => b + (s.values[i] || 0))
      const d = top.map((v, i) => `${i ? 'L' : 'M'}${x(i)},${y(v)}`).join('') + base.map((_, i) => `L${x(n - 1 - i)},${y(base[n - 1 - i] ?? 0)}`).join('') + 'Z'
      paths.push({ s, d, fill: true })
      top.forEach((v, i) => (base[i] = v))
    } else {
      const d = s.values.map((v, i) => (Number.isNaN(v) ? '' : `${i && !Number.isNaN(s.values[i - 1] ?? Number.NaN) ? 'L' : 'M'}${x(i)},${y(v)}`)).join('')
      paths.push({ s, d, fill: false })
    }
  }
  const last = n - 1
  let stacked = 0
  const dots = series.value.flatMap((s) => {
    const v = s.values[last] ?? Number.NaN
    if (Number.isNaN(v) || (area.value && v === 0)) return []
    stacked += area.value ? v : 0
    return [{ key: s.key, y: y(area.value ? stacked : v), colour: s.colour }]
  })
  const every = Math.max(1, Math.ceil(n / Math.max(2, Math.floor((width.value - M.left - M.right) / 80))))
  const ends = area.value
    ? [{ key: 'total', y: y(stacks[n - 1] ?? 0), text: formatValue(i18n, props.result.unit, stacks[n - 1] ?? 0) }]
    : series.value.filter((s) => !Number.isNaN(s.values[n - 1] ?? Number.NaN)).map((s) => ({ key: s.key, y: y(s.values[n - 1] ?? 0), text: formatValue(i18n, props.result.unit, s.values[n - 1] ?? 0) }))
  return { x, y, ticks, paths, every, ends, dots, n }
})

function niceStep(raw: number): number {
  const power = 10 ** Math.floor(Math.log10(Math.max(raw, 1e-9)))
  const fraction = raw / power
  return (fraction <= 1 ? 1 : fraction <= 2 ? 2 : fraction <= 5 ? 5 : 10) * Math.max(power, 1)
}

const focused = ref<number>()

function pointer(event: PointerEvent) {
  const c = chart.value
  const box = (event.currentTarget as SVGElement).ownerSVGElement?.getBoundingClientRect()
  if (!c || !box) return
  const px = ((event.clientX - box.left) / box.width) * width.value
  const i = Math.round(((px - M.left) / Math.max(1, width.value - M.left - M.right)) * (c.n - 1))
  focused.value = Math.min(c.n - 1, Math.max(0, i))
  at(event, describeDay(focused.value))
}

function describeDay(i: number) {
  return {
    title: i18n.date(`${days.value[i] ?? ''}T00:00:00Z`),
    lines: series.value.map((s) => ({ label: s.label, value: Number.isNaN(s.values[i] ?? Number.NaN) ? '—' : formatValue(i18n, props.result.unit, s.values[i] ?? 0), colour: s.colour })),
  }
}

function step(event: KeyboardEvent) {
  const c = chart.value
  if (!c) return
  const current = focused.value ?? c.n - 1
  if (event.key === 'ArrowLeft') focused.value = Math.max(0, current - 1)
  else if (event.key === 'ArrowRight') focused.value = Math.min(c.n - 1, current + 1)
  else return
  event.preventDefault()
  const box = (event.currentTarget as Element).getBoundingClientRect()
  at({ clientX: box.left + (c.x(focused.value) / width.value) * box.width, clientY: box.top } as PointerEvent, describeDay(focused.value))
}

function leave() {
  focused.value = undefined
  hide()
}
</script>

<template>
  <div ref="host" class="chart dash-chart">
    <svg v-if="chart" :viewBox="`0 0 ${width} ${HEIGHT}`" :height="HEIGHT" role="img" :aria-label="label">
      <g v-for="tick in chart.ticks" :key="tick">
        <line class="grid" :x1="M.left" :x2="width - M.right" :y1="chart.y(tick)" :y2="chart.y(tick)" />
        <text :x="M.left - 8" :y="chart.y(tick) + 4" text-anchor="end">{{ i18n.number(Math.round(tick)) }}</text>
      </g>
      <template v-for="(day, i) in days" :key="day">
        <text v-if="i % chart.every === 0" :x="chart.x(i)" :y="HEIGHT - 6" text-anchor="middle">
          {{ new Intl.DateTimeFormat(i18n.locale, { day: 'numeric', month: 'short', timeZone: 'UTC' }).format(Date.parse(`${day}T00:00:00Z`)) }}
        </text>
      </template>
      <template v-if="card.target !== undefined">
        <line class="target" :x1="M.left" :x2="width - M.right" :y1="chart.y(card.target)" :y2="chart.y(card.target)" />
        <text class="target-label" :x="M.left + 4" :y="chart.y(card.target) - 6">{{ t('dash.targetIs', { target: formatValue(i18n, result.unit, card.target) }) }}</text>
      </template>
      <path
        v-for="p in chart.paths"
        :key="p.s.key"
        :d="p.d"
        :class="p.fill ? 'dash-area' : ['line', { waived: p.s.dashed }]"
        :style="p.fill ? { fill: p.s.colour } : { stroke: p.s.colour }"
      />
      <circle v-for="dot in chart.dots" :key="`dot-${dot.key}`" class="dot" :cx="chart.x(chart.n - 1)" :cy="dot.y" r="4" :style="{ fill: dot.colour }" />
      <text v-for="end in chart.ends" :key="end.key" class="end-label" :x="width - M.right + 6" :y="end.y + 4">{{ end.text }}</text>
      <line v-if="focused !== undefined" class="crosshair" :x1="chart.x(focused)" :x2="chart.x(focused)" :y1="M.top" :y2="HEIGHT - M.bottom" />
      <rect
        :x="M.left"
        :y="M.top"
        :width="Math.max(1, width - M.left - M.right)"
        :height="HEIGHT - M.top - M.bottom"
        fill="transparent"
        tabindex="0"
        :aria-label="label"
        @pointermove="pointer"
        @pointerleave="leave"
        @blur="leave"
        @keydown="step"
      />
    </svg>
    <ChartTip :tip="tip" />
    <div v-if="series.length > 1" class="meter-legend">
      <span v-for="s in series" :key="s.key"><i :class="s.dashed ? 'key-line waived' : 'dash-key'" :style="s.dashed ? {} : { background: s.colour }"></i>{{ s.label }}</span>
    </div>
  </div>
</template>
