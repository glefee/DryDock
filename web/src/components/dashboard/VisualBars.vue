<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'

import type { CardResult, CardRow, DashboardCard } from '../../api/client'
import { foldSplits, formatValue, linkOf, orderSplits, palette, rowLabel, semanticColour, splitLabel } from '../../dashboard/model'
import { useTip, useWidth } from '../../dashboard/useChart'
import { useI18n } from '../../i18n'
import ChartTip from './ChartTip.vue'

// Bars, horizontal or vertical, stacked when the query has a split.
const props = defineProps<{ card: DashboardCard; result: CardResult; label: string }>()
const i18n = useI18n()
const { t } = i18n
const router = useRouter()
const host = ref<HTMLElement>()
const width = useWidth(host)
const { tip, at, hide } = useTip()

const vertical = computed(() => props.card.visual === 'columns')
const q = computed(() => props.card.query)

interface Segment {
  split: string
  value: number
  colour: string
  label: string
}
interface Bar {
  key: string
  label: string
  to?: string
  total: number
  segments: Segment[]
}

const layout = computed<{ bars: Bar[]; legend: { key: string; label: string; colour: string }[] }>(() => {
  const query = q.value
  const rows = query.split ? foldSplits(props.result.rows, query.split) : props.result.rows
  const order: string[] = []
  const byKey = new Map<string, CardRow[]>()
  for (const row of rows) {
    if (!byKey.has(row.key)) {
      order.push(row.key)
      byKey.set(row.key, [])
    }
    byKey.get(row.key)?.push(row)
  }
  // A split value that never counts, such as the empty days of a period, has no place in the legend.
  const splits = query.split ? orderSplits(query.split, [...new Set(rows.filter((row) => row.value !== 0).map((row) => row.split ?? ''))]) : []
  const colours = palette(query.dataset, query.split ?? '', splits)
  const legend = splits.map((split) => {
    const sample = rows.find((row) => row.split === split)
    return { key: split, label: sample ? splitLabel(i18n, query, sample) : split, colour: colours.get(split) ?? 'var(--series)' }
  })
  const bars = order.map((k) => {
    const list = byKey.get(k) ?? []
    const first = list[0] as CardRow
    const segments = (query.split ? splits.map((split) => list.find((row) => row.split === split)).filter((row): row is CardRow => !!row) : list).map((row) => ({
      split: row.split ?? '',
      value: row.value,
      colour: query.split ? (colours.get(row.split ?? '') ?? 'var(--series)') : (semanticColour(query.dataset, query.dimension ?? '', row.key) ?? 'var(--series)'),
      label: query.split ? splitLabel(i18n, query, row) : '',
    }))
    return { key: k, label: rowLabel(i18n, query, first), to: linkOf(query, first), total: segments.reduce((sum, s) => sum + s.value, 0), segments }
  })
  return { bars, legend }
})
const bars = computed(() => layout.value.bars)
const legend = computed(() => layout.value.legend)

const percent = computed(() => props.result.unit === 'percent' && !q.value.split)
const max = computed(() => Math.max(percent.value ? 100 : 0, ...bars.value.map((bar) => bar.total), props.card.target ?? 0, 1))

// Horizontal geometry.
const ROW = 24
const labelWidth = computed(() => Math.min(180, Math.max(80, Math.round(width.value * 0.3))))
const valueWidth = 64
const scale = (v: number) => (v / max.value) * Math.max(10, width.value - labelWidth.value - valueWidth)

// Vertical geometry.
const HEIGHT = 200
const BOTTOM = 34
const slot = computed(() => Math.max(8, (width.value - 8) / Math.max(1, bars.value.length)))
// A column is at most 64 pixels wide, centred in its slot.
const inset = computed(() => Math.max(Math.min(6, slot.value * 0.15), (slot.value - 64) / 2))
const vscale = (v: number) => (v / max.value) * (HEIGHT - BOTTOM - 18)
const every = computed(() => Math.max(1, Math.ceil(bars.value.length / Math.max(2, Math.floor(width.value / 70)))))

function point(event: PointerEvent | FocusEvent, bar: Bar) {
  at(event, {
    title: bar.label,
    lines: q.value.split
      ? bar.segments.map((s) => ({ label: s.label, value: formatValue(i18n, props.result.unit, s.value), colour: s.colour }))
      : [{ label: t('dash.value'), value: formatValue(i18n, props.result.unit, bar.total) }],
  })
}
</script>

<template>
  <div ref="host" class="chart dash-chart">
    <svg v-if="!vertical" :viewBox="`0 0 ${width} ${bars.length * ROW + 6}`" :height="bars.length * ROW + 6" role="img" :aria-label="label">
      <g v-for="(bar, i) in bars" :key="bar.key" class="dash-bar" @pointermove="point($event, bar)" @pointerleave="hide">
        <rect class="dash-hit" x="0" :y="i * ROW" :width="width" :height="ROW" />
        <a v-if="bar.to" :href="bar.to" @click.prevent="router.push(bar.to)">
          <text :x="labelWidth - 8" :y="i * ROW + 16" text-anchor="end" class="dash-bar-label link">
            {{ bar.label.length > 24 ? `${bar.label.slice(0, 23)}…` : bar.label }}
          </text>
        </a>
        <text v-else :x="labelWidth - 8" :y="i * ROW + 16" text-anchor="end" class="dash-bar-label">
          {{ bar.label.length > 24 ? `${bar.label.slice(0, 23)}…` : bar.label }}
        </text>
        <template v-for="(s, j) in bar.segments" :key="s.split">
          <rect
            :x="labelWidth + scale(bar.segments.slice(0, j).reduce((sum, p) => sum + p.value, 0))"
            :y="i * ROW + 4"
            :width="Math.max(0, scale(s.value) - (j < bar.segments.length - 1 ? 2 : 0))"
            height="15"
            :rx="j === bar.segments.length - 1 ? 2 : 0"
            :style="{ fill: s.colour }"
          />
        </template>
        <text class="end-label" :x="width - 4" :y="i * ROW + 16" text-anchor="end">{{ formatValue(i18n, result.unit, bar.total) }}</text>
      </g>
      <template v-if="card.target !== undefined">
        <line class="target" :x1="labelWidth + scale(card.target)" :x2="labelWidth + scale(card.target)" y1="0" :y2="bars.length * ROW + 4" />
      </template>
    </svg>
    <svg v-else :viewBox="`0 0 ${width} ${HEIGHT}`" :height="HEIGHT" role="img" :aria-label="label">
      <line class="axis" x1="4" :x2="width - 4" :y1="HEIGHT - BOTTOM" :y2="HEIGHT - BOTTOM" />
      <g v-for="(bar, i) in bars" :key="bar.key" class="dash-bar" @pointermove="point($event, bar)" @pointerleave="hide">
        <rect class="dash-hit" :x="4 + i * slot" y="0" :width="slot" :height="HEIGHT" />
        <template v-for="(s, j) in bar.segments" :key="s.split">
          <rect
            :x="4 + i * slot + inset"
            :y="HEIGHT - BOTTOM - vscale(bar.segments.slice(0, j + 1).reduce((sum, p) => sum + p.value, 0))"
            :width="Math.max(1, slot - 2 * inset)"
            :height="Math.max(0, vscale(s.value) - (j > 0 ? 2 : 0))"
            :rx="j === bar.segments.length - 1 ? 2 : 0"
            :style="{ fill: s.colour }"
          />
        </template>
        <text v-if="slot >= 26 && bar.total > 0" class="end-label" :x="4 + i * slot + slot / 2" :y="HEIGHT - BOTTOM - vscale(bar.total) - 5" text-anchor="middle">
          {{ formatValue(i18n, result.unit, bar.total) }}
        </text>
        <text v-if="i % every === 0" :x="4 + i * slot + slot / 2" :y="HEIGHT - BOTTOM + 16" text-anchor="middle">{{ bar.label }}</text>
      </g>
    </svg>
    <ChartTip :tip="tip" />
    <div v-if="legend.length > 0" class="meter-legend">
      <span v-for="item in legend" :key="item.key"><i class="dash-key" :style="{ background: item.colour }"></i>{{ item.label }}</span>
    </div>
  </div>
</template>
