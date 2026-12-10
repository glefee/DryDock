<script setup lang="ts">
import { computed } from 'vue'

import type { CardResult, DashboardCard } from '../../api/client'
import { formatValue, OTHER, palette, rowLabel, MAX_CATEGORIES } from '../../dashboard/model'
import { useTip } from '../../dashboard/useChart'
import { useI18n } from '../../i18n'
import ChartTip from './ChartTip.vue'

// A ring of at most six parts; the smallest of more are folded into one.
const props = defineProps<{ card: DashboardCard; result: CardResult; label: string }>()
const i18n = useI18n()
const { t } = i18n
const { tip, at, hide } = useTip()
const R = 70
const r = 46
const C = 80

const parts = computed(() => {
  const q = props.card.query
  let rows = props.result.rows.filter((row) => row.value > 0).map((row) => ({ key: row.key, label: rowLabel(i18n, q, row), value: row.value }))
  if (rows.length > MAX_CATEGORIES) {
    const sorted = [...rows].sort((a, b) => b.value - a.value)
    const rest = sorted.slice(MAX_CATEGORIES - 1)
    rows = [...sorted.slice(0, MAX_CATEGORIES - 1), { key: OTHER, label: t('dash.other'), value: rest.reduce((sum, row) => sum + row.value, 0) }]
  }
  const total = rows.reduce((sum, row) => sum + row.value, 0)
  const colours = palette(q.dataset, q.dimension ?? '', rows.map((row) => row.key))
  let angle = -Math.PI / 2
  return {
    total,
    slices: rows.map((row) => {
      const sweep = total ? (row.value / total) * Math.PI * 2 : 0
      const gap = rows.length > 1 ? 0.025 : 0
      const a0 = angle
      const a1 = angle + Math.max(0, sweep - gap)
      angle += sweep
      const p = (radius: number, a: number) => `${C + radius * Math.cos(a)},${C + radius * Math.sin(a)}`
      const large = a1 - a0 > Math.PI ? 1 : 0
      const whole = rows.length === 1
      const d = whole
        ? `M${C - R},${C} a${R},${R} 0 1 1 ${2 * R},0 a${R},${R} 0 1 1 ${-2 * R},0 M${C - r},${C} a${r},${r} 0 1 0 ${2 * r},0 a${r},${r} 0 1 0 ${-2 * r},0`
        : `M${p(R, a0)} A${R},${R} 0 ${large} 1 ${p(R, a1)} L${p(r, a1)} A${r},${r} 0 ${large} 0 ${p(r, a0)}Z`
      return { ...row, d, colour: colours.get(row.key) ?? 'var(--series)', share: total ? (row.value * 100) / total : 0 }
    }),
  }
})
</script>

<template>
  <div class="dash-donut">
    <svg :viewBox="`0 0 ${2 * C} ${2 * C}`" width="160" height="160" role="img" :aria-label="label">
      <path
        v-for="slice in parts.slices"
        :key="slice.key"
        :d="slice.d"
        fill-rule="evenodd"
        :style="{ fill: slice.colour }"
        @pointermove="at($event, { title: slice.label, lines: [{ label: t('dash.value'), value: `${formatValue(i18n, result.unit, slice.value)} · ${i18n.number(Math.round(slice.share))} %` }] })"
        @pointerleave="hide"
      />
      <text class="dash-donut-total" :x="C" :y="C + 4" text-anchor="middle">{{ formatValue(i18n, result.unit, parts.total) }}</text>
    </svg>
    <table class="dash-donut-legend">
      <tbody>
        <tr v-for="slice in parts.slices" :key="slice.key">
          <td><i class="dash-key" :style="{ background: slice.colour }"></i>{{ slice.label }}</td>
          <td class="end num">{{ formatValue(i18n, result.unit, slice.value) }}</td>
          <td class="end num">{{ i18n.number(Math.round(slice.share)) }} %</td>
        </tr>
      </tbody>
    </table>
    <ChartTip :tip="tip" />
  </div>
</template>
