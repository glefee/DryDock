<script setup lang="ts">
import { computed } from 'vue'

import type { CardResult, DashboardCard } from '../../api/client'
import { foldSplits, formatValue, orderSplits, palette, rowLabel, splitLabel } from '../../dashboard/model'
import { useI18n } from '../../i18n'

// One row per value of the dimension, one column per value of the split;
// the stronger the colour, the higher the value. The number stays written.
const props = defineProps<{ card: DashboardCard; result: CardResult; label: string }>()
const i18n = useI18n()
const q = computed(() => props.card.query)

const grid = computed(() => {
  const rows = foldSplits(props.result.rows, q.value.split ?? '')
  const splits = orderSplits(q.value.split ?? '', [...new Set(rows.map((row) => row.split ?? ''))])
  const colours = palette(q.value.dataset, q.value.split ?? '', splits)
  const keys = [...new Set(rows.map((row) => row.key))]
  const values = new Map(rows.map((row) => [`${row.key}\u0000${row.split ?? ''}`, row.value]))
  const max = Math.max(1, ...rows.map((row) => row.value))
  return {
    heads: splits.map((split) => {
      const sample = rows.find((row) => row.split === split)
      return { key: split, label: sample ? splitLabel(i18n, q.value, sample) : split, colour: colours.get(split) ?? 'var(--series)' }
    }),
    lines: keys.map((k) => ({
      key: k,
      label: rowLabel(i18n, q.value, rows.find((row) => row.key === k) ?? { key: k, value: 0 }),
      cells: splits.map((split) => {
        const value = values.get(`${k}\u0000${split}`) ?? 0
        return { split, value, strength: value === 0 ? 0 : 0.12 + (0.43 * value) / max }
      }),
    })),
  }
})
</script>

<template>
  <div class="table-wrap dash-heatmap">
    <table :aria-label="label">
      <thead>
        <tr>
          <th></th>
          <th v-for="head in grid.heads" :key="head.key" class="label end">{{ head.label }}</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="line in grid.lines" :key="line.key">
          <th scope="row">{{ line.label }}</th>
          <td v-for="(cell, i) in line.cells" :key="cell.split" class="end num">
            <span class="dash-cell-wash" :style="{ background: grid.heads[i]?.colour, opacity: cell.strength }"></span>
            <span class="dash-cell-value">{{ formatValue(i18n, result.unit, cell.value) }}</span>
          </td>
        </tr>
      </tbody>
    </table>
  </div>
</template>
