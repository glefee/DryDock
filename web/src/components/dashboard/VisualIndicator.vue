<script setup lang="ts">
import { computed } from 'vue'

import type { CardResult, DashboardCard } from '../../api/client'
import { formatValue } from '../../dashboard/model'
import { useI18n } from '../../i18n'

const props = defineProps<{ card: DashboardCard; result: CardResult; days: number }>()
const i18n = useI18n()
const { t } = i18n

// A higher score is better; for the rest, which count problems, lower is.
const higherIsBetter = computed(() => ['score', 'waivedScore'].includes(props.card.query.measure))
const neutral = computed(() => props.card.query.measure === 'share')

const parts = computed(() => {
  const text = formatValue(i18n, props.result.unit, props.result.value ?? 0)
  const match = /^(.*?)\s*(%|[^\d\s,.  -]+)$/.exec(text)
  return match ? { figure: match[1], unit: match[2] } : { figure: text, unit: '' }
})

const delta = computed(() => {
  const { value, previous, unit } = props.result
  if (value === undefined || previous === undefined) return undefined
  const change = value - previous
  const signed = new Intl.NumberFormat(i18n.locale, { signDisplay: 'exceptZero', maximumFractionDigits: 1 }).format(Math.round(change * 10) / 10)
  const better = neutral.value || Math.abs(change) < 0.05 ? '' : (change > 0) === higherIsBetter.value ? 'good' : 'bad'
  return { text: t(unit === 'percent' ? 'dash.deltaPoints' : 'dash.delta', { delta: signed, days: props.days }), better }
})

const onTarget = computed(() => {
  const { value } = props.result
  const target = props.card.target
  if (value === undefined || target === undefined) return undefined
  return higherIsBetter.value ? value >= target : value <= target
})
</script>

<template>
  <div class="dash-indicator">
    <template v-if="result.value !== undefined">
      <div class="dash-figure num" data-testid="indicator-value">
        {{ parts.figure }}<small v-if="parts.unit">{{ parts.unit }}</small>
      </div>
      <div v-if="delta" class="delta" :class="delta.better">{{ delta.text }}</div>
      <div v-if="card.target !== undefined" class="dash-target" :class="onTarget ? 'good' : 'bad'">
        {{ t('dash.targetIs', { target: formatValue(i18n, result.unit, card.target) }) }}
      </div>
    </template>
    <div v-else class="dash-figure none">—</div>
  </div>
</template>
