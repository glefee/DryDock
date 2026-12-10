<script setup lang="ts">
import { computed } from 'vue'

import type { CardResult, DashboardCard } from '../../api/client'
import { cardAbout, cardTitle, dimensionLabel, formatValue, rowLabel, splitLabel, WIDTHS } from '../../dashboard/model'
import { useI18n } from '../../i18n'
import TitleHint from '../TitleHint.vue'
import VisualBars from './VisualBars.vue'
import VisualDonut from './VisualDonut.vue'
import VisualHeatmap from './VisualHeatmap.vue'
import VisualIndicator from './VisualIndicator.vue'
import VisualSeries from './VisualSeries.vue'
import VisualTable from './VisualTable.vue'

const props = defineProps<{
  card: DashboardCard
  results?: CardResult[]
  reference: string
  days: number
  groupName: (id: string) => string
  editing?: boolean
  first?: boolean
  last?: boolean
}>()
const emit = defineEmits<{ edit: []; remove: []; widen: []; move: [step: number] }>()
const i18n = useI18n()
const { t } = i18n

const result = computed(() => props.results?.[0])
const extras = computed(() => props.results?.slice(1) ?? [])
const title = computed(() => cardTitle(i18n, props.card))
const about = computed(() => cardAbout(i18n, props.card, props.groupName))
const empty = computed(() => {
  const r = result.value
  if (!r || r.error) return false
  return props.card.visual === 'indicator' ? r.value === undefined : r.rows.length === 0 || r.rows.every((row) => row.value === 0)
})
const sub = computed(() => {
  const q = props.card.query
  if (q.dimension === 'day') return t('dash.sub.days', { n: props.days })
  if (q.limit && q.dimension && !['severity', 'age', 'status', 'support', 'evaluation', 'reboot', 'state', 'kind', 'eol', 'expiry'].includes(q.dimension))
    return t('dash.sub.first', { n: q.limit })
  return ''
})
const chart = computed(() => !['indicator', 'table', 'heatmap'].includes(props.card.visual))
const nextWidth = computed(() => WIDTHS[(WIDTHS.indexOf(props.card.width) + 1) % WIDTHS.length] ?? 12)
</script>

<template>
  <section
    class="dash-card"
    :class="{ kpi: card.visual === 'indicator' }"
    :style="{ '--w': card.width }"
    :aria-labelledby="`card-${card.id}`"
    :data-testid="`card-${card.id}`"
  >
    <div class="dash-card-head">
      <span class="zone-ref">{{ reference }}</span>
      <h2 :id="`card-${card.id}`" class="dash-card-title"><TitleHint :hint="about">{{ title }}</TitleHint></h2>
      <span v-if="sub && !editing" class="dash-card-sub">{{ sub }}</span>
      <span v-if="editing" class="dash-tools">
        <button type="button" :disabled="first" :aria-label="t('dash.moveEarlier', { card: title })" :title="t('dash.moveEarlier', { card: title })" @click="emit('move', -1)">←</button>
        <button type="button" :disabled="last" :aria-label="t('dash.moveLater', { card: title })" :title="t('dash.moveLater', { card: title })" @click="emit('move', 1)">→</button>
        <button
          type="button"
          :aria-label="t('dash.widen', { card: title, width: card.width, next: nextWidth })"
          :title="t('dash.widen', { card: title, width: card.width, next: nextWidth })"
          data-testid="card-widen"
          @click="emit('widen')"
        >
          ↔ {{ card.width }}
        </button>
        <button type="button" :aria-label="t('dash.editCard', { card: title })" :title="t('dash.editCard', { card: title })" data-testid="card-edit" @click="emit('edit')">✎</button>
        <button type="button" :aria-label="t('dash.removeCard', { card: title })" :title="t('dash.removeCard', { card: title })" data-testid="card-remove" @click="emit('remove')">×</button>
      </span>
    </div>

    <p v-if="!result" class="dash-loading" aria-busy="true">{{ t('dash.loading') }}</p>
    <p v-else-if="result.error" class="notice">{{ t('dash.refused') }}</p>
    <p v-else-if="empty" class="list-note">{{ t('dash.empty') }}</p>
    <template v-else>
      <VisualIndicator v-if="card.visual === 'indicator'" :card="card" :result="result" :days="days" />
      <VisualSeries v-else-if="card.visual === 'line' || card.visual === 'area'" :card="card" :result="result" :extras="extras" :label="title" />
      <VisualBars v-else-if="card.visual === 'bars' || card.visual === 'columns'" :card="card" :result="result" :label="title" />
      <VisualDonut v-else-if="card.visual === 'donut'" :card="card" :result="result" :label="title" />
      <VisualHeatmap v-else-if="card.visual === 'heatmap'" :card="card" :result="result" :label="title" />
      <VisualTable v-else :card="card" :result="result" :label="title" />

      <details v-if="chart" class="data">
        <summary>{{ t('dash.data') }}</summary>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{{ t(dimensionLabel(card.query.dimension ?? '')) }}</th>
                <th v-if="card.query.split">{{ t(dimensionLabel(card.query.split)) }}</th>
                <th class="end">{{ title }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="row in result.rows" :key="`${row.key}-${row.split ?? ''}`">
                <td>{{ rowLabel(i18n, card.query, row) }}</td>
                <td v-if="card.query.split">{{ splitLabel(i18n, card.query, row) }}</td>
                <td class="end num">{{ formatValue(i18n, result.unit, row.value) }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </details>
    </template>
  </section>
</template>
