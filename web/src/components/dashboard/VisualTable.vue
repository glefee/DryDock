<script setup lang="ts">
import { computed } from 'vue'

import type { CardResult, DashboardCard } from '../../api/client'
import { foldSplits, formatValue, linkOf, rowLabel, splitLabel, valueLabel } from '../../dashboard/model'
import { STATUS_LEVEL } from '../../machines'
import { useI18n } from '../../i18n'
import SeverityMark from '../SeverityMark.vue'
import StatusMark from '../StatusMark.vue'

// The rows of a card as a table; some dimensions bring columns of their own.
const props = defineProps<{ card: DashboardCard; result: CardResult; label: string; pivot?: boolean }>()
const i18n = useI18n()
const { t } = i18n
const q = computed(() => props.card.query)
const kind = computed(() => {
  const { dataset, dimension } = q.value
  if (dimension === 'cve') return 'cve'
  if (dimension === 'machine' && dataset === 'machines') return 'machine'
  if (dimension === 'item') return 'item'
  return q.value.split ? 'pivot' : 'plain'
})

const pivot = computed(() => {
  const rows = foldSplits(props.result.rows, q.value.split ?? '')
  const splits = [...new Set(rows.map((row) => row.split ?? ''))]
  const keys = [...new Set(rows.map((row) => row.key))]
  const cell = new Map(rows.map((row) => [`${row.key}\u0000${row.split ?? ''}`, row.value]))
  const first = new Map<string, (typeof rows)[number]>()
  for (const row of rows) if (!first.has(row.key)) first.set(row.key, row)
  const heads = splits.map((split) => {
    const sample = rows.find((row) => row.split === split)
    return { key: split, label: sample ? splitLabel(i18n, q.value, sample) : split }
  })
  return {
    heads,
    lines: keys.map((k) => {
      const row = first.get(k) ?? { key: k, value: 0 }
      return { key: k, label: rowLabel(i18n, q.value, row), to: linkOf(q.value, row), cells: splits.map((split) => cell.get(`${k}\u0000${split}`) ?? 0) }
    }),
  }
})

const days = (n: string | undefined) => t('dash.unit.days', { n: Number(n ?? 0) })
</script>

<template>
  <div class="table-wrap dash-table">
    <table :aria-label="label">
      <thead v-if="kind === 'cve'">
        <tr>
          <th class="label">{{ t('vuln.id') }}</th>
          <th class="label">{{ t('report.severity') }}</th>
          <th class="label end">EPSS</th>
          <th class="label end">CVSS</th>
          <th class="label end">{{ t('identity.machines') }}</th>
          <th class="label end">{{ t('dash.column.openFor') }}</th>
        </tr>
      </thead>
      <thead v-else-if="kind === 'machine'">
        <tr>
          <th class="label">{{ t('dash.dimension.machine') }}</th>
          <th class="label">{{ t('dash.dimension.status') }}</th>
          <th class="label">{{ t('dash.dimension.os') }}</th>
          <th class="label">{{ t('dash.dimension.support') }}</th>
          <th class="label">{{ t('dash.dimension.evaluation') }}</th>
        </tr>
      </thead>
      <thead v-else-if="kind === 'item'">
        <tr>
          <th class="label">{{ t('dash.column.subject') }}</th>
          <th class="label">{{ t('dash.dimension.kind') }}</th>
          <th class="label">{{ t('dash.dimension.state') }}</th>
          <th class="label end">{{ t('dash.column.expires') }}</th>
        </tr>
      </thead>
      <thead v-else-if="kind === 'pivot'">
        <tr>
          <th class="label">{{ t(`dash.dimension.${q.dimension}` as never) }}</th>
          <th v-for="head in pivot.heads" :key="head.key" class="label end">{{ head.label }}</th>
        </tr>
      </thead>
      <thead v-else>
        <tr>
          <th class="label">{{ t(`dash.dimension.${q.dimension}` as never) }}</th>
          <th class="label end">{{ t(`dash.measure.${q.dataset}.${q.measure}` as never) }}</th>
        </tr>
      </thead>
      <tbody v-if="kind === 'pivot'">
        <tr v-for="line in pivot.lines" :key="line.key">
          <td><RouterLink v-if="line.to" :to="line.to">{{ line.label }}</RouterLink><template v-else>{{ line.label }}</template></td>
          <td v-for="(value, i) in line.cells" :key="i" class="end num">{{ formatValue(i18n, result.unit, value) }}</td>
        </tr>
      </tbody>
      <tbody v-else>
        <tr v-for="row in result.rows" :key="row.key">
          <template v-if="kind === 'cve'">
            <td class="nowrap">
              <RouterLink :to="`/vulnerabilities/${row.key}`" class="mono">{{ row.key }}</RouterLink>
              <span v-if="row.attributes?.kev === 'true'" class="tag">{{ t('vuln.exploited') }}</span>
            </td>
            <td class="nowrap"><SeverityMark v-if="row.attributes?.severity" :severity="row.attributes.severity as never" /></td>
            <td class="end num">{{ i18n.number(Math.round(Number(row.attributes?.epss ?? 0))) }} %</td>
            <td class="end num">{{ i18n.number(Number(row.attributes?.cvss ?? 0)) }}</td>
            <td class="end num">{{ i18n.number(Number(row.attributes?.machines ?? row.value)) }}</td>
            <td class="end num">{{ days(row.attributes?.ageDays) }}</td>
          </template>
          <template v-else-if="kind === 'machine'">
            <td><RouterLink :to="`/inventory/${row.key}`">{{ row.label }}</RouterLink></td>
            <td class="nowrap">
              <StatusMark :level="STATUS_LEVEL[row.attributes?.status as keyof typeof STATUS_LEVEL] ?? 'warning'">
                {{ valueLabel(i18n, q.dataset, 'status', row.attributes?.status ?? '') }}
              </StatusMark>
            </td>
            <td>{{ row.attributes?.os }}</td>
            <td>{{ valueLabel(i18n, q.dataset, 'support', row.attributes?.support ?? '') }}</td>
            <td>{{ row.attributes?.evaluatedAt ? i18n.date(row.attributes.evaluatedAt) : valueLabel(i18n, q.dataset, 'evaluation', 'never') }}</td>
          </template>
          <template v-else-if="kind === 'item'">
            <td>
              <span class="mono">{{ row.label }}</span>
              <small class="hint"> · {{ row.attributes?.target }}</small>
            </td>
            <td>{{ valueLabel(i18n, q.dataset, 'kind', row.attributes?.kind ?? '') }}</td>
            <td>{{ valueLabel(i18n, q.dataset, 'state', row.attributes?.state ?? '') }}</td>
            <td class="end num">{{ row.attributes?.expires ? i18n.date(row.attributes.expires) : '' }}</td>
          </template>
          <template v-else>
            <td>
              <RouterLink v-if="linkOf(q, row)" :to="linkOf(q, row)!">{{ rowLabel(i18n, q, row) }}</RouterLink>
              <template v-else>{{ rowLabel(i18n, q, row) }}</template>
            </td>
            <td class="end num">{{ formatValue(i18n, result.unit, row.value) }}</td>
          </template>
        </tr>
      </tbody>
    </table>
  </div>
</template>
