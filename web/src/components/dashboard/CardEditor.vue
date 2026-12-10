<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'

import { runDashboardQueries, type CardFilters, type CardQuery, type CardResult, type DashboardCard, type DashboardCatalogue, type Group } from '../../api/client'
import {
  datasetAbout,
  datasetLabel,
  dimensionLabel,
  fits,
  key,
  measureLabel,
  newCardId,
  preferredVisual,
  valueLabel,
  visualLabel,
  VISUALS,
  WIDTHS,
  type Visual,
} from '../../dashboard/model'
import { useI18n } from '../../i18n'
import TitleHint from '../TitleHint.vue'
import DashboardCardView from './DashboardCardView.vue'

const props = defineProps<{
  catalogue: DashboardCatalogue
  groups: Group[]
  cards: DashboardCard[]
  initial?: DashboardCard
  days: number
  groupId?: string
}>()
const emit = defineEmits<{ save: [card: DashboardCard]; close: [] }>()
const i18n = useI18n()
const { t } = i18n

const STATUS: Record<string, string[]> = { machines: ['ok', 'failing'], operations: ['succeeded', 'failed', 'running'] }
const KIND: Record<string, string[]> = { exceptions: ['waiver', 'risk'], operations: ['evaluation', 'check', 'apply'] }
const CHOICES: Partial<Record<'severityMin' | 'support' | 'evaluation' | 'state', string[]>> = {
  severityMin: ['low', 'medium', 'high', 'critical'],
  support: ['ended', 'ending', 'supported', 'unknown'],
  evaluation: ['recent', 'stale', 'never'],
  state: ['pending', 'active'],
}
const BOOLEANS = ['exploited', 'fixable', 'reboot'] as const
const NUMBERS = ['minAgeDays', 'expiresWithinDays'] as const

const start = props.initial
const dataset = ref(start?.query.dataset ?? props.catalogue.datasets[0]?.key ?? 'vulnerabilities')
const measure = ref(start?.query.measure ?? '')
const dimension = ref(start?.query.dimension ?? '')
const split = ref(start?.query.split ?? '')
const filters = ref<CardFilters>({ ...(start?.query.filters ?? {}) })
const visual = ref<Visual>(start?.visual ?? 'bars')
const title = ref(start?.title ?? '')
const description = ref(start?.description ?? '')
const width = ref<DashboardCard['width']>(start?.width ?? 6)
const limit = ref(start?.query.limit ?? 10)
const target = ref<number | undefined>(start?.target)

const current = computed(() => props.catalogue.datasets.find((d) => d.key === dataset.value))
const measureInfo = computed(() => current.value?.measures.find((m) => m.key === measure.value))
const dimensions = computed(() => measureInfo.value?.dimensions ?? [''])
const splits = computed(() => (current.value?.splits ?? []).filter((s) => s !== dimension.value && dimensions.value.includes(s)))

function chooseDataset(next: string) {
  if (next === dataset.value && measure.value) return
  dataset.value = next
  measure.value = current.value?.measures[0]?.key ?? ''
  filters.value = filters.value.groupId && current.value?.filters.includes('group') ? { groupId: filters.value.groupId } : {}
}
if (!measure.value) chooseDataset(dataset.value)

watch(measure, () => {
  if (!dimensions.value.includes(dimension.value)) dimension.value = dimensions.value.includes('') ? '' : (dimensions.value[0] ?? '')
})
watch(dimension, () => {
  if (split.value && !splits.value.includes(split.value)) split.value = ''
})

const query = computed<CardQuery>(() => {
  const clean: CardFilters = {}
  for (const [name, value] of Object.entries(filters.value)) {
    if (value !== undefined && value !== '' && !Number.isNaN(value)) (clean as Record<string, unknown>)[name] = value
  }
  return {
    dataset: dataset.value,
    measure: measure.value,
    dimension: dimension.value || undefined,
    split: split.value || undefined,
    filters: clean,
    limit: dimension.value ? limit.value : undefined,
  }
})

watch(
  query,
  (q) => {
    if (!fits(visual.value, q)) visual.value = preferredVisual(q)
  },
  { immediate: true },
)

const draft = computed<DashboardCard>(() => ({
  id: start?.id ?? newCardId(props.cards),
  title: title.value.trim() || undefined,
  titleKey: title.value.trim() ? undefined : start?.titleKey,
  description: description.value.trim() || undefined,
  descriptionKey: description.value.trim() ? undefined : start?.descriptionKey,
  width: width.value,
  visual: visual.value,
  query: query.value,
  target: target.value,
}))
const fallbackTitle = computed(() => t(measureLabel(dataset.value, measure.value)))
const saved = computed(() => (draft.value.title || draft.value.titleKey ? draft.value : { ...draft.value, title: fallbackTitle.value }))

// The preview runs the query as the card would.
const preview = ref<CardResult[]>()
const controller = new AbortController()
let timer: ReturnType<typeof setTimeout> | undefined
let call = 0
watch(
  () => [query.value, props.days, props.groupId] as const,
  () => {
    clearTimeout(timer)
    timer = setTimeout(async () => {
      const mine = ++call
      try {
        const results = await runDashboardQueries({ days: props.days, groupId: props.groupId || undefined, queries: [query.value] }, { signal: controller.signal })
        if (mine === call) preview.value = results
      } catch {
        if (mine === call) preview.value = undefined
      }
    }, 250)
  },
  { immediate: true, deep: true },
)
onBeforeUnmount(() => {
  clearTimeout(timer)
  controller.abort()
})

const groupName = (id: string) => props.groups.find((g) => g.id === id)?.name ?? ''
const has = (filter: string) => current.value?.filters.includes(filter) ?? false
const about = (k: string) => t(key('dash.field', k, 'about'))
const choiceLabel = (filter: string, value: string) =>
  filter === 'severityMin' ? valueLabel(i18n, dataset.value, 'severity', value) : valueLabel(i18n, dataset.value, filter, value)
const statusLabel = (value: string) => t(key('dash.filterValue.status', value))

function setNumber(name: (typeof NUMBERS)[number], value: string) {
  filters.value = { ...filters.value, [name]: value === '' ? undefined : Math.max(0, Math.min(3650, Math.round(Number(value)))) }
}
function setBoolean(name: (typeof BOOLEANS)[number], value: string) {
  filters.value = { ...filters.value, [name]: value === '' ? undefined : value === 'true' }
}
function setText(name: keyof CardFilters, value: string) {
  filters.value = { ...filters.value, [name]: value || undefined }
}
</script>

<template>
  <aside class="dash-editor" aria-labelledby="editor-title" data-testid="card-editor">
    <div class="dash-editor-head">
      <h2 id="editor-title"><TitleHint :hint="t('dash.editor.about')">{{ t(initial ? 'dash.editor.edit' : 'dash.editor.new') }}</TitleHint></h2>
      <button type="button" class="action" @click="emit('close')">{{ t('dash.editor.close') }}</button>
    </div>

    <ol class="dash-steps">
      <li>
        <span class="label"><TitleHint :hint="about('dataset')">{{ t('dash.field.dataset') }}</TitleHint></span>
        <div class="dash-choices" role="radiogroup" :aria-label="t('dash.field.dataset')">
          <button
            v-for="d in catalogue.datasets"
            :key="d.key"
            type="button"
            role="radio"
            :aria-checked="d.key === dataset"
            :data-testid="`dataset-${d.key}`"
            @click="chooseDataset(d.key)"
          >
            {{ t(datasetLabel(d.key)) }}<small>{{ t(datasetAbout(d.key)) }}</small>
          </button>
        </div>
      </li>
      <li>
        <label class="label" for="card-measure"><TitleHint :hint="about('measure')">{{ t('dash.field.measure') }}</TitleHint></label>
        <select id="card-measure" v-model="measure">
          <option v-for="m in current?.measures ?? []" :key="m.key" :value="m.key">{{ t(measureLabel(dataset, m.key)) }}</option>
        </select>
        <small class="hint">{{ t(key('dash.measure', dataset, measure, 'about')) }}</small>
      </li>
      <li>
        <label class="label" for="card-dimension"><TitleHint :hint="about('dimension')">{{ t('dash.field.dimension') }}</TitleHint></label>
        <select id="card-dimension" v-model="dimension">
          <option v-for="d in dimensions" :key="d" :value="d">{{ t(dimensionLabel(d)) }}</option>
        </select>
        <template v-if="dimension && splits.length > 0">
          <label class="label" for="card-split"><TitleHint :hint="about('split')">{{ t('dash.field.split') }}</TitleHint></label>
          <select id="card-split" v-model="split">
            <option value="">{{ t('dash.dimension.none') }}</option>
            <option v-for="s in splits" :key="s" :value="s">{{ t(dimensionLabel(s)) }}</option>
          </select>
        </template>
      </li>
      <li v-if="(current?.filters.length ?? 0) > 0">
        <span class="label"><TitleHint :hint="about('filters')">{{ t('dash.field.filters') }}</TitleHint></span>
        <div class="dash-filters">
          <label v-if="has('group')" class="dash-inline">
            <span><TitleHint :hint="about('group')">{{ t('dash.filter.group') }}</TitleHint></span>
            <select :value="filters.groupId ?? ''" data-testid="filter-group" @change="setText('groupId', ($event.target as HTMLSelectElement).value)">
              <option value="">{{ t('dash.any') }}</option>
              <option v-for="g in groups" :key="g.id" :value="g.id">{{ g.name }}</option>
            </select>
          </label>
          <template v-for="(values, name) in CHOICES" :key="name">
            <label v-if="has(name)" class="dash-inline">
              <span><TitleHint :hint="about(name)">{{ t(key('dash.filter', name)) }}</TitleHint></span>
              <select :value="filters[name] ?? ''" :data-testid="`filter-${name}`" @change="setText(name, ($event.target as HTMLSelectElement).value)">
                <option value="">{{ t('dash.any') }}</option>
                <option v-for="v in values" :key="v" :value="v">{{ choiceLabel(name, v) }}</option>
              </select>
            </label>
          </template>
          <label v-if="has('status')" class="dash-inline">
            <span><TitleHint :hint="about('status')">{{ t('dash.filter.status') }}</TitleHint></span>
            <select :value="filters.status ?? ''" data-testid="filter-status" @change="setText('status', ($event.target as HTMLSelectElement).value)">
              <option value="">{{ t('dash.any') }}</option>
              <option v-for="v in STATUS[dataset] ?? []" :key="v" :value="v">{{ statusLabel(v) }}</option>
            </select>
          </label>
          <label v-if="has('kind')" class="dash-inline">
            <span><TitleHint :hint="about('kind')">{{ t('dash.filter.kind') }}</TitleHint></span>
            <select :value="filters.kind ?? ''" data-testid="filter-kind" @change="setText('kind', ($event.target as HTMLSelectElement).value)">
              <option value="">{{ t('dash.any') }}</option>
              <option v-for="v in KIND[dataset] ?? []" :key="v" :value="v">{{ valueLabel(i18n, dataset, 'kind', v) }}</option>
            </select>
          </label>
          <template v-for="name in BOOLEANS" :key="name">
            <label v-if="has(name)" class="dash-inline">
              <span><TitleHint :hint="about(name)">{{ t(key('dash.filter', name)) }}</TitleHint></span>
              <select :value="filters[name] === undefined ? '' : String(filters[name])" :data-testid="`filter-${name}`" @change="setBoolean(name, ($event.target as HTMLSelectElement).value)">
                <option value="">{{ t('dash.any') }}</option>
                <option value="true">{{ t('dash.yes') }}</option>
                <option value="false">{{ t('dash.no') }}</option>
              </select>
            </label>
          </template>
          <template v-for="name in NUMBERS" :key="name">
            <label v-if="has(name)" class="dash-inline">
              <span><TitleHint :hint="about(name)">{{ t(key('dash.filter', name)) }}</TitleHint></span>
              <input
                type="number"
                min="0"
                max="3650"
                :value="filters[name] ?? ''"
                :data-testid="`filter-${name}`"
                @input="setNumber(name, ($event.target as HTMLInputElement).value)"
              />
            </label>
          </template>
        </div>
      </li>
      <li>
        <span class="label"><TitleHint :hint="about('visual')">{{ t('dash.field.visual') }}</TitleHint></span>
        <div class="dash-visuals" role="radiogroup" :aria-label="t('dash.field.visual')">
          <button
            v-for="v in VISUALS"
            :key="v"
            type="button"
            role="radio"
            :aria-checked="v === visual"
            :disabled="!fits(v, query)"
            :title="t(key('dash.visual', v, 'about'))"
            :data-testid="`visual-${v}`"
            @click="visual = v"
          >
            <svg viewBox="0 0 36 22" aria-hidden="true" :class="`glyph-${v}`">
              <text v-if="v === 'indicator'" x="6" y="17">42</text>
              <path v-else-if="v === 'line'" d="M2 18 L12 10 L22 13 L34 4" />
              <path v-else-if="v === 'area'" d="M2 20 L12 10 L22 13 L34 6 L34 20Z" />
              <path v-else-if="v === 'bars'" d="M2 5 H28 M2 11 H20 M2 17 H12" />
              <path v-else-if="v === 'columns'" d="M6 20 V8 M14 20 V4 M22 20 V12 M30 20 V9" />
              <g v-else-if="v === 'donut'"><circle cx="18" cy="11" r="8" /><circle cx="18" cy="11" r="4" /></g>
              <path v-else-if="v === 'table'" d="M2 4 H34 M2 10 H34 M2 16 H34 M14 2 V20" />
              <path v-else d="M2 2 H34 V20 H2Z M2 9 H34 M2 15 H34 M12 2 V20 M23 2 V20" />
            </svg>
            {{ t(visualLabel(v)) }}
          </button>
        </div>
      </li>
      <li>
        <span class="label"><TitleHint :hint="about('presentation')">{{ t('dash.field.presentation') }}</TitleHint></span>
        <label class="dash-inline">
          <span><TitleHint :hint="about('title')">{{ t('dash.field.title') }}</TitleHint></span>
          <input v-model="title" type="text" maxlength="80" :placeholder="start?.titleKey ? '' : fallbackTitle" data-testid="card-title" />
        </label>
        <label class="dash-inline">
          <span><TitleHint :hint="about('description')">{{ t('dash.field.description') }}</TitleHint></span>
          <textarea v-model="description" rows="2" maxlength="400" data-testid="card-description"></textarea>
        </label>
        <label v-if="dimension && dimension !== 'day'" class="dash-inline">
          <span><TitleHint :hint="about('limit')">{{ t('dash.field.limit') }}</TitleHint></span>
          <select v-model.number="limit">
            <option v-for="n in [5, 8, 10, 20, 50]" :key="n" :value="n">{{ t('dash.sub.first', { n }) }}</option>
          </select>
        </label>
        <label class="dash-inline">
          <span><TitleHint :hint="about('width')">{{ t('dash.field.width') }}</TitleHint></span>
          <select v-model.number="width" data-testid="card-width">
            <option v-for="w in WIDTHS" :key="w" :value="w">{{ t('dash.widthIs', { n: w }) }}</option>
          </select>
        </label>
        <label v-if="['indicator', 'line', 'bars'].includes(visual)" class="dash-inline">
          <span><TitleHint :hint="about('target')">{{ t('dash.field.target') }}</TitleHint></span>
          <input
            type="number"
            min="0"
            :value="target ?? ''"
            @input="target = ($event.target as HTMLInputElement).value === '' ? undefined : Number(($event.target as HTMLInputElement).value)"
          />
        </label>
      </li>
    </ol>

    <div class="label">{{ t('dash.editor.preview') }}</div>
    <div class="dash-preview">
      <DashboardCardView :card="{ ...saved, width: 12 }" :results="preview" reference="+" :days="days" :group-name="groupName" />
    </div>

    <p class="dash-safety">{{ t('dash.editor.safety') }}</p>
    <div class="actions">
      <button type="button" class="action primary" data-testid="card-save" @click="emit('save', saved)">
        {{ t(initial ? 'dash.editor.apply' : 'dash.editor.add') }}
      </button>
    </div>
  </aside>
</template>
