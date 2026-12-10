<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import {
  createDashboard,
  deleteDashboard,
  getDashboardCatalogue,
  getComplianceSummary,
  listDashboards,
  listGroups,
  runDashboardQueries,
  updateDashboard,
  type CardQuery,
  type CardResult,
  type Dashboard,
  type DashboardCard,
  type DashboardCatalogue,
  type Group,
  type ComplianceSummary,
} from '../api/client'
import CardEditor from '../components/dashboard/CardEditor.vue'
import DashboardCardView from '../components/dashboard/DashboardCardView.vue'
import SegmentedControl from '../components/SegmentedControl.vue'
import StatusMark from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { PERIODS, WIDTHS } from '../dashboard/model'
import { useFailure } from '../failure'
import { useI18n } from '../i18n'

interface Draft {
  id?: string
  name: string
  description: string
  shared: boolean
  cards: DashboardCard[]
}

const DEFAULT_DAYS = 30
const i18n = useI18n()
const { t, number } = i18n
const { failure, report } = useFailure()
const route = useRoute()
const router = useRouter()
const controller = new AbortController()

const boards = ref<Dashboard[]>([])
const groups = ref<Group[]>([])
const catalogue = ref<DashboardCatalogue>()
const summary = ref<ComplianceSummary>()
const results = ref(new Map<string, CardResult[]>())
const draft = ref<Draft>()
const editor = ref<{ index?: number }>()
const busy = ref(false)
const confirming = ref(false)

const boardId = computed(() => (typeof route.query.board === 'string' ? route.query.board : 'direction'))
const groupId = computed(() => (typeof route.query.group === 'string' ? route.query.group : ''))
const days = computed(() => {
  const value = Number(route.query.days)
  return (PERIODS as readonly number[]).includes(value) ? value : DEFAULT_DAYS
})
const board = computed(() => boards.value.find((b) => b.id === boardId.value))
const cards = computed(() => draft.value?.cards ?? board.value?.cards ?? [])
const editing = computed(() => draft.value !== undefined)
const groupName = (id: string) => groups.value.find((g) => g.id === id)?.name ?? ''

function boardName(b: Dashboard): string {
  return b.builtin ? t(b.id === 'technical' ? 'dash.board.technical' : 'dash.board.direction') : b.name
}
function boardOption(b: Dashboard): string {
  if (b.builtin) return t('dash.board.builtin', { name: boardName(b) })
  if (!b.shared) return t('dash.board.private', { name: b.name })
  return t('dash.board.shared', { name: b.name, owner: b.owner ?? '' })
}

function navigate(change: { board?: string; group?: string; days?: number }) {
  const next = { board: boardId.value, group: groupId.value, days: days.value, ...change }
  void router.replace({
    query: {
      board: next.board === 'direction' ? undefined : next.board,
      group: next.group || undefined,
      days: next.days === DEFAULT_DAYS ? undefined : String(next.days),
    },
  })
}

const periodOptions = computed(() => PERIODS.map((n) => ({ value: String(n), label: n === 365 ? t('dash.period.year') : t('dash.period.days', { n }) })))
const period = computed({
  get: () => String(days.value),
  set: (value: string) => navigate({ days: Number(value) }),
})

// Each card asks its own query, then one per extra measure, in that order.
function queriesOf(card: DashboardCard): CardQuery[] {
  return [card.query, ...(card.extraMeasures ?? []).map((measure) => ({ ...card.query, measure }))]
}

let call = 0
let timer: ReturnType<typeof setTimeout> | undefined
async function refresh() {
  const mine = ++call
  const list = cards.value
  if (list.length === 0) {
    results.value = new Map()
    return
  }
  try {
    const answers = await runDashboardQueries(
      { days: days.value, groupId: groupId.value || undefined, queries: list.flatMap(queriesOf) },
      { signal: controller.signal },
    )
    if (mine !== call) return
    const next = new Map<string, CardResult[]>()
    let at = 0
    for (const card of list) {
      const count = queriesOf(card).length
      next.set(card.id, answers.slice(at, at + count))
      at += count
    }
    results.value = next
  } catch (error) {
    report(error)
  }
}
watch(
  () => [cards.value.map((c) => [c.id, c.query, c.extraMeasures]), days.value, groupId.value] as const,
  () => {
    clearTimeout(timer)
    timer = setTimeout(() => void refresh(), editing.value ? 300 : 0)
  },
  { deep: true, immediate: true },
)

watch(
  () => [boardId.value, groupId.value, days.value] as const,
  async ([id]) => {
    summary.value = undefined
    if (id !== 'direction') return
    try {
      summary.value = await getComplianceSummary({ group: groupId.value, days: days.value }, { signal: controller.signal })
    } catch (error) {
      report(error)
    }
  },
  { immediate: true },
)

async function loadBoards() {
  boards.value = await listDashboards({ signal: controller.signal })
}
loadBoards().catch(report)
listGroups({ signal: controller.signal })
  .then((all) => (groups.value = all))
  .catch(report)

watch(boardId, () => {
  draft.value = undefined
  editor.value = undefined
  confirming.value = false
})

onBeforeUnmount(() => {
  clearTimeout(timer)
  controller.abort()
})

const tenth = (value: number) => Math.round(value * 10) / 10
const signed = computed(() => new Intl.NumberFormat(i18n.locale, { signDisplay: 'exceptZero', maximumFractionDigits: 1 }))
const trend = computed(() => {
  const p = summary.value
  if (p?.score === undefined || p.before === undefined) return undefined
  const delta = tenth(p.score - p.before)
  const k = delta >= 0.5 ? 'dash.verdict.up' : delta <= -0.5 ? 'dash.verdict.down' : 'dash.verdict.steady'
  return t(k, { delta: signed.value.format(delta), days: p.compareDays })
})

const verdictRest = computed(() => {
  const p = summary.value
  if (!p) return ''
  const parts = [p.waivedScore === undefined || p.score === undefined || tenth(p.waivedScore) === tenth(p.score) ? '' : ` ${t('dash.verdict.waived', { score: number(tenth(p.waivedScore)) })}`, ` ${t('dash.verdict.target', { target: p.target })}`]
  if (trend.value) parts.push(`, ${trend.value}`)
  return parts.join('')
})

async function ensureCatalogue() {
  if (!catalogue.value) catalogue.value = await getDashboardCatalogue({ signal: controller.signal })
}

async function begin(next: Draft) {
  try {
    await ensureCatalogue()
    draft.value = next
    confirming.value = false
  } catch (error) {
    report(error)
  }
}
const clone = (list: readonly DashboardCard[]): DashboardCard[] => JSON.parse(JSON.stringify(list)) as DashboardCard[]

function customise() {
  const b = board.value
  if (b) void begin({ id: b.id, name: b.name, description: b.description, shared: b.shared, cards: clone(b.cards) })
}
function duplicate() {
  const b = board.value
  if (b) void begin({ name: t('dash.copyOf', { name: boardName(b) }), description: b.description, shared: false, cards: clone(b.cards) })
}
function startNew() {
  void begin({ name: t('dash.newBoard'), description: '', shared: false, cards: [] })
}
function cancel() {
  draft.value = undefined
  editor.value = undefined
  confirming.value = false
}

function move(index: number, step: number) {
  const list = draft.value?.cards
  const card = list?.[index]
  if (!list || !card || index + step < 0 || index + step >= list.length) return
  list.splice(index, 1)
  list.splice(index + step, 0, card)
}
function widen(index: number) {
  const card = draft.value?.cards[index]
  if (card) card.width = WIDTHS[(WIDTHS.indexOf(card.width) + 1) % WIDTHS.length] ?? 6
}
function remove(index: number) {
  draft.value?.cards.splice(index, 1)
  editor.value = undefined
}
function place(card: DashboardCard) {
  const list = draft.value?.cards
  if (!list) return
  const index = editor.value?.index
  if (index === undefined) list.push(card)
  else list.splice(index, 1, card)
  editor.value = undefined
}

const nameValid = computed(() => (draft.value?.name.trim().length ?? 0) > 0)

async function save() {
  const d = draft.value
  if (!d || !nameValid.value) return
  busy.value = true
  try {
    const request = { name: d.name.trim(), description: d.description.trim(), shared: d.shared, cards: d.cards }
    const saved = d.id ? await updateDashboard(d.id, request) : await createDashboard(request)
    await loadBoards()
    draft.value = undefined
    editor.value = undefined
    failure.value = undefined
    if (saved.id !== boardId.value) navigate({ board: saved.id })
  } catch (error) {
    report(error)
  } finally {
    busy.value = false
  }
}

async function destroy() {
  const id = draft.value?.id
  if (!id) return
  busy.value = true
  try {
    await deleteDashboard(id)
    draft.value = undefined
    await loadBoards()
    navigate({ board: 'direction' })
  } catch (error) {
    report(error)
  } finally {
    busy.value = false
    confirming.value = false
  }
}

const reference = (index: number) => String(index + 1).padStart(2, '0')
</script>

<template>
  <div class="dash" :class="{ editing, 'with-editor': editor !== undefined }">
    <div class="dash-head">
      <label class="dash-pick">
        <span class="label"><TitleHint :hint="t('dash.boardAbout')">{{ t('dash.boardLabel') }}</TitleHint></span>
        <select :value="boardId" :disabled="editing" data-testid="dash-board" @change="navigate({ board: ($event.target as HTMLSelectElement).value })">
          <option v-for="b in boards" :key="b.id" :value="b.id">{{ boardOption(b) }}</option>
        </select>
      </label>
      <label class="dash-pick">
        <span class="label"><TitleHint :hint="t('dash.scopeAbout')">{{ t('dash.scope') }}</TitleHint></span>
        <select :value="groupId" data-testid="dash-scope" @change="navigate({ group: ($event.target as HTMLSelectElement).value })">
          <option value="">{{ t('dash.fleet') }}</option>
          <option v-for="g in groups" :key="g.id" :value="g.id">{{ g.name }}</option>
        </select>
      </label>
      <div class="dash-pick">
        <span class="label"><TitleHint :hint="t('dash.periodAbout')">{{ t('dash.period') }}</TitleHint></span>
        <SegmentedControl v-model="period" :label="t('dash.period')" :options="periodOptions" data-testid="dash-period" />
      </div>

      <div v-if="!editing" class="dash-actions">
        <button v-if="board?.editable && !board.builtin" type="button" class="action" data-testid="dash-customise" @click="customise">
          {{ t('dash.customise') }}
        </button>
        <button v-if="board" type="button" class="action" data-testid="dash-duplicate" @click="duplicate">{{ t('dash.duplicate') }}</button>
        <button type="button" class="action" data-testid="dash-new" @click="startNew">{{ t('dash.new') }}</button>
      </div>
      <div v-else class="dash-actions">
        <template v-if="draft?.id">
          <button v-if="!confirming" type="button" class="action" :disabled="busy" data-testid="dash-delete" @click="confirming = true">
            {{ t('dash.delete') }}
          </button>
          <button v-else type="button" class="action danger" :disabled="busy" data-testid="dash-delete-confirm" @click="destroy">
            {{ t('dash.deleteConfirm') }}
          </button>
        </template>
        <button type="button" class="action" :disabled="busy" data-testid="dash-cancel" @click="cancel">{{ t('dash.cancel') }}</button>
        <button type="button" class="action primary" :disabled="busy || !nameValid" data-testid="dash-save" @click="save">{{ t('dash.save') }}</button>
      </div>
    </div>

    <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>

    <div v-if="draft" class="dash-settings" data-testid="dash-settings">
      <label class="dash-inline">
        <span><TitleHint :hint="t('dash.field.boardName.about')">{{ t('dash.field.boardName') }}</TitleHint></span>
        <input v-model="draft.name" type="text" maxlength="80" required data-testid="dash-name" />
      </label>
      <label class="dash-inline">
        <span><TitleHint :hint="t('dash.field.boardDescription.about')">{{ t('dash.field.boardDescription') }}</TitleHint></span>
        <input v-model="draft.description" type="text" maxlength="400" data-testid="dash-description" />
      </label>
      <label class="dash-check">
        <input v-model="draft.shared" type="checkbox" data-testid="dash-shared" />
        <TitleHint :hint="t('dash.field.shared.about')">{{ t('dash.field.shared') }}</TitleHint>
      </label>
    </div>
    <template v-else-if="board">
      <h1 class="dash-title">
        <TitleHint :hint="board.builtin ? t(board.id === 'technical' ? 'dash.board.technical.about' : 'dash.board.direction.about') : board.description || t('dash.board.custom.about')">
          {{ boardName(board) }}
        </TitleHint>
      </h1>
      <p v-if="!board.builtin && board.owner" class="hint">{{ t(board.shared ? 'dash.ownedShared' : 'dash.ownedPrivate', { owner: board.owner }) }}</p>
    </template>

    <p v-if="!editing && boardId === 'direction' && summary" class="verdict" data-testid="dash-verdict" aria-live="polite">
      <template v-if="summary.score === undefined">{{ t('dash.verdict.none') }}</template>
      <template v-else>
        {{ groupId ? t('dash.verdict.group', { group: groupName(groupId) }) : t('dash.verdict.fleet') }}
        <strong data-testid="dash-score">{{ number(tenth(summary.score)) }} %</strong>{{ verdictRest }}.
      </template>
      <template v-if="summary.exploited.cves > 0">
        <strong>{{ t('dash.verdict.exploited', { cves: summary.exploited.cves, machines: summary.exploited.machines }) }}</strong>
      </template>
      <template v-else>{{ t('dash.verdict.noExploited') }}</template>
      <template v-if="summary.support.ended > 0">
        <strong>{{ t('dash.verdict.unsupported', { n: summary.support.ended }) }}</strong>
      </template>
    </p>

    <div class="dash-grid" data-testid="dash-grid">
      <DashboardCardView
        v-for="(card, index) in cards"
        :key="card.id"
        :card="card"
        :results="results.get(card.id)"
        :reference="reference(index)"
        :days="days"
        :group-name="groupName"
        :editing="editing"
        :first="index === 0"
        :last="index === cards.length - 1"
        @move="move(index, $event)"
        @widen="widen(index)"
        @edit="editor = { index }"
        @remove="remove(index)"
      />
      <button v-if="editing" type="button" class="dash-add" data-testid="dash-add" @click="editor = {}">
        <span aria-hidden="true">+</span> {{ t('dash.addCard') }}
      </button>
    </div>
    <p v-if="cards.length === 0 && !editing" class="list-note">{{ t('dash.noCards') }}</p>

    <CardEditor
      v-if="editor && catalogue && draft"
      :key="editor.index ?? 'new'"
      :catalogue="catalogue"
      :groups="groups"
      :cards="draft.cards"
      :initial="editor.index === undefined ? undefined : draft.cards[editor.index]"
      :days="days"
      :group-id="groupId"
      @save="place"
      @close="editor = undefined"
    />
  </div>
</template>
