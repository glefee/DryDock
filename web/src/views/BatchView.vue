<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'

import { ApiError, applyRemediation, checkRemediation, listRemediations, type Job, type Remediation } from '../api/client'
import StatusMark, { type StatusLevel } from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { useFailure } from '../failure'
import { messageFor, useI18n, type MessageKey } from '../i18n'
import { useSession } from '../session'

const props = defineProps<{ id: string }>()

const { t } = useI18n()
const { failure, report } = useFailure()
const session = useSession()
const controller = new AbortController()

const remediations = ref<Remediation[]>([])
const loaded = ref(false)
const busy = ref(false)
const confirmed = ref(false)
// What the server answered for each machine at the last request.
const refused = ref(new Map<string, MessageKey>())
let timer: ReturnType<typeof setTimeout> | undefined

// Machines left out when the batch was prepared; known to the page that prepared it.
const skipped = (history.state?.skipped ?? []) as { machine: { id: string; name: string }; reason: string }[]

const STATUS_LEVEL: Record<Remediation['status'], StatusLevel> = {
  draft: 'warning',
  applying: 'warning',
  applied: 'good',
  failed: 'critical',
  expired: 'serious',
}

const open = (item: Remediation) => item.canRun && (item.status === 'draft' || item.status === 'failed')
const pending = (item: Remediation) => item.lastRun?.status === 'queued' || item.lastRun?.status === 'running'
const ready = computed(() => remediations.value.filter((item) => open(item) && !pending(item)))
// A batch is applied progressively: a first machine alone, then the others;
// after a failure only the failed ones may be applied again.
const halted = computed(() => remediations.value.some((item) => item.status === 'failed'))
const started = computed(() => remediations.value.some((item) => item.status === 'applied'))
const applicable = computed(() =>
  halted.value ? ready.value.filter((item) => item.status === 'failed') : started.value ? ready.value : ready.value.slice(0, 1),
)
const runnable = ready
const playbooks = computed(() => new Set(remediations.value.map((item) => item.sha256)).size)
const reauth = computed(() => `/auth/login?fresh=1&return=${encodeURIComponent(`/compliance/batches/${props.id}`)}`)
const needsLogin = computed(() => [...refused.value.values()].includes('error.recent_login_required'))

async function load() {
  try {
    remediations.value = await listRemediations({ batch: props.id }, { signal: controller.signal })
    loaded.value = true
    clearTimeout(timer)
    if (remediations.value.some(pending)) timer = setTimeout(() => void load(), 2000)
  } catch (error) {
    report(error)
  }
}

// Each machine keeps its own remediation: one refusal does not stop the others.
async function runAll(action: (id: string, sha256: string) => Promise<Job>, targets = runnable.value) {
  if (busy.value) return
  busy.value = true
  failure.value = undefined
  refused.value = new Map()
  for (const item of targets) {
    try {
      await action(item.id, item.sha256)
    } catch (error) {
      if (error instanceof DOMException && error.name === 'AbortError') break
      const code = error instanceof ApiError ? error.code : 'unexpected'
      refused.value.set(item.id, messageFor('error', code) ?? 'error.unexpected')
    }
  }
  confirmed.value = false
  busy.value = false
  await load()
}

const checkAll = () => runAll((id, sha256) => checkRemediation(id, { sha256 }, { signal: controller.signal }))
const applyAll = () => runAll((id, sha256) => applyRemediation(id, { sha256 }, { signal: controller.signal }), applicable.value)

onBeforeUnmount(() => {
  clearTimeout(timer)
  controller.abort()
})
void load()
</script>

<template>
  <div class="machine-head">
    <div class="crumbs"><RouterLink to="/compliance">{{ t('nav.compliance') }}</RouterLink></div>
  </div>

  <p v-if="failure" class="notice page" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>

  <section v-if="loaded" class="zone lead" aria-labelledby="batch-title">
    <div class="zone-head">
      <span class="zone-ref">A1</span>
      <h1 id="batch-title" class="zone-title"><TitleHint :hint="t('batch.titleAbout')">{{ t('batch.title') }}</TitleHint></h1>
      <p class="zone-sub" data-testid="batch-summary">{{ t('batch.summary', { machines: remediations.length, playbooks }) }}</p>
    </div>

    <p v-if="needsLogin" class="notice" role="alert">
      <StatusMark level="critical" /> {{ t('error.recent_login_required') }} <a :href="reauth">{{ t('remedy.reauth') }}</a>
    </p>

    <div v-if="remediations.length > 0" class="table-wrap">
      <table data-testid="batch">
        <thead>
          <tr>
            <th class="label">{{ t('soft.search.machine') }}</th>
            <th class="label end">{{ t('remedy.ruleCount') }}</th>
            <th class="label">{{ t('remedy.playbook') }}</th>
            <th class="label">{{ t('inv.status') }}</th>
            <th class="label">{{ t('batch.lastRun') }}</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in remediations" :key="item.id">
            <td>
              <RouterLink :to="`/inventory/${item.machine.id}`" class="mono">{{ item.machine.name }}</RouterLink>
            </td>
            <td class="end num">{{ item.included }}</td>
            <td class="mono" :title="item.sha256">{{ item.sha256.slice(0, 12) }}</td>
            <td>
              <StatusMark :level="STATUS_LEVEL[item.status]">{{ t(`remedy.status.${item.status}`) }}</StatusMark>
              <div v-if="!item.canRun" class="hint">{{ t('batch.noProfile') }}</div>
            </td>
            <td>
              <template v-if="refused.get(item.id)">{{ t(refused.get(item.id)!) }}</template>
              <template v-else-if="item.lastRun">
                {{ t(`job.kind.${item.lastRun.kind}`) }} · {{ t(`job.status.${item.lastRun.status}`) }}
                <template v-if="item.lastRun.status === 'failed'"> — {{ t(messageFor('job.error', item.lastRun.error) ?? 'job.error.failed') }}</template>
              </template>
            </td>
            <td class="end">
              <RouterLink class="action" :to="`/compliance/remediations/${item.id}`">{{ t('batch.read') }}</RouterLink>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else class="list-note">{{ t('batch.empty') }}</p>

    <div v-if="skipped.length > 0" data-testid="batch-skipped">
      <p class="label">{{ t('batch.skipped') }}</p>
      <ul class="plain">
        <li v-for="entry in skipped" :key="entry.machine.id">
          <span class="mono">{{ entry.machine.name }}</span> — {{ t(messageFor('batch.reason', entry.reason) ?? 'batch.reason.no_fix') }}
        </li>
      </ul>
    </div>

    <form v-if="session.can('operator') && runnable.length > 0" class="form" @submit.prevent="applyAll">
      <label class="check">
        <input v-model="confirmed" type="checkbox" :disabled="busy" />
        {{ t('batch.confirm', { count: runnable.length }) }}
      </label>
      <div class="actions spaced">
        <button class="action" type="button" :disabled="busy" @click="checkAll">{{ t('batch.check', { count: runnable.length }) }}</button>
        <button class="action primary" type="submit" :disabled="busy || !confirmed || applicable.length === 0">
          {{ t(halted ? 'batch.applyAgain' : started ? 'batch.apply' : 'batch.applyFirst', { count: applicable.length, machine: applicable[0]?.machine.name ?? '' }) }}
        </button>
      </div>
      <p v-if="halted" class="notice" data-testid="batch-halted"><StatusMark level="serious" /> {{ t('batch.halted') }}</p>
      <p v-else-if="!started && ready.length > 1" class="hint" data-testid="batch-canary">{{ t('batch.canary') }}</p>
      <p class="hint">{{ t('batch.hint') }}</p>
    </form>
  </section>
</template>
