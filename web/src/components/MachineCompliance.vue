<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'

import {
  cancelJob,
  evaluateMachine,
  listBaselines,
  listJobs,
  listMachineReports,
  setMachineBaseline,
  type Baseline,
  type Job,
  type Machine,
  type Report,
} from '../api/client'
import { useFailure } from '../failure'
import { useI18n } from '../i18n'
import { useSession } from '../session'
import JobStatus from './JobStatus.vue'
import PeriodPicker from './PeriodPicker.vue'
import ProfilePicker, { fromChoice, toChoice } from './ProfilePicker.vue'
import StatusMark from './StatusMark.vue'

const props = defineProps<{ machine: Machine; zone: string }>()
const emit = defineEmits<{ changed: [machine: Machine] }>()

const { t, dateTime, number } = useI18n()
const session = useSession()
const { failure, report } = useFailure()
const controller = new AbortController()

const baselines = ref<Baseline[]>([])
const reports = ref<Report[]>([])
const job = ref<Job>()
const choice = ref('')
const every = ref(0)
const busy = ref(false)
let timer: ReturnType<typeof setTimeout> | undefined

const own = computed(() => (props.machine.baseline && !props.machine.baseline.group ? props.machine.baseline : undefined))
const pending = computed(() => job.value?.status === 'queued' || job.value?.status === 'running')

async function refresh() {
  try {
    const [jobs, history] = await Promise.all([
      listJobs(props.machine.id, { signal: controller.signal }),
      listMachineReports(props.machine.id, { signal: controller.signal }),
    ])
    // The other jobs of the machine are remediations and updates, shown with them.
    job.value = jobs.find((item) => item.kind === 'evaluation')
    reports.value = history
    clearTimeout(timer)
    if (pending.value) timer = setTimeout(() => void refresh(), 2000)
  } catch (error) {
    report(error)
  }
}

async function run(action: () => Promise<unknown>) {
  if (busy.value) return
  busy.value = true
  failure.value = undefined
  try {
    await action()
    await refresh()
  } catch (error) {
    report(error)
  } finally {
    busy.value = false
  }
}

const request = computed(() => {
  const chosen = fromChoice(choice.value)
  return chosen.baselineId && every.value > 0 ? { ...chosen, everyHours: every.value } : chosen
})
const unchanged = computed(() => choice.value === toChoice(own.value) && every.value === (own.value?.everyHours ?? 0))

const assign = () =>
  run(async () => emit('changed', await setMachineBaseline(props.machine.id, request.value, { signal: controller.signal })))

const evaluate = () => run(() => evaluateMachine(props.machine.id, {}, { signal: controller.signal }))

const cancel = () => run(() => cancelJob(job.value?.id ?? '', { signal: controller.signal }))

watch(
  () => props.machine,
  () => {
    choice.value = toChoice(own.value)
    every.value = own.value?.everyHours ?? 0
  },
  { immediate: true },
)

onBeforeUnmount(() => {
  clearTimeout(timer)
  controller.abort()
})
void refresh()
listBaselines({ signal: controller.signal })
  .then((list) => (baselines.value = list))
  .catch(report)
</script>

<template>
  <section class="zone" aria-labelledby="compliance-title">
    <div class="zone-head">
      <span class="zone-ref">{{ zone }}</span>
      <h2 id="compliance-title" class="zone-title">{{ t('eval.title') }}</h2>
      <p v-if="machine.baseline" class="zone-sub" data-testid="machine-profile">
        {{ machine.baseline.baselineName }} · {{ machine.baseline.profileTitle }}
        <template v-if="machine.baseline.group"> · {{ t('eval.fromGroup', { group: machine.baseline.group }) }}</template>
        <template v-if="machine.baseline.everyHours"> · {{ t('period.every', { count: machine.baseline.everyHours }) }}</template>
      </p>
    </div>

    <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>

    <p v-if="job" class="verdict small" data-testid="job-status">
      <JobStatus :job="job" />
      <template v-if="pending"> · {{ job.profileTitle }}</template>
      <template v-else-if="job.finishedAt"> · {{ dateTime(job.finishedAt) }}</template>
    </p>
    <p v-else-if="!machine.baseline" class="list-note">{{ t('eval.noProfile') }}</p>
    <p v-else class="list-note">{{ t('eval.never') }}</p>

    <form v-if="session.can('operator')" class="form" @submit.prevent="assign">
      <div class="field-row">
        <div class="field">
          <label class="label" for="machine-profile">{{ t('eval.profile') }}</label>
          <ProfilePicker id="machine-profile" v-model="choice" :baselines="baselines" :none="t('eval.followGroups')" :disabled="busy" />
          <div v-if="baselines.length === 0" class="hint">
            {{ t('eval.noBaseline') }} <RouterLink to="/compliance">{{ t('nav.compliance') }}</RouterLink>
          </div>
        </div>
        <div class="field">
          <label class="label" for="machine-period">{{ t('period.label') }}</label>
          <PeriodPicker id="machine-period" v-model="every" :disabled="busy || choice === ''" />
        </div>
      </div>
      <div class="actions spaced">
        <button class="action" type="submit" :disabled="busy || unchanged">{{ t('eval.assign') }}</button>
        <button class="action primary" type="button" :disabled="busy || pending || !machine.baseline" @click="evaluate">
          {{ t(pending ? 'eval.running' : 'eval.run') }}
        </button>
        <button v-if="pending" class="action" type="button" :disabled="busy" @click="cancel">{{ t('eval.cancel') }}</button>
      </div>
      <p v-if="machine.sudoProfile === 'none'" class="hint">{{ t('eval.needsWrapper') }}</p>
    </form>

    <div v-if="reports.length > 0" class="table-wrap">
      <table data-testid="report-history">
        <thead>
          <tr>
            <th class="label">{{ t('eval.evaluated') }}</th>
            <th class="label">{{ t('eval.profile') }}</th>
            <th class="label end">{{ t('eval.score') }}</th>
            <th class="label end">{{ t('eval.failed') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in reports" :key="item.id">
            <td>
              <RouterLink :to="`/compliance/reports/${item.id}`">{{ dateTime(item.finishedAt) }}</RouterLink>
            </td>
            <td>{{ item.baselineName }} · {{ item.profileTitle }}</td>
            <td class="end num">{{ number(Math.round(item.score * 10) / 10) }} %</td>
            <td class="end num">
              {{ number(item.failed) }}<template v-if="item.waived > 0"> · {{ t('eval.waived', { count: item.waived }) }}</template>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>
