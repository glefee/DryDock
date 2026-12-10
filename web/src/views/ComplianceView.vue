<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'

import {
  approveWaiver,
  cancelJob,
  createBaseline,
  deleteBaseline,
  listBaselines,
  listJobs,
  approveLocalFix,
  listLocalFixes,
  listRemediations,
  retireLocalFix,
  listWaivers,
  revokeWaiver,
  type Baseline,
  type Job,
  type LocalFix,
  type Remediation,
  type Waiver,
} from '../api/client'
import JobStatus from '../components/JobStatus.vue'
import StatusMark, { type StatusLevel } from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { useFailure } from '../failure'
import { useI18n } from '../i18n'
import { useSession } from '../session'

const { t, dateTime, number } = useI18n()
const session = useSession()
const { failure, report } = useFailure()
const controller = new AbortController()

const LOCAL_FIX_LEVEL: Record<LocalFix['state'], StatusLevel> = { pending: 'warning', approved: 'good', rejected: 'serious', retired: 'serious' }

const baselines = ref<Baseline[]>([])
const jobs = ref<Job[]>([])
const waivers = ref<Waiver[]>([])
const remediations = ref<Remediation[]>([])
const localFixes = ref<LocalFix[]>([])

const WAIVER_LEVEL: Record<Waiver['state'], StatusLevel> = {
  pending: 'warning',
  active: 'good',
  expired: 'serious',
  revoked: 'serious',
  rejected: 'serious',
}
const loaded = ref(false)
const name = ref('')
const file = ref<File>()
const busy = ref(false)
let timer: ReturnType<typeof setTimeout> | undefined

const pending = computed(() => jobs.value.some((job) => job.status === 'queued' || job.status === 'running'))

async function refresh() {
  try {
    ;[baselines.value, jobs.value, waivers.value, remediations.value, localFixes.value] = await Promise.all([
      listBaselines({ signal: controller.signal }),
      listJobs(undefined, { signal: controller.signal }),
      listWaivers(undefined, { signal: controller.signal }),
      listRemediations({}, { signal: controller.signal }),
      listLocalFixes({}, { signal: controller.signal }),
    ])
    loaded.value = true
    clearTimeout(timer)
    if (pending.value) timer = setTimeout(() => void refresh(), 3000)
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

function pick(event: Event) {
  file.value = (event.target as HTMLInputElement).files?.[0]
}

const load = (form: HTMLFormElement) =>
  run(async () => {
    if (!file.value) return
    await createBaseline(name.value.trim(), file.value, { signal: controller.signal })
    name.value = ''
    file.value = undefined
    form.reset()
  })

const size = (bytes: number) =>
  bytes < 1 << 20 ? t('unit.kib', { value: number(Math.ceil(bytes / 1024)) }) : t('unit.mib', { value: number(Math.round(bytes / 104857.6) / 10) })

onBeforeUnmount(() => {
  clearTimeout(timer)
  controller.abort()
})
void refresh()
</script>

<template>
  <section class="zone" aria-labelledby="baselines-title">
    <div class="zone-head">
      <span class="zone-ref">A1</span>
      <h1 id="baselines-title" class="zone-title"><TitleHint :hint="t('baseline.titleAbout')">{{ t('baseline.title') }}</TitleHint></h1>
      <p class="zone-sub">{{ t('baseline.sub') }}</p>
    </div>

    <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>

    <article v-for="baseline in baselines" :key="baseline.id" class="identity" :data-testid="`baseline-${baseline.name}`">
      <header>
        <strong>{{ baseline.name }}</strong>
        <span>{{ baseline.title }}</span>
        <span v-if="baseline.version" class="tag">{{ baseline.version }}</span>
        <span class="actions push">
          <button
            v-if="session.can('admin')"
            class="action"
            type="button"
            :disabled="busy"
            @click="run(() => deleteBaseline(baseline.id, { signal: controller.signal }))"
          >
            {{ t('baseline.delete') }}
          </button>
        </span>
      </header>
      <p class="hint">
        {{ t('baseline.facts', { rules: baseline.rules, size: size(baseline.size), by: baseline.createdBy }) }} · {{ dateTime(baseline.createdAt) }}
      </p>
      <p class="hint">SHA-256 <code>{{ baseline.sha256 }}</code></p>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th class="label">{{ t('eval.profile') }}</th>
              <th class="label end">{{ t('baseline.rules') }}</th>
              <th class="label end">{{ t('baseline.ansible') }}</th>
              <th class="label end">{{ t('baseline.bash') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="profile in baseline.profiles" :key="profile.id">
              <td class="what">
                {{ profile.title }}
                <small class="mono">{{ profile.id }}</small>
              </td>
              <td class="end num">{{ number(profile.rules) }}</td>
              <td class="end num">{{ number(profile.ansible) }}</td>
              <td class="end num">{{ number(profile.bash) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </article>
    <p v-if="loaded && baselines.length === 0" class="list-note">{{ t('baseline.empty') }}</p>

    <form v-if="session.can('admin')" class="form" @submit.prevent="load($event.target as HTMLFormElement)">
      <div class="label">{{ t('baseline.new') }}</div>
      <div class="field-row">
        <div class="field">
          <label class="label" for="baseline-name">{{ t('identity.name') }}</label>
          <input id="baseline-name" v-model.trim="name" type="text" maxlength="100" autocomplete="off" placeholder="rocky9-ssg-0.1.82" />
        </div>
        <div class="field">
          <label class="label" for="baseline-file">{{ t('baseline.file') }}</label>
          <input id="baseline-file" type="file" accept=".xml,application/xml,text/xml" aria-describedby="baseline-file-hint" @change="pick" />
          <div id="baseline-file-hint" class="hint">{{ t('baseline.fileHint') }}</div>
        </div>
      </div>
      <div class="actions spaced">
        <button class="action primary" type="submit" :disabled="busy || name === '' || !file">
          {{ t(busy ? 'baseline.loading' : 'baseline.load') }}
        </button>
      </div>
    </form>
    <p v-else class="hint">{{ t('baseline.restricted') }}</p>
  </section>

  <section class="zone" aria-labelledby="jobs-title">
    <div class="zone-head">
      <span class="zone-ref">A2</span>
      <h2 id="jobs-title" class="zone-title">{{ t('job.title') }}</h2>
      <p class="zone-sub">{{ t('job.sub') }}</p>
    </div>
    <div v-if="jobs.length > 0" class="table-wrap">
      <table data-testid="jobs">
        <thead>
          <tr>
            <th class="label">{{ t('inv.name') }}</th>
            <th class="label">{{ t('eval.profile') }}</th>
            <th class="label">{{ t('inv.status') }}</th>
            <th class="label">{{ t('job.requested') }}</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="job in jobs" :key="job.id">
            <td>
              <RouterLink :to="`/inventory/${job.machine.id}`" class="mono">{{ job.machine.name }}</RouterLink>
            </td>
            <td>
              {{ t(`job.kind.${job.kind}`) }} ·
              <template v-if="job.baselineName">{{ job.baselineName }} · {{ job.profileTitle }}</template>
              <template v-else>{{ t('remedy.kind.update') }}</template>
            </td>
            <td><JobStatus :job="job" /></td>
            <td>{{ dateTime(job.createdAt) }} · {{ job.requestedBy }}</td>
            <td class="end">
              <RouterLink v-if="job.reportId" class="action" :to="`/compliance/reports/${job.reportId}`">{{ t('job.report') }}</RouterLink>
              <RouterLink v-else-if="job.remediationId" class="action" :to="`/compliance/remediations/${job.remediationId}`">
                {{ t('job.remediation') }}
              </RouterLink>
              <button
                v-else-if="session.can('operator') && (job.status === 'queued' || job.status === 'running')"
                class="action"
                type="button"
                :disabled="busy"
                @click="run(() => cancelJob(job.id, { signal: controller.signal }))"
              >
                {{ t('eval.cancel') }}
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else-if="loaded" class="list-note">{{ t('job.empty') }}</p>
  </section>

  <section class="zone" aria-labelledby="waivers-title">
    <div class="zone-head">
      <span class="zone-ref">A3</span>
      <h2 id="waivers-title" class="zone-title">{{ t('waiver.title') }}</h2>
      <p class="zone-sub">{{ t('waiver.sub') }}</p>
    </div>
    <div v-if="waivers.length > 0" class="table-wrap">
      <table data-testid="waivers">
        <thead>
          <tr>
            <th class="label">{{ t('report.rule') }}</th>
            <th class="label">{{ t('waiver.target') }}</th>
            <th class="label">{{ t('waiver.justification') }}</th>
            <th class="label">{{ t('waiver.expires') }}</th>
            <th class="label">{{ t('inv.status') }}</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="waiver in waivers" :key="waiver.id">
            <td class="what">
              {{ waiver.ruleTitle }}
              <small>{{ waiver.baselineName }}</small>
            </td>
            <td>
              <RouterLink v-if="waiver.machineId" :to="`/inventory/${waiver.machineId}`" class="mono">{{ waiver.target }}</RouterLink>
              <template v-else>{{ t('waiver.group', { group: waiver.target }) }}</template>
            </td>
            <td class="what">
              {{ waiver.justification }}
              <small>{{ t('waiver.requestedBy', { by: waiver.requestedBy }) }}<template v-if="waiver.approvedBy"> · {{ t('waiver.approvedBy', { by: waiver.approvedBy }) }}</template></small>
            </td>
            <td class="nowrap">{{ dateTime(waiver.expiresAt) }}</td>
            <td class="nowrap">
              <StatusMark :level="WAIVER_LEVEL[waiver.state]">{{ t(`waiver.state.${waiver.state}`) }}</StatusMark>
            </td>
            <td class="end nowrap">
              <button
                v-if="waiver.state === 'pending' && session.can('admin')"
                class="action primary"
                type="button"
                :disabled="busy"
                @click="run(() => approveWaiver(waiver.id, { signal: controller.signal }))"
              >
                {{ t('waiver.approve') }}
              </button>
              <button
                v-if="(waiver.state === 'pending' || waiver.state === 'active') && session.can('operator')"
                class="action"
                type="button"
                :disabled="busy"
                @click="run(() => revokeWaiver(waiver.id, { signal: controller.signal }))"
              >
                {{ t(waiver.state === 'pending' ? 'waiver.reject' : 'waiver.revoke') }}
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else-if="loaded" class="list-note">{{ t('waiver.empty') }}</p>
  </section>

  <section class="zone" aria-labelledby="remedies-title">
    <div class="zone-head">
      <span class="zone-ref">A4</span>
      <h2 id="remedies-title" class="zone-title">{{ t('remedy.list') }}</h2>
      <p class="zone-sub">{{ t('remedy.listSub') }}</p>
    </div>
    <div v-if="remediations.length > 0" class="table-wrap">
      <table data-testid="remediations">
        <thead>
          <tr>
            <th class="label">{{ t('inv.name') }}</th>
            <th class="label">{{ t('eval.profile') }}</th>
            <th class="label end">{{ t('remedy.ruleCount') }}</th>
            <th class="label">{{ t('inv.status') }}</th>
            <th class="label">{{ t('remedy.preparedBy') }}</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in remediations" :key="item.id">
            <td>
              <RouterLink :to="`/inventory/${item.machine.id}`" class="mono">{{ item.machine.name }}</RouterLink>
            </td>
            <td>
              {{ t(`remedy.kind.${item.kind}`) }}<template v-if="item.kind === 'compliance'"> · {{ item.baselineName }} · {{ item.profileTitle }}</template>
            </td>
            <td class="end num">{{ number(item.included) }}</td>
            <td>{{ t(`remedy.status.${item.status}`) }}</td>
            <td>{{ dateTime(item.createdAt) }} · {{ item.createdBy }}</td>
            <td class="end">
              <RouterLink class="action" :to="`/compliance/remediations/${item.id}`">{{ t('remedy.open') }}</RouterLink>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else-if="loaded" class="list-note">{{ t('remedy.empty') }}</p>
  </section>

  <section class="zone" aria-labelledby="localfixes-title">
    <div class="zone-head">
      <span class="zone-ref">A5</span>
      <h2 id="localfixes-title" class="zone-title">{{ t('localfix.title') }}</h2>
      <p class="zone-sub">{{ t('localfix.sub') }}</p>
    </div>
    <div v-if="localFixes.length > 0" class="table-wrap">
      <table data-testid="local-fixes">
        <thead>
          <tr>
            <th class="label">{{ t('report.rule') }}</th>
            <th class="label">{{ t('localfix.version') }}</th>
            <th class="label">{{ t('inv.status') }}</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="fix in localFixes" :key="fix.id">
            <td class="what">
              {{ fix.ruleTitle }}
              <div class="mono small">{{ fix.baselineName }} · {{ fix.ruleId }}</div>
              <p class="prose small">{{ fix.note }}</p>
              <details>
                <summary>{{ t('localfix.code') }}</summary>
                <pre class="code" tabindex="0">{{ fix.code }}</pre>
                <p class="mono small">SHA-256 {{ fix.sha256 }}</p>
              </details>
            </td>
            <td class="num">{{ fix.version }}</td>
            <td>
              <StatusMark :level="LOCAL_FIX_LEVEL[fix.state]">{{ t(`localfix.state.${fix.state}`) }}</StatusMark>
              <br />
              <small>{{ t('waiver.requestedBy', { by: fix.createdBy }) }}<template v-if="fix.approvedBy"> · {{ t('waiver.approvedBy', { by: fix.approvedBy }) }}</template></small>
            </td>
            <td class="end">
              <button
                v-if="fix.state === 'pending' && session.can('admin')"
                class="action primary"
                type="button"
                :disabled="busy"
                @click="run(() => approveLocalFix(fix.id, { signal: controller.signal }))"
              >
                {{ t('waiver.approve') }}
              </button>
              <button
                v-if="(fix.state === 'pending' || fix.state === 'approved') && session.can('admin')"
                class="action"
                type="button"
                :disabled="busy"
                @click="run(() => retireLocalFix(fix.id, { signal: controller.signal }))"
              >
                {{ t(fix.state === 'pending' ? 'waiver.reject' : 'localfix.retire') }}
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else-if="loaded" class="list-note">{{ t('localfix.empty') }}</p>
  </section>
</template>
