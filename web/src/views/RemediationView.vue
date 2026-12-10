<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'

import { applyRemediation, cancelJob, checkRemediation, getRemediation, type Job, type Remediation } from '../api/client'
import JobStatus from '../components/JobStatus.vue'
import StatusMark, { type StatusLevel } from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { useFailure } from '../failure'
import { useI18n } from '../i18n'
import { useSession } from '../session'

const props = defineProps<{ id: string }>()

const { t, dateTime } = useI18n()
const { failure, report } = useFailure()
const session = useSession()
const controller = new AbortController()

const remediation = ref<Remediation>()
const busy = ref(false)
const confirmed = ref(false)
let timer: ReturnType<typeof setTimeout> | undefined

const STATUS_LEVEL: Record<Remediation['status'], StatusLevel> = {
  draft: 'warning',
  applying: 'warning',
  applied: 'good',
  failed: 'critical',
  expired: 'serious',
}

const runs = computed(() => remediation.value?.runs ?? [])
const update = computed(() => remediation.value?.kind === 'update')
const included = computed(() => (remediation.value?.rules ?? []).filter((rule) => rule.included))
const skipped = computed(() => (remediation.value?.rules ?? []).filter((rule) => !rule.included))
const pending = computed(() => runs.value.find((run) => run.status === 'queued' || run.status === 'running'))
const open = computed(() => remediation.value?.status === 'draft' || remediation.value?.status === 'failed')
const evaluation = computed(() => runs.value.find((run) => run.kind === 'apply' && (run.status === 'succeeded' || run.status === 'failed')))
// Shown when the server asks for a recent authentication.
const reauth = computed(() => `/auth/login?fresh=1&return=${encodeURIComponent(`/compliance/remediations/${props.id}`)}`)

async function load() {
  try {
    remediation.value = await getRemediation(props.id, { signal: controller.signal })
    clearTimeout(timer)
    if (pending.value || remediation.value.status === 'applying') timer = setTimeout(() => void load(), 2000)
  } catch (error) {
    report(error)
  }
}

async function run(action: (sha256: string) => Promise<Job>) {
  if (busy.value || !remediation.value) return
  busy.value = true
  failure.value = undefined
  try {
    await action(remediation.value.sha256)
    confirmed.value = false
    await load()
  } catch (error) {
    report(error)
  } finally {
    busy.value = false
  }
}

const check = () => run((sha256) => checkRemediation(props.id, { sha256 }, { signal: controller.signal }))
const apply = () => run((sha256) => applyRemediation(props.id, { sha256 }, { signal: controller.signal }))
const cancel = (job: Job) => run(() => cancelJob(job.id, { signal: controller.signal }))

onBeforeUnmount(() => {
  clearTimeout(timer)
  controller.abort()
})
void load()
</script>

<template>
  <div class="machine-head">
    <div class="crumbs">
      <RouterLink to="/compliance">{{ t('nav.compliance') }}</RouterLink>
      <RouterLink v-if="remediation" :to="`/inventory/${remediation.machine.id}`">{{ remediation.machine.name }}</RouterLink>
      <RouterLink v-if="remediation?.reportId" :to="`/compliance/reports/${remediation.reportId}`">{{ t('remedy.report') }}</RouterLink>
    </div>
  </div>

  <p v-if="failure" class="notice page" role="alert">
    <StatusMark level="critical" /> {{ t(failure) }}
    <a v-if="failure === 'error.recent_login_required'" :href="reauth">{{ t('remedy.reauth') }}</a>
  </p>

  <template v-if="remediation">
    <section class="zone lead" aria-labelledby="remedy-title">
      <div class="zone-head">
        <span class="zone-ref">A1</span>
        <h1 id="remedy-title" class="zone-title"><TitleHint :hint="t(update ? 'update.titleAbout' : 'remedy.titleAbout')">{{ t(update ? 'update.title' : 'remedy.title', { machine: remediation.machine.name }) }}</TitleHint></h1>
        <p class="zone-sub">
          <template v-if="update">{{ t('update.sub') }}</template>
          <template v-else>{{ remediation.baselineName }} · {{ remediation.profileTitle }}</template>
        </p>
      </div>
      <p class="verdict small" data-testid="remedy-status">
        <StatusMark :level="STATUS_LEVEL[remediation.status]">{{ t(`remedy.status.${remediation.status}`) }}</StatusMark>
        · {{ t(update ? 'update.packages' : 'remedy.rules', { count: remediation.included }) }}
      </p>
      <dl class="facts">
        <dt class="label">{{ t('remedy.preparedBy') }}</dt>
        <dd>{{ remediation.createdBy }} · {{ dateTime(remediation.createdAt) }}</dd>
        <dt class="label">{{ t('remedy.expires') }}</dt>
        <dd>{{ dateTime(remediation.expiresAt) }}</dd>
        <dt class="label">{{ t('remedy.fingerprint') }}</dt>
        <dd class="mono small" data-testid="remedy-sha">{{ remediation.sha256 }}</dd>
      </dl>

      <p v-if="!remediation.canRun" class="notice" data-testid="remedy-readonly">
        <StatusMark level="warning" /> {{ t('remedy.noProfile') }}
      </p>
      <form v-else-if="session.can('operator') && open" class="form" @submit.prevent="apply">
        <label class="check">
          <input v-model="confirmed" type="checkbox" :disabled="busy || !!pending" />
          {{ t('remedy.confirm', { machine: remediation.machine.name, count: remediation.included }) }}
        </label>
        <div class="actions spaced">
          <button class="action" type="button" :disabled="busy || !!pending" @click="check">{{ t('remedy.check') }}</button>
          <button class="action primary" type="submit" :disabled="busy || !!pending || !confirmed">{{ t('remedy.apply') }}</button>
        </div>
        <p class="hint">{{ t('remedy.applyHint') }}</p>
      </form>
      <p v-if="evaluation" class="hint" data-testid="remedy-next">
        {{ t(update ? 'update.recollected' : 'remedy.reevaluated') }}
        <RouterLink :to="`/inventory/${remediation.machine.id}`">{{ remediation.machine.name }}</RouterLink>
      </p>
    </section>

    <section v-if="update" class="zone" aria-labelledby="update-packages-title">
      <div class="zone-head">
        <span class="zone-ref">A2</span>
        <h2 id="update-packages-title" class="zone-title">{{ t('update.scope') }}</h2>
        <p class="zone-sub">{{ t('update.scopeSub') }}</p>
      </div>
      <div class="table-wrap">
        <table data-testid="update-packages">
          <thead>
            <tr>
              <th class="label">{{ t('soft.package') }}</th>
              <th class="label">{{ t('vuln.installed') }}</th>
              <th class="label">{{ t('vuln.fixedIn') }}</th>
              <th class="label">{{ t('nav.vulns') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="item in remediation.packages ?? []" :key="item.package">
              <td class="what mono">{{ item.package }}</td>
              <td class="mono">{{ item.installed }}</td>
              <td class="mono">{{ item.fixed }}</td>
              <td>
                <template v-for="(cve, index) in item.cves" :key="cve">
                  <template v-if="index > 0">, </template>
                  <RouterLink :to="`/vulnerabilities/${cve}`" class="mono">{{ cve }}</RouterLink>
                </template>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section v-else class="zone" aria-labelledby="remedy-rules-title">
      <div class="zone-head">
        <span class="zone-ref">A2</span>
        <h2 id="remedy-rules-title" class="zone-title">{{ t('remedy.scope') }}</h2>
        <p class="zone-sub">{{ t('remedy.scopeSub', { included: included.length, skipped: skipped.length }) }}</p>
      </div>
      <div class="table-wrap">
        <table data-testid="remedy-rules">
          <thead>
            <tr>
              <th class="label">{{ t('report.rule') }}</th>
              <th class="label">{{ t('report.severity') }}</th>
              <th class="label">{{ t('remedy.decision') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="rule in remediation.rules" :key="rule.ruleId">
              <td class="what">
                {{ rule.title }}
                <div class="mono small">{{ rule.ruleId }}</div>
              </td>
              <td class="nowrap">{{ t(`severity.${rule.severity}`) }}</td>
              <td>
                <StatusMark :level="rule.included ? 'good' : 'serious'">
                  {{ t(rule.included ? (rule.local ? 'remedy.includedLocal' : 'remedy.included') : `remedy.skipped.${rule.reason ?? 'no_fix'}`) }}
                </StatusMark>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="zone" aria-labelledby="remedy-code-title">
      <div class="zone-head">
        <span class="zone-ref">A3</span>
        <h2 id="remedy-code-title" class="zone-title">{{ t('remedy.playbook') }}</h2>
        <p class="zone-sub">{{ t('remedy.playbookSub') }}</p>
      </div>
      <p v-if="remediation.collections?.length" class="hint" data-testid="remedy-collections">
        {{ t('remedy.collections', { list: remediation.collections.join(', ') }) }}
      </p>
      <pre class="code" data-testid="remedy-playbook" tabindex="0">{{ remediation.playbook }}</pre>
    </section>

    <section class="zone" aria-labelledby="remedy-runs-title">
      <div class="zone-head">
        <span class="zone-ref">A4</span>
        <h2 id="remedy-runs-title" class="zone-title">{{ t('remedy.runs') }}</h2>
      </div>
      <p v-if="runs.length === 0" class="list-note">{{ t('remedy.noRun') }}</p>
      <article v-for="job in runs" :key="job.id" class="run" data-testid="remedy-run">
        <p class="run-head">
          <strong>{{ t(`job.kind.${job.kind}`) }}</strong> · <JobStatus :job="job" /> · {{ dateTime(job.createdAt) }} · {{ job.requestedBy }}
          <button
            v-if="session.can('operator') && (job.status === 'queued' || job.status === 'running')"
            class="action"
            type="button"
            :disabled="busy"
            @click="cancel(job)"
          >
            {{ t('eval.cancel') }}
          </button>
        </p>
        <p v-if="job.snapshot" class="hint" data-testid="remedy-snapshot">{{ t('remedy.snapshot', { name: job.snapshot }) }}</p>
        <pre v-if="job.output" class="code output" tabindex="0">{{ job.output }}</pre>
      </article>
    </section>
  </template>
</template>
