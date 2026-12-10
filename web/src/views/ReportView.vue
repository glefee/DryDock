<script setup lang="ts">
import { computed, onBeforeUnmount, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'

import {
  createGroupRemediations,
  createRemediation,
  createWaiver,
  getBaselineRule,
  getMachine,
  getReport,
  listWaivers,
  type Machine,
  type Report,
  type Rule,
  type RuleResult,
  type Waiver,
} from '../api/client'
import LocalFixPanel from '../components/LocalFixPanel.vue'
import StatusMark, { type StatusLevel } from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { useFailure } from '../failure'
import { useI18n } from '../i18n'
import { useSession } from '../session'

const props = defineProps<{ id: string }>()

const i18n = useI18n()
const { t, dateTime, number } = i18n
const { failure, report: reportFailure } = useFailure()
const session = useSession()
const controller = new AbortController()
const router = useRouter()

const report = ref<Report>()
const filter = reactive({ outcome: 'fail', severity: '', query: '' })
const open = ref('')
const details = reactive(new Map<string, Rule>())
const machine = ref<Machine>()
const waivers = ref<Waiver[]>([])
const request = reactive({ justification: '', expiresOn: '', target: '' })
const busy = ref(false)

const inDays = (days: number) => new Date(Date.now() + days * 86400000).toISOString().slice(0, 10)
const pendingFor = (ruleId: string) =>
  waivers.value.find((waiver) => waiver.state === 'pending' && waiver.ruleId === ruleId && waiver.baselineId === report.value?.baselineId)

const SEVERITIES = ['high', 'medium', 'low', 'info', 'unknown'] as const
const SEVERITY_LEVEL: Record<RuleResult['severity'], StatusLevel> = {
  high: 'critical',
  medium: 'serious',
  low: 'warning',
  info: 'good',
  unknown: 'warning',
}

const rules = computed(() => report.value?.rules ?? [])
const pdfLink = computed(() => {
  const query = new URLSearchParams({ lang: i18n.locale.startsWith('fr') ? 'fr' : 'en', tz: Intl.DateTimeFormat().resolvedOptions().timeZone })
  return `/api/v1/reports/${encodeURIComponent(props.id)}/pdf?${query}`
})
const group = (rule: RuleResult) =>
  rule.waiver ? 'waived' : rule.result === 'fail' ? 'fail' : rule.result === 'pass' || rule.result === 'fixed' ? 'pass' : 'other'
const regressed = (rule: RuleResult) => rule.result === 'fail' && (rule.previous === 'pass' || rule.previous === 'fixed')
const shown = computed(() => {
  const query = filter.query.toLowerCase()
  return rules.value.filter(
    (rule) =>
      (filter.outcome === '' || group(rule) === filter.outcome) &&
      (filter.severity === '' || rule.severity === filter.severity) &&
      (query === '' || rule.title.toLowerCase().includes(query) || rule.ruleId.toLowerCase().includes(query)),
  )
})
const failedBy = computed(() =>
  SEVERITIES.map((severity) => ({ severity, count: rules.value.filter((rule) => group(rule) === 'fail' && rule.severity === severity).length })).filter(
    (entry) => entry.count > 0,
  ),
)
const score = computed(() => number(Math.round((report.value?.score ?? 0) * 10) / 10))

async function load() {
  try {
    const value = await getReport(props.id, { signal: controller.signal })
    report.value = value
    ;[machine.value, waivers.value] = await Promise.all([
      getMachine(value.machine.id, { signal: controller.signal }),
      listWaivers(value.machine.id, { signal: controller.signal }),
    ])
  } catch (error) {
    reportFailure(error)
  }
}

async function ask(rule: RuleResult) {
  if (busy.value || !report.value) return
  busy.value = true
  failure.value = undefined
  try {
    await createWaiver(
      {
        baselineId: report.value.baselineId,
        ruleId: rule.ruleId,
        justification: request.justification,
        // The waiver holds until the end of the chosen day.
        expiresAt: new Date(`${request.expiresOn}T23:59:59`).toISOString(),
        ...(request.target === '' ? { machineId: report.value.machine.id } : { groupId: request.target }),
      },
      { signal: controller.signal },
    )
    request.justification = ''
    await load()
  } catch (error) {
    reportFailure(error)
  } finally {
    busy.value = false
  }
}

// remediate prepares a playbook for one rule, or for every failed rule.
async function remediate(ruleId?: string) {
  if (busy.value || !report.value) return
  busy.value = true
  failure.value = undefined
  try {
    const request = { reportId: report.value.id, ...(ruleId ? { ruleIds: [ruleId] } : {}) }
    const created = await createRemediation(request, { signal: controller.signal })
    await router.push(`/compliance/remediations/${created.id}`)
  } catch (error) {
    reportFailure(error)
  } finally {
    busy.value = false
  }
}

// remediateGroup prepares the fix of one rule on every machine of a group where it fails.
async function remediateGroup(groupId: string, ruleId: string) {
  if (busy.value) return
  busy.value = true
  failure.value = undefined
  try {
    const batch = await createGroupRemediations(groupId, [ruleId], { signal: controller.signal })
    await router.push({ path: `/compliance/batches/${batch.batchId}`, state: { skipped: batch.skipped } })
  } catch (error) {
    reportFailure(error)
  } finally {
    busy.value = false
  }
}

async function toggle(rule: RuleResult) {
  open.value = open.value === rule.ruleId ? '' : rule.ruleId
  Object.assign(request, { justification: '', expiresOn: inDays(90), target: '' })
  if (open.value === '' || details.has(rule.ruleId) || !report.value) return
  try {
    details.set(rule.ruleId, await getBaselineRule(report.value.baselineId, rule.ruleId, report.value.profileId, { signal: controller.signal }))
  } catch (error) {
    reportFailure(error)
  }
}

onBeforeUnmount(() => controller.abort())
void load().then(() => {
  if (report.value?.failed === 0) filter.outcome = ''
})
</script>

<template>
  <div class="machine-head">
    <div class="crumbs">
      <RouterLink to="/compliance">{{ t('nav.compliance') }}</RouterLink>
      <RouterLink v-if="report" :to="`/inventory/${report.machine.id}`">{{ report.machine.name }}</RouterLink>
    </div>
  </div>

  <p v-if="failure" class="notice page" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>

  <template v-if="report">
    <section class="zone lead" aria-labelledby="report-title">
      <div class="zone-head">
        <span class="zone-ref">A1</span>
        <h1 id="report-title" class="zone-title"><TitleHint :hint="t('report.titleAbout')">{{ t('report.title', { machine: report.machine.name }) }}</TitleHint></h1>
        <p class="zone-sub">{{ report.baselineName }} · {{ report.profileTitle }} · {{ dateTime(report.finishedAt) }}</p>
      </div>
      <div class="hero">
        <div class="hero-figure num" data-testid="report-score">{{ score }}<span class="hero-unit">%</span></div>
        <div class="hero-facts">
          <strong>{{ t('report.verdict', { failed: report.failed, total: rules.length }) }}</strong>
          <span v-for="entry in failedBy" :key="entry.severity">
            <StatusMark :level="SEVERITY_LEVEL[entry.severity]">{{ t('report.failedBy', { count: entry.count, severity: t(`severity.${entry.severity}`) }) }}</StatusMark>
          </span>
        </div>
      </div>
      <dl class="facts counts">
        <dt class="label">{{ t('report.passed') }}</dt>
        <dd class="num" data-testid="report-passed">{{ number(report.passed) }}</dd>
        <dt class="label">{{ t('eval.failed') }}</dt>
        <dd class="num" data-testid="report-failed">{{ number(report.failed) }}</dd>
        <dt class="label">{{ t('report.waived') }}</dt>
        <dd class="num" data-testid="report-waived">{{ number(report.waived) }}</dd>
        <dt class="label">{{ t('report.other') }}</dt>
        <dd class="num">{{ number(report.other) }}</dd>
      </dl>
      <p v-if="report.previousId" class="verdict small" data-testid="report-drift">
        <StatusMark :level="report.regressions > 0 ? 'critical' : 'good'">
          {{ t('report.drift', { regressions: report.regressions, fixed: report.fixed }) }}
        </StatusMark>
        · <RouterLink :to="`/compliance/reports/${report.previousId}`">{{ t('report.previous') }}</RouterLink>
      </p>
      <div class="actions spaced">
        <button v-if="session.can('operator') && report.failed > 0" class="action" type="button" :disabled="busy" data-testid="remediate-all" @click="remediate()">
          {{ t('remedy.prepareAll', { count: report.failed }) }}
        </button>
        <a class="action" :href="pdfLink" download data-testid="pdf">{{ t('report.pdf') }}</a>
      </div>
      <p class="hint">
        {{ t('report.scoreHint') }}
        <template v-if="report.waived > 0"> {{ t('report.rawScore', { score: number(Math.round(report.rawScore * 10) / 10) }) }}</template>
      </p>
    </section>

    <section class="zone" aria-labelledby="rules-title">
      <div class="zone-head">
        <span class="zone-ref">A2</span>
        <h2 id="rules-title" class="zone-title">{{ t('report.rules') }}</h2>
        <p class="zone-sub" data-testid="rule-count">{{ t('report.shown', { count: shown.length, total: rules.length }) }}</p>
      </div>

      <div class="toolbar">
        <div class="field inline">
          <label class="label" for="rule-outcome">{{ t('report.outcome') }}</label>
          <select id="rule-outcome" v-model="filter.outcome">
            <option value="">{{ t('report.all') }}</option>
            <option value="fail">{{ t('report.group.fail') }}</option>
            <option value="waived">{{ t('report.group.waived') }}</option>
            <option value="pass">{{ t('report.group.pass') }}</option>
            <option value="other">{{ t('report.group.other') }}</option>
          </select>
        </div>
        <div class="field inline">
          <label class="label" for="rule-severity">{{ t('report.severity') }}</label>
          <select id="rule-severity" v-model="filter.severity">
            <option value="">{{ t('report.allSeverities') }}</option>
            <option v-for="severity in SEVERITIES" :key="severity" :value="severity">{{ t(`severity.${severity}`) }}</option>
          </select>
        </div>
        <div class="field inline">
          <label class="label" for="rule-query">{{ t('inv.search') }}</label>
          <input id="rule-query" v-model.trim="filter.query" type="search" autocomplete="off" />
        </div>
      </div>

      <div v-if="shown.length > 0" class="table-wrap">
        <table data-testid="rules">
          <thead>
            <tr>
              <th class="label">{{ t('report.rule') }}</th>
              <th class="label">{{ t('report.severity') }}</th>
              <th class="label">{{ t('report.outcome') }}</th>
            </tr>
          </thead>
          <tbody>
            <template v-for="rule in shown" :key="rule.ruleId">
              <tr>
                <td class="what">
                  <button class="link" type="button" :aria-expanded="open === rule.ruleId" @click="toggle(rule)">{{ rule.title }}</button>
                </td>
                <td class="nowrap">
                  <StatusMark :level="SEVERITY_LEVEL[rule.severity]">{{ t(`severity.${rule.severity}`) }}</StatusMark>
                </td>
                <td class="nowrap">
                  {{ rule.waiver ? t('outcome.waived') : t(`outcome.${rule.result}`) }}
                  <span v-if="regressed(rule)" class="tag">{{ t('report.regression') }}</span>
                </td>
              </tr>
              <tr v-if="open === rule.ruleId" class="rule-detail" data-testid="rule-detail">
                <td colspan="3">
                  <p class="mono small">{{ rule.ruleId }}</p>
                  <template v-if="details.get(rule.ruleId)">
                    <p class="label">{{ t('machine.description') }}</p>
                    <p class="prose">{{ details.get(rule.ruleId)?.description }}</p>
                    <p class="label">{{ t('report.rationale') }}</p>
                    <p class="prose">{{ details.get(rule.ruleId)?.rationale || '—' }}</p>
                    <p class="hint">
                      {{
                        t(
                          details.get(rule.ruleId)?.hasAnsible
                            ? 'report.fix.ansible'
                            : details.get(rule.ruleId)?.hasBash
                              ? 'report.fix.bash'
                              : 'report.fix.none',
                        )
                      }}
                    </p>
                    <template v-if="details.get(rule.ruleId)?.ansible">
                      <p class="label">{{ t('report.fix.ansibleCode') }}</p>
                      <pre class="code" data-testid="rule-ansible" tabindex="0">{{ details.get(rule.ruleId)?.ansible }}</pre>
                      <div v-if="rule.result === 'fail' && !rule.waiver && session.can('operator')" class="actions spaced">
                        <button class="action" type="button" :disabled="busy" @click="remediate(rule.ruleId)">{{ t('remedy.prepareOne') }}</button>
                        <button
                          v-for="item in machine?.groups ?? []"
                          :key="item.id"
                          class="action"
                          type="button"
                          :disabled="busy"
                          @click="remediateGroup(item.id, rule.ruleId)"
                        >
                          {{ t('remedy.prepareGroup', { group: item.name }) }}
                        </button>
                      </div>
                    </template>
                    <LocalFixPanel :baseline-id="report.baselineId" :rule="details.get(rule.ruleId)!" />
                    <details v-if="details.get(rule.ruleId)?.bash">
                      <summary>{{ t('report.fix.bashCode') }}</summary>
                      <pre class="code" tabindex="0">{{ details.get(rule.ruleId)?.bash }}</pre>
                    </details>
                  </template>

                  <div v-if="rule.waiver" class="waiver" data-testid="waiver">
                    <p class="label">{{ t('waiver.inForce') }}</p>
                    <p class="prose">{{ rule.waiver.justification }}</p>
                    <p class="hint">{{ t('waiver.until', { date: dateTime(rule.waiver.expiresAt), by: rule.waiver.approvedBy }) }}</p>
                  </div>
                  <p v-else-if="pendingFor(rule.ruleId)" class="hint" data-testid="waiver-pending">
                    <StatusMark level="warning">{{ t('waiver.pendingBy', { by: pendingFor(rule.ruleId)?.requestedBy ?? '' }) }}</StatusMark>
                  </p>
                  <form v-else-if="rule.result === 'fail' && session.can('operator')" class="form waiver" @submit.prevent="ask(rule)">
                    <p class="label">{{ t('waiver.ask') }}</p>
                    <div class="field">
                      <label class="label" for="waiver-why">{{ t('waiver.justification') }}</label>
                      <textarea id="waiver-why" v-model.trim="request.justification" rows="3" maxlength="2000" aria-describedby="waiver-why-hint"></textarea>
                      <div id="waiver-why-hint" class="hint">{{ t('waiver.justificationHint') }}</div>
                    </div>
                    <div class="field-row">
                      <div class="field">
                        <label class="label" for="waiver-until">{{ t('waiver.expires') }}</label>
                        <input id="waiver-until" v-model="request.expiresOn" type="date" :min="inDays(1)" :max="inDays(365)" required />
                      </div>
                      <div class="field">
                        <label class="label" for="waiver-target">{{ t('waiver.scope') }}</label>
                        <select id="waiver-target" v-model="request.target">
                          <option value="">{{ t('waiver.thisMachine', { machine: report.machine.name }) }}</option>
                          <option v-for="item in machine?.groups ?? []" :key="item.id" :value="item.id">{{ t('waiver.group', { group: item.name }) }}</option>
                        </select>
                      </div>
                    </div>
                    <div class="actions spaced">
                      <button class="action primary" type="submit" :disabled="busy || request.justification.length < 10 || request.expiresOn === ''">
                        {{ t('waiver.submit') }}
                      </button>
                    </div>
                  </form>
                </td>
              </tr>
            </template>
          </tbody>
        </table>
      </div>
      <p v-else class="list-note">{{ t('report.noRule') }}</p>
    </section>
  </template>
</template>
