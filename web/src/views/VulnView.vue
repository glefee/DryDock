<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import {
  approveRiskAcceptance,
  createRiskAcceptance,
  createVulnerabilityUpdates,
  getVulnerability,
  listRiskAcceptances,
  revokeRiskAcceptance,
  type RiskAcceptance,
  type VulnerabilityDetail,
} from '../api/client'
import SeverityMark from '../components/SeverityMark.vue'
import StatusMark, { type StatusLevel } from '../components/StatusMark.vue'
import { useFailure } from '../failure'
import { useI18n } from '../i18n'
import { useSession } from '../session'

const props = defineProps<{ id: string }>()

const { t, date, dateTime, number } = useI18n()
const { failure, report } = useFailure()
const session = useSession()
const controller = new AbortController()
const router = useRouter()
const route = useRoute()

const vuln = ref<VulnerabilityDetail>()
const risks = ref<RiskAcceptance[]>([])
const request = reactive({ target: '', justification: '', expiresOn: '' })
const busy = ref(false)

const RISK_LEVEL: Record<RiskAcceptance['state'], StatusLevel> = { pending: 'warning', active: 'good', expired: 'serious', revoked: 'serious', rejected: 'serious' }

const record = computed(() => vuln.value?.record)
const cweURL = (id: string) => `https://cwe.mitre.org/data/definitions/${encodeURIComponent(id.replace(/^CWE-/, ''))}.html`
const inDays = (days: number) => new Date(Date.now() + days * 86400000).toISOString().slice(0, 10)
const percent = (value: number) => number(Math.round(value * 1000) / 10)
// Machines that are affected and not covered yet.
const candidates = computed(() => {
  const seen = new Map<string, string>()
  for (const item of vuln.value?.affected ?? []) if (!item.accepted) seen.set(item.machine.id, item.machine.name)
  return [...seen].map(([id, name]) => ({ id, name }))
})

async function load() {
  try {
    ;[vuln.value, risks.value] = await Promise.all([
      getVulnerability(props.id, { signal: controller.signal }),
      listRiskAcceptances(props.id, { signal: controller.signal }),
    ])
    // The sections only exist once the page is loaded, so the browser could
    // not honour the fragment by itself.
    if (route.hash !== '') {
      await nextTick()
      document.getElementById(route.hash.slice(1))?.scrollIntoView({ block: 'start' })
    }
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
    await load()
  } catch (error) {
    report(error)
  } finally {
    busy.value = false
  }
}

const prepareUpdates = () =>
  run(async () => {
    const batch = await createVulnerabilityUpdates(props.id, { signal: controller.signal })
    await router.push({ path: `/compliance/batches/${batch.batchId}`, state: { skipped: batch.skipped } })
  })

const ask = () =>
  run(async () => {
    await createRiskAcceptance(
      {
        cve: props.id,
        machineId: request.target,
        justification: request.justification,
        // The acceptance holds until the end of the chosen day.
        expiresAt: new Date(`${request.expiresOn}T23:59:59`).toISOString(),
      },
      { signal: controller.signal },
    )
    request.justification = ''
    request.target = ''
  })

onBeforeUnmount(() => controller.abort())
request.expiresOn = inDays(90)
void load()
</script>

<template>
  <div class="machine-head">
    <div class="crumbs"><RouterLink to="/vulnerabilities">{{ t('nav.vulns') }}</RouterLink></div>
  </div>

  <p v-if="failure" class="notice page" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>

  <template v-if="vuln">
    <section class="zone lead" aria-labelledby="vuln-title">
      <div class="zone-head">
        <span class="zone-ref">A1</span>
        <h1 id="vuln-title" class="zone-title mono">{{ vuln.id }}</h1>
        <p class="zone-sub"><SeverityMark :severity="vuln.severity" /></p>
      </div>
      <p class="verdict small" data-testid="vuln-verdict">
        <StatusMark v-if="vuln.exploited" level="critical">{{ t(vuln.ransomware ? 'vuln.verdict.ransomware' : 'vuln.verdict.exploited') }}</StatusMark>
        {{ t('vuln.verdict.machines', { count: vuln.machines }) }}
        <template v-if="vuln.accepted > 0"> · {{ t('vuln.acceptedCount', { count: vuln.accepted }) }}</template>
      </p>
      <dl class="facts">
        <dt class="label">CVSS</dt>
        <dd class="num">{{ vuln.score > 0 ? number(vuln.score) : '—' }}</dd>
        <dt class="label">{{ t('vuln.epssLabel') }}</dt>
        <dd>
          <template v-if="vuln.epss !== undefined">
            <span class="num">{{ percent(vuln.epss) }} %</span>
            <template v-if="vuln.percentile !== undefined"> · {{ t('vuln.percentile', { value: percent(vuln.percentile) }) }}</template>
          </template>
          <template v-else>{{ t('vuln.epssUnknown') }}</template>
        </dd>
        <template v-if="vuln.exploited">
          <dt class="label">{{ t('vuln.kevLabel') }}</dt>
          <dd data-testid="vuln-kev">
            {{ vuln.exploitedName }}<template v-if="vuln.exploitedSince"> · {{ t('vuln.kevSince', { date: date(vuln.exploitedSince) }) }}</template>
          </dd>
        </template>
        <dt class="label">{{ t('vuln.fix') }}</dt>
        <dd>{{ t(vuln.fixable ? 'vuln.fixable' : 'vuln.noFix') }}</dd>
      </dl>
      <div v-if="session.can('operator') && vuln.machines > 0 && vuln.affected.some((item) => !item.accepted && !item.image && item.fixed)" class="actions spaced">
        <button class="action primary" type="button" :disabled="busy" @click="prepareUpdates">{{ t('update.prepareAffected', { count: vuln.machines }) }}</button>
      </div>
    </section>

    <section class="zone" aria-labelledby="record-title" data-testid="cve-record">
      <div class="zone-head">
        <span class="zone-ref">A2</span>
        <h2 id="record-title" class="zone-title">{{ t('vuln.record.title') }}</h2>
        <p class="zone-sub">{{ t('vuln.record.sub') }}</p>
      </div>
      <template v-if="record">
        <p v-if="record.state === 'REJECTED'" class="notice" data-testid="cve-rejected"><StatusMark level="serious" /> {{ t('vuln.record.rejected') }}</p>
        <h3 v-if="record.title" class="record-title" lang="en">{{ record.title }}</h3>
        <p class="prose" lang="en" data-testid="cve-description">{{ record.description }}</p>
        <dl class="facts">
          <template v-if="record.weaknesses.length > 0">
            <dt class="label">{{ t('vuln.record.weaknesses') }}</dt>
            <dd>
              <ul class="plain">
                <li v-for="weakness in record.weaknesses" :key="weakness.id" data-testid="cwe">
                  <a :href="cweURL(weakness.id)" rel="noopener noreferrer" target="_blank" class="mono">{{ weakness.id }}</a>
                  <template v-if="weakness.name"> · <span lang="en">{{ weakness.name }}</span></template>
                </li>
              </ul>
            </dd>
          </template>
          <dt class="label">{{ t('vuln.record.assigner') }}</dt>
          <dd>{{ record.assigner || '—' }}</dd>
          <template v-if="record.published">
            <dt class="label">{{ t('vuln.record.published') }}</dt>
            <dd>{{ date(record.published) }}<template v-if="record.updated"> · {{ t('vuln.record.updated', { date: date(record.updated) }) }}</template></dd>
          </template>
        </dl>
        <template v-if="record.references.length > 0">
          <p class="label">{{ t('vuln.record.references') }}</p>
          <ul class="references" data-testid="cve-references">
            <li v-for="reference in record.references" :key="reference.url">
              <a :href="reference.url" rel="noopener noreferrer nofollow" target="_blank">{{ reference.name || reference.url }}</a>
              <span v-for="tag in reference.tags ?? []" :key="tag" class="tag">{{ tag }}</span>
            </li>
          </ul>
        </template>
        <p class="hint">
          <a :href="record.url" rel="noopener noreferrer" target="_blank" data-testid="cve-org">{{ t('vuln.record.source') }}</a> ·
          {{ t('vuln.record.fetched', { date: dateTime(record.fetchedAt) }) }}
        </p>
      </template>
      <p v-else class="list-note" data-testid="cve-record-none">{{ t('vuln.record.none') }}</p>
    </section>

    <section id="affected" class="zone" aria-labelledby="affected-title">
      <div class="zone-head">
        <span class="zone-ref">A3</span>
        <h2 id="affected-title" class="zone-title">{{ t('vuln.affected') }}</h2>
        <p class="zone-sub">{{ t('vuln.affectedSub') }}</p>
      </div>
      <div class="table-wrap">
        <table data-testid="affected">
          <thead>
            <tr>
              <th class="label">{{ t('soft.search.machine') }}</th>
              <th class="label">{{ t('soft.package') }}</th>
              <th class="label">{{ t('vuln.installed') }}</th>
              <th class="label">{{ t('vuln.fixedIn') }}</th>
              <th class="label">{{ t('vuln.advisory') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(item, index) in vuln.affected" :key="index">
              <td>
                <RouterLink :to="`/inventory/${item.machine.id}`" class="mono">{{ item.machine.name }}</RouterLink>
                <div v-if="item.accepted" class="hint">{{ t('vuln.riskAccepted') }}</div>
              </td>
              <td class="what">
                {{ item.package }}
                <div v-if="item.image" class="mono small">{{ t('soft.search.inImage', { image: item.image }) }}</div>
              </td>
              <td class="mono">{{ item.installed }}</td>
              <td class="mono">{{ item.fixed || t('vuln.noFixYet') }}</td>
              <td class="mono small">{{ item.advisoryId }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="zone" aria-labelledby="advisories-title">
      <div class="zone-head">
        <span class="zone-ref">A4</span>
        <h2 id="advisories-title" class="zone-title">{{ t('vuln.advisories') }}</h2>
      </div>
      <article v-for="advisory in vuln.advisories" :key="advisory.id" class="run" data-testid="advisory">
        <p class="run-head">
          <strong class="mono">{{ advisory.id }}</strong>
          <template v-if="advisory.published"> · {{ date(advisory.published) }}</template>
          <template v-if="advisory.summary"> · {{ advisory.summary }}</template>
        </p>
        <p class="prose">{{ advisory.details }}</p>
        <p v-if="advisory.url"><a :href="advisory.url" rel="noopener noreferrer" target="_blank">{{ t('vuln.readAdvisory') }}</a></p>
      </article>
    </section>

    <section class="zone" aria-labelledby="risks-title">
      <div class="zone-head">
        <span class="zone-ref">A5</span>
        <h2 id="risks-title" class="zone-title">{{ t('risk.title') }}</h2>
        <p class="zone-sub">{{ t('risk.sub') }}</p>
      </div>
      <div v-if="risks.length > 0" class="table-wrap">
        <table data-testid="risks">
          <thead>
            <tr>
              <th class="label">{{ t('waiver.scope') }}</th>
              <th class="label">{{ t('waiver.justification') }}</th>
              <th class="label">{{ t('waiver.expires') }}</th>
              <th class="label">{{ t('inv.status') }}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="risk in risks" :key="risk.id">
              <td class="mono">{{ risk.target }}</td>
              <td class="prose">{{ risk.justification }}</td>
              <td class="nowrap">{{ dateTime(risk.expiresAt) }}</td>
              <td>
                <StatusMark :level="RISK_LEVEL[risk.state]">{{ t(`waiver.state.${risk.state}`) }}</StatusMark>
                <br />
                <small>{{ t('waiver.requestedBy', { by: risk.requestedBy }) }}<template v-if="risk.approvedBy"> · {{ t('waiver.approvedBy', { by: risk.approvedBy }) }}</template></small>
              </td>
              <td class="end">
                <button
                  v-if="risk.state === 'pending' && session.can('admin')"
                  class="action primary"
                  type="button"
                  :disabled="busy"
                  @click="run(() => approveRiskAcceptance(risk.id, { signal: controller.signal }))"
                >
                  {{ t('waiver.approve') }}
                </button>
                <button
                  v-if="(risk.state === 'pending' || risk.state === 'active') && session.can('operator')"
                  class="action"
                  type="button"
                  :disabled="busy"
                  @click="run(() => revokeRiskAcceptance(risk.id, { signal: controller.signal }))"
                >
                  {{ t(risk.state === 'pending' ? 'waiver.reject' : 'waiver.revoke') }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="list-note">{{ t('risk.none') }}</p>

      <form v-if="session.can('operator') && candidates.length > 0" class="form waiver" @submit.prevent="ask">
        <p class="label">{{ t('risk.ask') }}</p>
        <div class="field-row">
          <div class="field">
            <label class="label" for="risk-target">{{ t('soft.search.machine') }}</label>
            <select id="risk-target" v-model="request.target" required>
              <option value="" disabled>—</option>
              <option v-for="item in candidates" :key="item.id" :value="item.id">{{ item.name }}</option>
            </select>
          </div>
          <div class="field">
            <label class="label" for="risk-until">{{ t('waiver.expires') }}</label>
            <input id="risk-until" v-model="request.expiresOn" type="date" :min="inDays(1)" :max="inDays(365)" required />
          </div>
        </div>
        <div class="field">
          <label class="label" for="risk-why">{{ t('waiver.justification') }}</label>
          <textarea id="risk-why" v-model.trim="request.justification" rows="3" maxlength="2000" aria-describedby="risk-why-hint"></textarea>
          <div id="risk-why-hint" class="hint">{{ t('risk.justificationHint') }}</div>
        </div>
        <div class="actions spaced">
          <button class="action primary" type="submit" :disabled="busy || request.target === '' || request.justification.length < 10 || request.expiresOn === ''">
            {{ t('risk.submit') }}
          </button>
        </div>
      </form>
    </section>
  </template>
</template>

<style scoped>
.record-title {
  margin: 0 0 var(--s2);
  font-size: 1.05rem;
  font-weight: 600;
}
.plain {
  margin: 0;
  padding: 0;
  list-style: none;
}
.references {
  display: grid;
  gap: var(--s1);
  margin: var(--s1) 0 var(--s3);
  padding-inline-start: 1.2em;
  overflow-wrap: anywhere;
}
.references .tag {
  margin-inline-start: var(--s1);
}
</style>
