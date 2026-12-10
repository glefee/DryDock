<script setup lang="ts">
import { computed, onBeforeUnmount, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'

import {
  getMachine,
  listGroups,
  listVulnerabilities,
  listVulnerabilityFeeds,
  listVulnerabilityStacks,
  syncVulnerabilityFeeds,
  type FeedStatus,
  type Group,
  type Machine,
  type Vulnerability,
  type VulnStack,
} from '../api/client'
import ColumnHead from '../components/ColumnHead.vue'
import SeverityMark from '../components/SeverityMark.vue'
import StatusMark from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { useFailure } from '../failure'
import { messageFor, useI18n } from '../i18n'
import { useSession } from '../session'
import { useSort } from '../sort'

// urgent keeps what calls for action now: known exploited, or likely to be.
const props = defineProps<{ urgent?: boolean }>()

const URGENT_EPSS = 0.1
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'unknown'] as const
// COUNTED lists the severities the stacks are counted by.
const COUNTED = ['critical', 'high', 'medium', 'low'] as const

const { t, dateTime, number } = useI18n()
const { failure, report } = useFailure()
const session = useSession()
const route = useRoute()
const controller = new AbortController()

const list = ref<Vulnerability[]>()
const feeds = ref<FeedStatus>()
const groups = ref<Group[]>([])
const machine = ref<Machine>()
const stacks = ref<VulnStack[]>()
const filter = reactive({ query: '', severity: '', exploited: false, group: '' })
const busy = ref(false)
const asked = ref(false)

const machineId = computed(() => (typeof route.query.machine === 'string' ? route.query.machine : ''))
const stackKey = computed(() => (typeof route.query.stack === 'string' ? route.query.stack : ''))
const showStacks = computed(() => !props.urgent && machineId.value === '')
const stackName = (item: VulnStack) => item.name || t('vuln.stack.unknownOs')
const currentStack = computed(() => stacks.value?.find((item) => item.key === stackKey.value))
const severityRank = (severity: string) => SEVERITIES.length - SEVERITIES.indexOf(severity as (typeof SEVERITIES)[number])
const sort = useSort<Vulnerability, 'id' | 'severity' | 'score' | 'epss' | 'machines' | 'package' | 'fix'>({
  id: (item) => item.id,
  severity: (item) => severityRank(item.severity),
  score: (item) => item.score,
  epss: (item) => item.epss,
  machines: (item) => item.machines,
  package: (item) => item.packages[0],
  fix: (item) => item.fixable,
})
const stackSort = useSort<VulnStack, 'name' | 'kind' | 'machines' | 'critical' | 'high' | 'medium' | 'low' | 'exploited' | 'total'>({
  name: (item) => stackName(item),
  kind: (item) => t(`vuln.stack.kinds.${item.kind}`),
  machines: (item) => item.machines,
  critical: (item) => item.bySeverity.critical,
  high: (item) => item.bySeverity.high,
  medium: (item) => item.bySeverity.medium,
  low: (item) => item.bySeverity.low,
  exploited: (item) => item.exploited,
  total: (item) => item.total,
})
const filtered = computed(() =>
  (list.value ?? []).filter((item) => !props.urgent || (item.machines > 0 && (item.exploited || (item.epss ?? 0) >= URGENT_EPSS))),
)
const shown = computed(() => sort.apply(filtered.value))
const stacksShown = computed(() => stackSort.apply(stacks.value ?? []))
const failed = computed(() => (feeds.value?.feeds ?? []).filter((feed) => feed.error !== ''))
const latest = computed(() => {
  const dates = (feeds.value?.feeds ?? []).flatMap((feed) => (feed.fetchedAt ? [feed.fetchedAt] : []))
  return dates.sort().at(-1)
})
const percent = (value: number) => number(Math.round(value * 1000) / 10)

let lastCall = 0

async function load() {
  const call = ++lastCall
  try {
    const result = await listVulnerabilities(
      {
        machine: machineId.value,
        group: filter.group,
        q: filter.query,
        severity: filter.severity,
        exploited: filter.exploited ? 'true' : '',
        stack: stackKey.value,
      },
      { signal: controller.signal },
    )
    // A slower answer to an older filter must not replace the newer one.
    if (call === lastCall) list.value = result
  } catch (error) {
    report(error)
  }
}

async function sync() {
  if (busy.value) return
  busy.value = true
  failure.value = undefined
  try {
    await syncVulnerabilityFeeds({ signal: controller.signal })
    asked.value = true
  } catch (error) {
    report(error)
  } finally {
    busy.value = false
  }
}

async function loadStacks() {
  if (!showStacks.value) return
  try {
    stacks.value = await listVulnerabilityStacks(filter.group, { signal: controller.signal })
  } catch (error) {
    report(error)
  }
}

watch([filter, machineId, stackKey], () => void load(), { immediate: true })
watch([() => filter.group, showStacks], () => void loadStacks(), { immediate: true })
watch(
  machineId,
  async (id) => {
    machine.value = undefined
    if (id === '') return
    try {
      machine.value = await getMachine(id, { signal: controller.signal })
    } catch (error) {
      report(error)
    }
  },
  { immediate: true },
)
onBeforeUnmount(() => controller.abort())
Promise.all([listVulnerabilityFeeds({ signal: controller.signal }), listGroups({ signal: controller.signal })])
  .then(([status, all]) => {
    feeds.value = status
    groups.value = all
  })
  .catch(report)
</script>

<template>
  <section class="zone lead" aria-labelledby="vulns-title">
    <div class="zone-head">
      <span class="zone-ref">A1</span>
      <h1 id="vulns-title" class="zone-title"><TitleHint :hint="t(urgent ? 'vuln.urgentTitleAbout' : 'vuln.titleAbout')">{{ t(urgent ? 'vuln.urgentTitle' : 'vuln.title') }}</TitleHint></h1>
      <p class="zone-sub">{{ t(urgent ? 'vuln.urgentSub' : 'vuln.sub') }}</p>
    </div>

    <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>

    <p v-if="feeds && !feeds.enabled" class="notice" data-testid="feeds-off"><StatusMark level="serious" /> {{ t('vuln.feedsOff') }}</p>
    <p v-else-if="feeds" class="hint" data-testid="feeds">
      <template v-if="latest">{{ t('vuln.feedsAt', { date: dateTime(latest) }) }}</template>
      <template v-else>{{ t('vuln.feedsNever') }}</template>
      <template v-for="feed in failed" :key="feed.name">
        · <StatusMark level="serious">{{ t('vuln.feedFailed', { feed: feed.name, reason: t(messageFor('feed.error', feed.error) ?? 'feed.error.other') }) }}</StatusMark>
      </template>
      <template v-if="asked"> · {{ t('vuln.syncAsked') }}</template>
    </p>

    <p v-if="machine" class="verdict small" data-testid="vuln-scope">
      {{ t('vuln.onMachine') }} <RouterLink :to="`/inventory/${machine.id}`" class="mono">{{ machine.name }}</RouterLink> ·
      <RouterLink :to="urgent ? '/urgent' : '/vulnerabilities'">{{ t('vuln.wholeFleet') }}</RouterLink>
    </p>

    <p v-if="stackKey" class="verdict small" data-testid="stack-scope">
      {{ t('vuln.stack.scope') }} <strong>{{ currentStack ? stackName(currentStack) : stackKey }}</strong> ·
      <RouterLink :to="{ query: { ...route.query, stack: undefined } }">{{ t('vuln.stack.all') }}</RouterLink>
    </p>

    <div class="toolbar">
      <div class="field inline">
        <label class="label" for="vuln-query">{{ t('inv.search') }}</label>
        <input id="vuln-query" v-model.trim.lazy="filter.query" type="search" autocomplete="off" placeholder="CVE-2026-… / openssl" />
      </div>
      <div class="field inline">
        <label class="label" for="vuln-severity">{{ t('report.severity') }}</label>
        <select id="vuln-severity" v-model="filter.severity">
          <option value="">{{ t('report.allSeverities') }}</option>
          <option v-for="severity in SEVERITIES" :key="severity" :value="severity">{{ t(`vuln.severity.${severity}`) }}</option>
        </select>
      </div>
      <div v-if="!machineId" class="field inline">
        <label class="label" for="vuln-group">{{ t('group.name') }}</label>
        <select id="vuln-group" v-model="filter.group">
          <option value="">{{ t('vuln.allGroups') }}</option>
          <option v-for="group in groups" :key="group.id" :value="group.id">{{ group.name }}</option>
        </select>
      </div>
      <label v-if="!urgent" class="check">
        <input v-model="filter.exploited" type="checkbox" />
        {{ t('vuln.onlyExploited') }}
      </label>
      <button v-if="session.can('admin') && feeds?.enabled" class="action" type="button" :disabled="busy" @click="sync">{{ t('vuln.sync') }}</button>
    </div>

    <div v-if="shown.length > 0" class="table-wrap">
      <table data-testid="vulns">
        <thead>
          <tr>
            <ColumnHead :sort="sort.state('id')" @sort="sort.by('id', filtered)">{{ t('vuln.id') }}</ColumnHead>
            <ColumnHead :hint="t('vuln.col.severity')" :sort="sort.state('severity')" @sort="sort.by('severity', filtered)">{{ t('report.severity') }}</ColumnHead>
            <ColumnHead :hint="t('vuln.col.cvss')" :sort="sort.state('score')" end @sort="sort.by('score', filtered)">CVSS</ColumnHead>
            <ColumnHead :hint="t('vuln.col.epss')" :sort="sort.state('epss')" end @sort="sort.by('epss', filtered)">EPSS</ColumnHead>
            <ColumnHead :hint="t('vuln.col.machines')" :sort="sort.state('machines')" end @sort="sort.by('machines', filtered)">{{ t('identity.machines') }}</ColumnHead>
            <ColumnHead :hint="t('vuln.col.package')" :sort="sort.state('package')" @sort="sort.by('package', filtered)">{{ t('soft.package') }}</ColumnHead>
            <ColumnHead :hint="t('vuln.col.fix')" :sort="sort.state('fix')" @sort="sort.by('fix', filtered)">{{ t('vuln.fix') }}</ColumnHead>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in shown" :key="item.id">
            <td class="what">
              <span class="nowrap">
                <RouterLink :to="`/vulnerabilities/${item.id}`" class="mono">{{ item.id }}</RouterLink>
                <span v-if="item.exploited" class="tag" data-testid="kev">{{ t(item.ransomware ? 'vuln.ransomware' : 'vuln.exploited') }}</span>
              </span>
              <div v-if="item.title || item.summary" class="cve-gist" data-testid="cve-gist" lang="en">
                <strong v-if="item.title">{{ item.title }}</strong>
                <span v-if="item.summary" class="hint">{{ item.summary }}</span>
              </div>
            </td>
            <td class="nowrap"><SeverityMark :severity="item.severity" /></td>
            <td class="end num">{{ item.score > 0 ? number(item.score) : '—' }}</td>
            <td class="end num">{{ item.epss === undefined ? '—' : `${percent(item.epss)} %` }}</td>
            <td class="end num">
              <RouterLink
                v-if="item.machines > 0"
                :to="`/vulnerabilities/${item.id}#affected`"
                :aria-label="t('vuln.machinesLink', { count: item.machines })"
                data-testid="vuln-machines"
              >
                {{ number(item.machines) }}
              </RouterLink>
              <template v-else>{{ number(item.machines) }}</template>
              <div v-if="item.accepted > 0" class="hint">{{ t('vuln.acceptedCount', { count: item.accepted }) }}</div>
            </td>
            <td class="mono small">{{ item.packages.join(', ') }}</td>
            <td>{{ t(item.fixable ? 'vuln.fixable' : 'vuln.noFix') }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else-if="list" class="list-note" data-testid="vulns-empty">{{ t(urgent ? 'vuln.urgentNone' : 'vuln.none') }}</p>
    <p v-if="(list?.length ?? 0) >= 1000" class="hint">{{ t('soft.truncated', { count: number(1000) }) }}</p>
    <p class="hint">{{ t('vuln.hint') }}</p>
  </section>

  <section v-if="showStacks && stacks" class="zone" aria-labelledby="stacks-title">
    <div class="zone-head">
      <span class="zone-ref">A2</span>
      <h2 id="stacks-title" class="zone-title">{{ t('vuln.stack.title') }}</h2>
      <p class="zone-sub">{{ t('vuln.stack.sub') }}</p>
    </div>
    <div v-if="stacks.length > 0" class="table-wrap">
      <table data-testid="stacks">
        <thead>
          <tr>
            <ColumnHead :sort="stackSort.state('name')" @sort="stackSort.by('name', stacks)">{{ t('vuln.stack.name') }}</ColumnHead>
            <ColumnHead :sort="stackSort.state('kind')" @sort="stackSort.by('kind', stacks)">{{ t('vuln.stack.kind') }}</ColumnHead>
            <ColumnHead :sort="stackSort.state('machines')" end @sort="stackSort.by('machines', stacks)">{{ t('identity.machines') }}</ColumnHead>
            <ColumnHead v-for="severity in COUNTED" :key="severity" :sort="stackSort.state(severity)" end @sort="stackSort.by(severity, stacks)">
              {{ t(`vuln.severity.${severity}`) }}
            </ColumnHead>
            <ColumnHead :sort="stackSort.state('exploited')" end @sort="stackSort.by('exploited', stacks)">{{ t('vuln.stack.exploited') }}</ColumnHead>
            <ColumnHead :sort="stackSort.state('total')" end @sort="stackSort.by('total', stacks)">{{ t('vuln.stack.total') }}</ColumnHead>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in stacksShown" :key="item.key" :class="{ current: item.key === stackKey }">
            <td class="what">
              <RouterLink :to="{ query: { ...route.query, stack: item.key } }" :class="{ mono: item.kind === 'image' }">{{ stackName(item) }}</RouterLink>
            </td>
            <td>{{ t(`vuln.stack.kinds.${item.kind}`) }}</td>
            <td class="end num">{{ number(item.machines) }}</td>
            <td v-for="severity in COUNTED" :key="severity" class="end num">
              <template v-if="item.bySeverity[severity] > 0">{{ number(item.bySeverity[severity]) }}</template>
              <span v-else class="hint">·</span>
            </td>
            <td class="end num">
              <StatusMark v-if="item.exploited > 0" level="critical">{{ number(item.exploited) }}</StatusMark>
              <span v-else class="hint">·</span>
            </td>
            <td class="end num"><strong>{{ number(item.total) }}</strong></td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else class="list-note" data-testid="stacks-empty">{{ t('vuln.stack.none') }}</p>
    <p class="hint">{{ t('vuln.stack.hint') }}</p>
  </section>
</template>

<style scoped>
tr.current td {
  background: var(--series-wash);
}
</style>
