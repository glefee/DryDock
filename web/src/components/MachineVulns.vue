<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'

import { listVulnerabilities, type Machine, type Vulnerability } from '../api/client'
import { useFailure } from '../failure'
import { useI18n } from '../i18n'
import SeverityMark from './SeverityMark.vue'
import StatusMark from './StatusMark.vue'

const props = defineProps<{ machine: Machine; zone: string }>()

const { t, number } = useI18n()
const { failure, report } = useFailure()
const controller = new AbortController()

const list = ref<Vulnerability[]>()
const open = computed(() => (list.value ?? []).filter((item) => item.machines > 0))
const exploited = computed(() => open.value.filter((item) => item.exploited).length)
const serious = computed(() => open.value.filter((item) => item.severity === 'critical' || item.severity === 'high').length)

watch(
  () => props.machine.id,
  async (id) => {
    try {
      list.value = await listVulnerabilities({ machine: id }, { signal: controller.signal })
    } catch (error) {
      report(error)
    }
  },
  { immediate: true },
)
onBeforeUnmount(() => controller.abort())
</script>

<template>
  <section class="zone" aria-labelledby="machine-vulns-title">
    <div class="zone-head">
      <span class="zone-ref">{{ zone }}</span>
      <h2 id="machine-vulns-title" class="zone-title">{{ t('nav.vulns') }}</h2>
    </div>
    <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>
    <template v-if="list">
      <p class="verdict small" data-testid="machine-vulns">
        <StatusMark :level="exploited > 0 ? 'critical' : serious > 0 ? 'serious' : open.length > 0 ? 'warning' : 'good'">
          {{ t('vuln.machineSummary', { count: open.length, exploited, serious }) }}
        </StatusMark>
      </p>
      <div v-if="open.length > 0" class="table-wrap">
        <table data-testid="machine-vuln-list">
          <tbody>
            <tr v-for="item in open.slice(0, 5)" :key="item.id">
              <td class="what nowrap">
                <RouterLink :to="`/vulnerabilities/${item.id}`" class="mono">{{ item.id }}</RouterLink>
                <span v-if="item.exploited" class="tag">{{ t('vuln.exploited') }}</span>
              </td>
              <td class="nowrap"><SeverityMark :severity="item.severity" /></td>
              <td class="mono small">{{ item.packages.join(', ') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-if="open.length > 0">
        <RouterLink :to="{ path: '/vulnerabilities', query: { machine: machine.id } }">{{ t('vuln.seeAll', { count: number(open.length) }) }}</RouterLink>
      </p>
      <p class="hint">{{ t('vuln.machineHint') }}</p>
    </template>
  </section>
</template>
