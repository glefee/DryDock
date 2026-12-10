<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'
import { useRouter } from 'vue-router'

import { createMachineUpdate, listLifecycle, type Lifecycle, type Support } from '../api/client'
import StatusMark, { type StatusLevel } from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { useFailure } from '../failure'
import { useI18n } from '../i18n'
import { useSession } from '../session'

const { t, date, number } = useI18n()
const { failure, report } = useFailure()
const controller = new AbortController()
const router = useRouter()
const session = useSession()
const busy = ref(false)

async function prepare(item: Lifecycle) {
  if (busy.value) return
  busy.value = true
  failure.value = undefined
  try {
    const created = await createMachineUpdate(item.machine.id, {}, { signal: controller.signal })
    await router.push(`/compliance/remediations/${created.id}`)
  } catch (error) {
    report(error)
  } finally {
    busy.value = false
  }
}

const list = ref<Lifecycle[]>()

const SUPPORT_LEVEL: Record<Support['status'], StatusLevel> = {
  supported: 'good',
  security_only: 'warning',
  ending: 'serious',
  ended: 'critical',
  unknown: 'warning',
}

const reboot = computed(() => (list.value ?? []).filter((item) => item.rebootNeeded).length)
const ended = computed(() => (list.value ?? []).filter((item) => item.support?.status === 'ended').length)
const images = computed(() => (list.value ?? []).reduce((n, item) => n + item.images.filter((i) => i.support?.status === 'ended').length, 0))
// The machines that need something first.
const sorted = computed(() =>
  [...(list.value ?? [])].sort(
    (a, b) =>
      Number(b.support?.status === 'ended') - Number(a.support?.status === 'ended') ||
      Number(b.rebootNeeded) - Number(a.rebootNeeded) ||
      b.updates - a.updates ||
      a.machine.name.localeCompare(b.machine.name),
  ),
)

onBeforeUnmount(() => controller.abort())
listLifecycle({ signal: controller.signal })
  .then((value) => (list.value = value))
  .catch(report)
</script>

<template>
  <section class="zone lead" aria-labelledby="lifecycle-title">
    <div class="zone-head">
      <span class="zone-ref">A1</span>
      <h1 id="lifecycle-title" class="zone-title"><TitleHint :hint="t('life.titleAbout')">{{ t('life.title') }}</TitleHint></h1>
      <p class="zone-sub">{{ t('life.sub') }}</p>
    </div>
    <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>

    <template v-if="list">
      <p class="verdict small" data-testid="lifecycle-summary">
        <StatusMark :level="ended + images > 0 ? 'critical' : reboot > 0 ? 'serious' : 'good'">
          {{ t('life.summary', { reboot, ended, images }) }}
        </StatusMark>
      </p>
      <div v-if="sorted.length > 0" class="table-wrap">
        <table data-testid="lifecycle">
          <thead>
            <tr>
              <th class="label">{{ t('soft.search.machine') }}</th>
              <th class="label">{{ t('life.distribution') }}</th>
              <th class="label">{{ t('life.support') }}</th>
              <th class="label">{{ t('life.reboot') }}</th>
              <th class="label">{{ t('life.restart') }}</th>
              <th class="label end">{{ t('life.updates') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="item in sorted" :key="item.machine.id">
              <td class="what nowrap">
                <RouterLink :to="`/inventory/${item.machine.id}`" class="mono">{{ item.machine.name }}</RouterLink>
              </td>
              <td class="nowrap">{{ item.osName }} {{ item.osVersion }}</td>
              <td>
                <template v-if="item.support">
                  <StatusMark :level="SUPPORT_LEVEL[item.support.status]">{{ t(`life.status.${item.support.status}`) }}</StatusMark>
                  <div v-if="item.support.eol" class="hint">{{ t('life.until', { date: date(item.support.eol) }) }}</div>
                </template>
                <template v-else>—</template>
                <div v-for="image in item.images.filter((i) => i.support && i.support.status !== 'supported')" :key="image.image" class="hint">
                  <StatusMark :level="SUPPORT_LEVEL[image.support!.status]">
                    {{ t('life.image', { image: image.image, os: image.os, status: t(`life.status.${image.support!.status}`) }) }}
                  </StatusMark>
                </div>
              </td>
              <td>
                <template v-if="item.rebootNeeded">
                  <StatusMark level="serious">{{ t('life.rebootYes') }}</StatusMark>
                  <div v-if="item.kernelPending" class="hint mono">{{ t('life.kernel', { running: item.runningKernel, newest: item.newestKernel }) }}</div>
                  <div v-else-if="item.rebootPackages.length > 0" class="hint">{{ item.rebootPackages.join(', ') }}</div>
                </template>
                <template v-else-if="item.collectedAt">{{ t('life.rebootNo') }}</template>
                <template v-else>—</template>
              </td>
              <td>
                <template v-if="item.restartServices === undefined">—</template>
                <template v-else-if="item.restartServices.length === 0">{{ t('life.restartNone') }}</template>
                <template v-else>
                  {{ t('life.restartCount', { count: item.restartServices.length }) }}
                  <div class="hint mono">{{ item.restartServices.slice(0, 6).join(', ') }}<template v-if="item.restartServices.length > 6">…</template></div>
                </template>
              </td>
              <td class="end num">
                <RouterLink v-if="item.updates > 0" :to="{ path: '/vulnerabilities', query: { machine: item.machine.id } }">{{ number(item.updates) }}</RouterLink>
                <template v-else>0</template>
                <div v-if="item.updates > 0 && session.can('operator')">
                  <button class="action" type="button" :disabled="busy" :aria-label="`${t('update.prepare')} — ${item.machine.name}`" @click="prepare(item)">
                    {{ t('update.prepare') }}
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="list-note">{{ t('inv.empty') }}</p>
      <p class="hint">{{ t('life.hint') }}</p>
    </template>
  </section>
</template>
