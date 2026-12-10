<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'

import { collectMachineSoftware, getMachineSoftware, listMachinePackages, type Machine, type Package, type Software } from '../api/client'
import { useFailure } from '../failure'
import { messageFor, useI18n } from '../i18n'
import { useSession } from '../session'
import StatusMark from './StatusMark.vue'

const props = defineProps<{ machine: Machine; zone: string }>()

const { t, dateTime, number } = useI18n()
const session = useSession()
const { failure, report } = useFailure()
const controller = new AbortController()

const software = ref<Software>()
const packages = ref<Package[]>()
const query = ref('')
const busy = ref(false)

const shown = computed(() => {
  const text = query.value.toLowerCase()
  return (packages.value ?? []).filter((item) => text === '' || item.name.toLowerCase().includes(text))
})
const running = computed(() => (software.value?.services ?? []).filter((service) => service.running))

async function load() {
  try {
    software.value = await getMachineSoftware(props.machine.id, { signal: controller.signal })
  } catch (error) {
    report(error)
  }
}

async function collect() {
  if (busy.value) return
  busy.value = true
  failure.value = undefined
  try {
    software.value = await collectMachineSoftware(props.machine.id, { signal: controller.signal })
    if (packages.value) packages.value = await listMachinePackages(props.machine.id, { signal: controller.signal })
  } catch (error) {
    report(error)
  } finally {
    busy.value = false
  }
}

async function togglePackages() {
  if (packages.value) {
    packages.value = undefined
    return
  }
  try {
    packages.value = await listMachinePackages(props.machine.id, { signal: controller.signal })
  } catch (error) {
    report(error)
  }
}

watch(
  () => props.machine.id,
  () => {
    packages.value = undefined
    void load()
  },
  { immediate: true },
)
onBeforeUnmount(() => controller.abort())
</script>

<template>
  <section class="zone" aria-labelledby="software-title">
    <div class="zone-head">
      <span class="zone-ref">{{ zone }}</span>
      <h2 id="software-title" class="zone-title">{{ t('soft.title') }}</h2>
      <p v-if="software?.collectedAt" class="zone-sub" data-testid="software-date">{{ t('soft.collected', { date: dateTime(software.collectedAt) }) }}</p>
    </div>

    <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>
    <p v-if="software?.error" class="notice" data-testid="software-error">
      <StatusMark level="serious" /> {{ t('soft.failed', { reason: t(messageFor('job.error', software.error) ?? 'job.error.failed') }) }}
    </p>

    <template v-if="software?.collectedAt">
      <div v-if="software.stacks.length > 0" class="table-wrap">
        <table data-testid="stacks">
          <thead>
            <tr>
              <th class="label">{{ t('soft.stack') }}</th>
              <th class="label">{{ t('soft.version') }}</th>
              <th class="label">{{ t('inv.status') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="stack in software.stacks" :key="stack.id">
              <td class="what">{{ stack.name }}</td>
              <td class="mono">{{ stack.version }}</td>
              <td>
                <StatusMark v-if="stack.running" level="good">{{ t('soft.running') }}</StatusMark>
                <template v-else>{{ t('soft.installed') }}</template>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="list-note">{{ t('soft.noStack') }}</p>

      <template v-if="software.containers.length > 0">
        <p class="label">{{ t('soft.containers', { count: software.containers.length }) }}</p>
        <div class="table-wrap">
          <table data-testid="containers">
            <thead>
              <tr>
                <th class="label">{{ t('soft.container') }}</th>
                <th class="label">{{ t('soft.image') }}</th>
                <th class="label">{{ t('soft.engine') }}</th>
                <th class="label">{{ t('soft.owner') }}</th>
                <th class="label">{{ t('inv.status') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="container in software.containers" :key="`${container.engine}-${container.owner}-${container.id}`">
                <td class="what">{{ container.name }}</td>
                <td class="mono">{{ container.image }}</td>
                <td>{{ container.engine }}</td>
                <td class="mono">{{ container.owner || 'root' }}</td>
                <td>
                  <StatusMark v-if="container.state === 'running'" level="good">{{ t('soft.running') }}</StatusMark>
                  <template v-else>{{ container.state }}</template>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>

      <template v-if="software.images.length > 0">
        <p class="label">{{ t('soft.images', { count: software.images.length }) }}</p>
        <div class="table-wrap">
          <table data-testid="images">
            <thead>
              <tr>
                <th class="label">{{ t('soft.image') }}</th>
                <th class="label">{{ t('soft.owner') }}</th>
                <th class="label">{{ t('soft.imageContent') }}</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(image, index) in software.images" :key="index">
                <td class="what mono">{{ image.repository || image.id.slice(0, 19) }}<template v-if="image.tag">:{{ image.tag }}</template></td>
                <td class="mono">{{ image.owner || 'root' }}</td>
                <td>
                  <template v-if="image.os">{{ t('soft.imagePackages', { os: image.os, count: image.packages }) }}</template>
                  <template v-else>{{ t('soft.imageUnread') }}</template>
                </td>
                <td class="end">
                  <a
                    v-if="image.os"
                    class="action"
                    :href="`/api/v1/machines/${machine.id}/images/${image.id}/sbom`"
                    :download="`${(image.repository || 'image').replace(/[^A-Za-z0-9._-]+/g, '-')}.cdx.json`"
                  >
                    SBOM
                  </a>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>

      <p class="hint" data-testid="software-counts">
        {{ t('soft.counts', { packages: software.packages, services: running.length, images: software.images.length }) }}
      </p>
    </template>
    <p v-else-if="software" class="list-note">{{ t('soft.never') }}</p>

    <div class="actions spaced">
      <button v-if="session.can('operator')" class="action" type="button" :disabled="busy" @click="collect">
        {{ t(busy ? 'soft.collecting' : 'soft.collect') }}
      </button>
      <button v-if="software?.collectedAt" class="action" type="button" :aria-expanded="!!packages" @click="togglePackages">
        {{ t(packages ? 'soft.hidePackages' : 'soft.showPackages') }}
      </button>
      <a v-if="software?.collectedAt" class="action" :href="`/api/v1/machines/${machine.id}/sbom`" :download="`${machine.name}.cdx.json`">
        {{ t('soft.sbom') }}
      </a>
    </div>

    <template v-if="packages">
      <div class="toolbar">
        <div class="field inline">
          <label class="label" for="package-query">{{ t('inv.search') }}</label>
          <input id="package-query" v-model.trim="query" type="search" autocomplete="off" />
        </div>
        <span class="hint" data-testid="package-count">{{ t('report.shown', { count: shown.length, total: packages.length }) }}</span>
      </div>
      <div class="table-wrap">
        <table data-testid="packages">
          <thead>
            <tr>
              <th class="label">{{ t('soft.package') }}</th>
              <th class="label">{{ t('soft.version') }}</th>
              <th class="label">{{ t('soft.arch') }}</th>
              <th class="label">{{ t('soft.source') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="item in shown.slice(0, 500)" :key="`${item.name}-${item.arch}-${item.version}`">
              <td class="what">{{ item.name }}</td>
              <td class="mono">{{ item.version }}</td>
              <td>{{ item.arch }}</td>
              <td>{{ item.source }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-if="shown.length > 500" class="hint">{{ t('soft.truncated', { count: number(500) }) }}</p>
    </template>
  </section>
</template>
