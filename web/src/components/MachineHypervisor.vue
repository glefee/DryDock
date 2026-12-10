<script setup lang="ts">
import { onBeforeUnmount, ref, watch } from 'vue'

import { listMachines, setMachineHypervisor, type Machine } from '../api/client'
import { useFailure } from '../failure'
import { useI18n } from '../i18n'
import { useSession } from '../session'
import StatusMark from './StatusMark.vue'

const props = defineProps<{ machine: Machine; zone: string }>()
const emit = defineEmits<{ changed: [machine: Machine] }>()

const { t } = useI18n()
const session = useSession()
const { failure, report } = useFailure()
const controller = new AbortController()

const hosts = ref<Machine[]>([])
const host = ref('')
const domain = ref('')
const busy = ref(false)

async function save(request: { machineId?: string; domain?: string }) {
  if (busy.value) return
  busy.value = true
  failure.value = undefined
  try {
    emit('changed', await setMachineHypervisor(props.machine.id, request, { signal: controller.signal }))
  } catch (error) {
    report(error)
  } finally {
    busy.value = false
  }
}

watch(
  () => props.machine,
  (machine) => {
    host.value = machine.hypervisor?.id ?? ''
    domain.value = machine.hypervisor?.domain ?? ''
  },
  { immediate: true },
)
onBeforeUnmount(() => controller.abort())
if (session.can('admin')) {
  listMachines({}, { signal: controller.signal })
    .then((list) => (hosts.value = list.filter((item) => item.id !== props.machine.id)))
    .catch(report)
}
</script>

<template>
  <section class="zone" aria-labelledby="hypervisor-title">
    <div class="zone-head">
      <span class="zone-ref">{{ zone }}</span>
      <h2 id="hypervisor-title" class="zone-title">{{ t('hv.title') }}</h2>
      <p class="zone-sub">{{ t('hv.sub') }}</p>
    </div>

    <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>

    <p v-if="machine.hypervisor" class="verdict small" data-testid="hypervisor">
      <StatusMark level="good">{{ t('hv.linked', { domain: machine.hypervisor.domain }) }}</StatusMark>
      <RouterLink :to="`/inventory/${machine.hypervisor.id}`" class="mono">{{ machine.hypervisor.name }}</RouterLink>
    </p>
    <p v-else class="list-note">{{ t('hv.none') }}</p>

    <form v-if="session.can('admin')" class="form" @submit.prevent="save({ machineId: host, domain })">
      <div class="field-row">
        <div class="field">
          <label class="label" for="hv-host">{{ t('hv.host') }}</label>
          <select id="hv-host" v-model="host" :disabled="busy">
            <option value="">—</option>
            <option v-for="item in hosts" :key="item.id" :value="item.id">{{ item.name }}</option>
          </select>
        </div>
        <div class="field">
          <label class="label" for="hv-domain">{{ t('hv.domain') }}</label>
          <input id="hv-domain" v-model.trim="domain" class="mono" type="text" maxlength="64" autocomplete="off" :disabled="busy" aria-describedby="hv-domain-hint" />
          <div id="hv-domain-hint" class="hint">{{ t('hv.domainHint') }}</div>
        </div>
      </div>
      <div class="actions spaced">
        <button class="action" type="submit" :disabled="busy || host === '' || domain === ''">{{ t('hv.save') }}</button>
        <button v-if="machine.hypervisor" class="action" type="button" :disabled="busy" @click="save({})">{{ t('hv.forget') }}</button>
      </div>
    </form>
  </section>
</template>
