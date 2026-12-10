<script setup lang="ts">
import { computed, onBeforeUnmount, reactive, ref, watch } from 'vue'
import { useRouter } from 'vue-router'

import {
  archiveMachine,
  createMachine,
  getMachine,
  listGroups,
  listIdentities,
  listMachines,
  probeMachine,
  trustHostKey,
  updateMachine,
  type Group,
  type Identity,
  type Machine,
} from '../api/client'
import MachineCompliance from '../components/MachineCompliance.vue'
import MachineHypervisor from '../components/MachineHypervisor.vue'
import MachineSoftware from '../components/MachineSoftware.vue'
import MachineVulns from '../components/MachineVulns.vue'
import StatusMark from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { useFailure } from '../failure'
import { useI18n } from '../i18n'
import { STATUS_LEVEL, system } from '../machines'
import { useSession } from '../session'

const props = defineProps<{ id?: string }>()

const { t, dateTime } = useI18n()
const session = useSession()
const router = useRouter()
const { failure, report } = useFailure()
const controller = new AbortController()

const machine = ref<Machine>()
const identities = ref<Identity[]>([])
const groups = ref<Group[]>([])
const others = ref<Machine[]>([])
const busy = ref(false)
const probing = ref(false)

const form = reactive({ name: '', address: '', port: 22, username: 'drydock', identityId: '', description: '', tags: '', groupIds: [] as string[], jumpHostId: '' })

const canEdit = computed(() => session.can('operator'))
const managed = computed(() => machine.value?.source !== undefined)
const sourceGroups = computed(() => new Set(machine.value?.groups.filter((item) => item.fromSource).map((item) => item.id)))
// One jump host at most: a candidate is reached directly, and a machine
// that others go through cannot be put behind another one.
const jumpHosts = computed(() =>
  machine.value?.jumpFor ? [] : others.value.filter((item) => item.id !== props.id && !item.jumpHost),
)
const identityName = computed(() => identities.value.find((identity) => identity.id === machine.value?.identityId)?.name ?? '')
const pendingKey = computed(() => {
  const current = machine.value
  if (!current?.presentedHostKey || current.presentedHostKey === current.trustedHostKey) return undefined
  return current.presentedHostKey
})

function fill(value: Machine) {
  machine.value = value
  Object.assign(form, {
    name: value.name,
    address: value.address,
    port: value.port,
    username: value.username,
    identityId: value.identityId,
    description: value.description,
    tags: value.tags.join(' '),
    groupIds: value.groups.filter((item) => !item.fromSource).map((item) => item.id),
    jumpHostId: value.jumpHost?.id ?? '',
  })
}

async function load() {
  failure.value = undefined
  try {
    if (canEdit.value) {
      identities.value = await listIdentities({ signal: controller.signal })
      if (!form.identityId) form.identityId = identities.value[0]?.id ?? ''
      others.value = await listMachines({}, { signal: controller.signal })
    }
    groups.value = await listGroups({ signal: controller.signal })
    if (props.id) fill(await getMachine(props.id, { signal: controller.signal }))
  } catch (error) {
    report(error)
  }
}

async function run(action: () => Promise<void>) {
  if (busy.value) return
  busy.value = true
  failure.value = undefined
  try {
    await action()
  } catch (error) {
    report(error)
  } finally {
    busy.value = false
  }
}

const save = () =>
  run(async () => {
    const request = {
      name: form.name,
      address: form.address,
      port: Number(form.port),
      username: form.username,
      identityId: form.identityId,
      description: form.description,
      tags: form.tags.split(/[\s,]+/).filter(Boolean),
      groupIds: form.groupIds,
      jumpHostId: form.jumpHostId || undefined,
    }
    if (props.id) {
      fill(await updateMachine(props.id, request, { signal: controller.signal }))
    } else {
      const created = await createMachine(request, { signal: controller.signal })
      await router.replace(`/inventory/${created.id}`)
    }
  })

const probe = () =>
  run(async () => {
    if (!props.id) return
    probing.value = true
    try {
      fill(await probeMachine(props.id, { signal: controller.signal }))
    } finally {
      probing.value = false
    }
  })

const trust = (fingerprint: string) =>
  run(async () => {
    if (!props.id) return
    await trustHostKey(props.id, fingerprint, { signal: controller.signal })
    probing.value = true
    try {
      fill(await probeMachine(props.id, { signal: controller.signal }))
    } finally {
      probing.value = false
    }
  })

const archive = () =>
  run(async () => {
    if (!props.id) return
    await archiveMachine(props.id, { signal: controller.signal })
    await router.replace('/inventory')
  })

watch(() => props.id, load)
onBeforeUnmount(() => controller.abort())
void load()
</script>

<template>
  <div class="machine-head">
    <div>
      <div class="crumbs"><RouterLink to="/inventory">{{ t('nav.inventory') }}</RouterLink></div>
      <h1 class="machine-name" data-testid="machine-name">{{ machine?.name ?? t('machine.new') }}</h1>
      <div v-if="machine" class="machine-facts">
        <span v-if="system(machine)" data-testid="machine-system">{{ system(machine) }}</span>
        <span class="mono">{{ machine.address }}<template v-if="machine.port !== 22">:{{ machine.port }}</template></span>
        <span v-if="machine.facts.kernel">{{ t('machine.kernel', { version: machine.facts.kernel }) }}</span>
        <span v-for="item in machine.groups" :key="item.id" class="tag">{{ item.name }}</span>
        <span v-for="name in [...machine.sourceTags, ...machine.tags]" :key="name" class="tag">{{ name }}</span>
        <RouterLink v-if="machine.source" to="/inventory/sources" data-testid="machine-source">
          {{ t('machine.source', { name: machine.source.name }) }}
        </RouterLink>
      </div>
    </div>
  </div>

  <p v-if="machine?.missingSince" class="notice page" data-testid="machine-missing">
    <StatusMark level="serious" /> {{ t('machine.missing', { date: dateTime(machine.missingSince) }) }}
  </p>
  <p v-if="failure" class="notice page" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>

  <section v-if="machine" class="zone" aria-labelledby="access-title">
    <div class="zone-head">
      <span class="zone-ref">A1</span>
      <h2 id="access-title" class="zone-title"><TitleHint :hint="t('machine.accessAbout')">{{ t('machine.access') }}</TitleHint></h2>
      <p v-if="machine.checkedAt" class="zone-sub">{{ t('inv.checked') }} : {{ dateTime(machine.checkedAt) }}</p>
    </div>

    <p class="verdict small" data-testid="machine-status">
      <StatusMark :level="STATUS_LEVEL[machine.status]" />
      <strong>{{ probing ? t('machine.probing') : t(`status.${machine.status}`) }}</strong>
    </p>

    <dl class="facts">
      <dt>{{ t('machine.account') }}</dt>
      <dd class="mono">{{ machine.username }}</dd>
      <dt v-if="identityName">{{ t('machine.identity') }}</dt>
      <dd v-if="identityName">{{ identityName }}</dd>
      <template v-if="machine.jumpHost">
        <dt>{{ t('machine.jumpHost') }}</dt>
        <dd data-testid="machine-jump">
          <RouterLink :to="`/inventory/${machine.jumpHost.id}`">{{ machine.jumpHost.name }}</RouterLink>
        </dd>
      </template>
      <template v-if="machine.jumpFor > 0">
        <dt>{{ t('machine.jumpFor') }}</dt>
        <dd data-testid="machine-jump-for">{{ t('machine.jumpForCount', { n: machine.jumpFor }) }}</dd>
      </template>
      <dt>{{ t('inv.sudo') }}</dt>
      <dd data-testid="machine-sudo">{{ t(`sudo.${machine.sudoProfile}`) }}</dd>
      <dt>{{ t('machine.trusted') }}</dt>
      <dd class="mono" data-testid="trusted-key">{{ machine.trustedHostKey ?? '—' }}</dd>
    </dl>

    <p v-if="!machine.trustedHostKey && !pendingKey" class="list-note">{{ t('machine.noHostKey') }}</p>

    <div v-if="pendingKey" class="hostkey" :class="{ danger: machine.status === 'host_key_mismatch' }">
      <p v-if="machine.status === 'host_key_mismatch'" role="alert">
        <StatusMark level="critical" /> {{ t('machine.mismatch') }}
      </p>
      <div class="label">{{ t('machine.presented') }}</div>
      <code class="mono" data-testid="presented-key">{{ pendingKey }}</code>
      <p class="hint">{{ t('machine.verifyHint') }}</p>
      <div v-if="canEdit" class="actions">
        <button class="action" type="button" :disabled="busy" @click="trust(pendingKey)">{{ t('machine.trust') }}</button>
      </div>
    </div>

    <div v-if="canEdit" class="actions spaced">
      <button class="action primary" type="button" :disabled="busy" @click="probe">{{ t('machine.probe') }}</button>
    </div>
  </section>

  <MachineCompliance v-if="machine" :machine="machine" zone="A2" @changed="fill" />
  <MachineSoftware v-if="machine" :machine="machine" zone="A3" />
  <MachineVulns v-if="machine" :machine="machine" zone="A4" />
  <MachineHypervisor v-if="machine" :machine="machine" zone="A5" @changed="fill" />

  <section v-if="canEdit" class="zone" aria-labelledby="edit-title">
    <div class="zone-head">
      <span class="zone-ref">{{ machine ? 'A3' : 'A1' }}</span>
      <h2 id="edit-title" class="zone-title">{{ t('machine.edit') }}</h2>
    </div>

    <p v-if="identities.length === 0" class="notice">{{ t('machine.noIdentity') }}</p>

    <p v-if="managed" class="hint" data-testid="managed-hint">{{ t('machine.managed') }}</p>
    <form class="form" novalidate @submit.prevent="save">
      <div class="field-row">
        <div class="field">
          <label class="label" for="m-name">{{ t('inv.name') }}</label>
          <input id="m-name" v-model.trim="form.name" type="text" maxlength="100" autocomplete="off" :disabled="managed" />
        </div>
        <div class="field">
          <label class="label" for="m-address">{{ t('inv.address') }}</label>
          <input id="m-address" v-model.trim="form.address" type="text" maxlength="253" autocomplete="off" :disabled="managed" />
        </div>
        <div class="field narrow">
          <label class="label" for="m-port">{{ t('machine.port') }}</label>
          <input id="m-port" v-model.number="form.port" type="number" min="1" max="65535" />
        </div>
      </div>
      <div class="field-row">
        <div class="field">
          <label class="label" for="m-user">{{ t('machine.account') }}</label>
          <input id="m-user" v-model.trim="form.username" type="text" maxlength="32" autocomplete="off" aria-describedby="m-user-hint" />
          <div id="m-user-hint" class="hint">{{ t('machine.usernameHint') }}</div>
        </div>
        <div class="field">
          <label class="label" for="m-identity">{{ t('machine.identity') }}</label>
          <select id="m-identity" v-model="form.identityId">
            <option v-for="identity in identities" :key="identity.id" :value="identity.id">{{ identity.name }}</option>
          </select>
        </div>
        <div class="field">
          <label class="label" for="m-jump">{{ t('machine.jumpHost') }}</label>
          <select id="m-jump" v-model="form.jumpHostId" aria-describedby="m-jump-hint" :disabled="Boolean(machine?.jumpFor)">
            <option value="">{{ t('machine.jumpNone') }}</option>
            <option v-for="item in jumpHosts" :key="item.id" :value="item.id">{{ item.name }}</option>
          </select>
          <div id="m-jump-hint" class="hint">{{ t(machine?.jumpFor ? 'machine.jumpIsRelay' : 'machine.jumpHint') }}</div>
        </div>
      </div>
      <div class="field">
        <label class="label" for="m-description">{{ t('machine.description') }}</label>
        <input id="m-description" v-model.trim="form.description" type="text" maxlength="500" autocomplete="off" />
      </div>
      <div class="field-row">
        <div class="field">
          <label class="label" for="m-tags">{{ t('machine.tags') }}</label>
          <input id="m-tags" v-model="form.tags" type="text" autocomplete="off" aria-describedby="m-tags-hint" />
          <div id="m-tags-hint" class="hint">{{ t('machine.tagsHint') }}</div>
        </div>
        <fieldset v-if="groups.length > 0" class="field">
          <legend class="label">{{ t('inv.groups') }}</legend>
          <label v-for="item in groups" :key="item.id" class="choice">
            <input v-if="sourceGroups.has(item.id)" type="checkbox" checked disabled />
            <input v-else v-model="form.groupIds" type="checkbox" :value="item.id" /> {{ item.name }}
          </label>
        </fieldset>
      </div>
      <div class="actions">
        <button class="action primary" type="submit" :disabled="busy || !form.name || !form.address || !form.identityId">
          {{ t(machine ? 'machine.save' : 'machine.create') }}
        </button>
        <button v-if="machine" class="action" type="button" :disabled="busy" @click="archive">{{ t('machine.archive') }}</button>
      </div>
    </form>
  </section>
</template>
