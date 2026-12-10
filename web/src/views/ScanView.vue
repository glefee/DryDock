<script setup lang="ts">
import { computed, onBeforeUnmount, reactive, ref } from 'vue'

import {
  ApiError,
  createMachine,
  listIdentities,
  scanRange,
  type Identity,
  type MachineRef,
  type ScanResult,
} from '../api/client'
import StatusMark from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { useFailure } from '../failure'
import { messageFor, useI18n, type MessageKey } from '../i18n'
import { useSession } from '../session'

interface Row {
  address: string
  banner: string
  name: string
  selected: boolean
  machine?: MachineRef
  problem?: MessageKey
}

const { t } = useI18n()
const session = useSession()
const { failure, report } = useFailure()
const controller = new AbortController()

const identities = ref<Identity[]>([])
const form = reactive({ range: '', port: 22, identityId: '', username: 'drydock' })
const result = ref<ScanResult>()
const rows = ref<Row[]>([])
const busy = ref<'' | 'scan' | 'register'>('')

const known = computed(() => rows.value.filter((row) => row.machine).length)
const selected = computed(() => rows.value.filter((row) => row.selected && !row.machine))
const ready = computed(
  () => selected.value.length > 0 && selected.value.every((row) => row.name !== '') && form.identityId !== '' && form.username !== '',
)

async function scan() {
  if (busy.value) return
  busy.value = 'scan'
  failure.value = undefined
  try {
    const found = await scanRange({ range: form.range.trim(), port: form.port }, { signal: controller.signal })
    result.value = found
    rows.value = found.hosts.map((host) => ({
      address: host.address,
      banner: host.banner,
      name: host.name ?? '',
      selected: false,
      machine: host.machine,
    }))
  } catch (error) {
    report(error)
  } finally {
    busy.value = ''
  }
}

// One request per machine: each registration is checked and traced on its own.
async function register() {
  if (busy.value || !ready.value || !result.value) return
  busy.value = 'register'
  failure.value = undefined
  for (const row of selected.value) {
    row.problem = undefined
    try {
      const machine = await createMachine(
        { name: row.name, address: row.address, port: result.value.port, username: form.username, identityId: form.identityId },
        { signal: controller.signal },
      )
      row.machine = { id: machine.id, name: machine.name }
      row.selected = false
    } catch (error) {
      if (!(error instanceof ApiError) || error.code === 'unauthenticated' || error.code === 'forbidden') {
        report(error)
        break
      }
      row.problem = messageFor('error', error.code) ?? 'error.unexpected'
    }
  }
  busy.value = ''
}

async function load() {
  try {
    identities.value = await listIdentities({ signal: controller.signal })
    form.identityId = identities.value[0]?.id ?? ''
  } catch (error) {
    report(error)
  }
}

onBeforeUnmount(() => controller.abort())
if (session.can('admin')) void load()
</script>

<template>
  <div class="machine-head">
    <div class="crumbs"><RouterLink to="/inventory">{{ t('nav.inventory') }}</RouterLink></div>
  </div>

  <section class="zone" aria-labelledby="scan-title">
    <div class="zone-head">
      <span class="zone-ref">A1</span>
      <h1 id="scan-title" class="zone-title"><TitleHint :hint="t('scan.titleAbout')">{{ t('scan.title') }}</TitleHint></h1>
      <p class="zone-sub">{{ t('scan.sub') }}</p>
    </div>

    <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>
    <p v-if="!session.can('admin')" class="hint">{{ t('scan.restricted') }}</p>

    <form v-else class="form" @submit.prevent="scan">
      <div class="field-row">
        <div class="field">
          <label class="label" for="scan-range">{{ t('scan.range') }}</label>
          <input
            id="scan-range"
            v-model.trim="form.range"
            class="mono"
            type="text"
            maxlength="50"
            autocomplete="off"
            placeholder="192.168.10.0/24"
            aria-describedby="scan-range-hint"
            required
          />
          <div id="scan-range-hint" class="hint">{{ t('scan.rangeHint') }}</div>
        </div>
        <div class="field narrow">
          <label class="label" for="scan-port">{{ t('machine.port') }}</label>
          <input id="scan-port" v-model.number="form.port" type="number" min="1" max="65535" />
        </div>
      </div>
      <div class="actions spaced">
        <button class="action primary" type="submit" :disabled="busy !== '' || form.range === ''">
          {{ t(busy === 'scan' ? 'scan.running' : 'scan.run') }}
        </button>
      </div>
    </form>
  </section>

  <section v-if="result" class="zone" aria-labelledby="scan-result-title">
    <div class="zone-head">
      <span class="zone-ref">A2</span>
      <h2 id="scan-result-title" class="zone-title">{{ t('scan.resultTitle') }}</h2>
      <p class="zone-sub mono">{{ result.range }} · {{ result.port }}</p>
    </div>

    <p class="verdict small" data-testid="scan-verdict">
      {{ t('scan.verdict', { scanned: result.scanned, found: rows.length, known }) }}
    </p>

    <template v-if="rows.length > 0">
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th></th>
              <th class="label">{{ t('inv.address') }}</th>
              <th class="label">{{ t('scan.banner') }}</th>
              <th class="label">{{ t('scan.name') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in rows" :key="row.address" :data-testid="`scan-${row.address}`">
              <td>
                <input
                  v-if="!row.machine"
                  v-model="row.selected"
                  type="checkbox"
                  :aria-label="t('scan.select', { address: row.address })"
                />
              </td>
              <td class="mono">{{ row.address }}</td>
              <td class="mono small">{{ row.banner }}</td>
              <td>
                <template v-if="row.machine">
                  <StatusMark level="good">{{ t('scan.known') }}</StatusMark>
                  <RouterLink :to="`/inventory/${row.machine.id}`" class="mono">{{ row.machine.name }}</RouterLink>
                </template>
                <template v-else>
                  <input
                    v-model.trim="row.name"
                    class="mono"
                    type="text"
                    maxlength="100"
                    autocomplete="off"
                    :aria-label="t('scan.nameFor', { address: row.address })"
                  />
                  <div v-if="row.problem" class="hint" role="alert"><StatusMark level="critical" /> {{ t(row.problem) }}</div>
                </template>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <form v-if="known < rows.length" class="form" @submit.prevent="register">
        <div class="label">{{ t('scan.access') }}</div>
        <div class="field-row">
          <div class="field">
            <label class="label" for="scan-identity">{{ t('machine.identity') }}</label>
            <select id="scan-identity" v-model="form.identityId">
              <option v-for="identity in identities" :key="identity.id" :value="identity.id">{{ identity.name }}</option>
            </select>
          </div>
          <div class="field">
            <label class="label" for="scan-user">{{ t('machine.account') }}</label>
            <input id="scan-user" v-model.trim="form.username" type="text" maxlength="32" autocomplete="off" aria-describedby="scan-user-hint" />
            <div id="scan-user-hint" class="hint">{{ t('machine.usernameHint') }}</div>
          </div>
        </div>
        <div class="hint">{{ t('scan.registerHint') }}</div>
        <div class="actions spaced">
          <button class="action primary" type="submit" :disabled="busy !== '' || !ready">
            {{ t('scan.register', { count: selected.length }) }}
          </button>
        </div>
      </form>
    </template>
  </section>
</template>
