<script setup lang="ts">
import { computed, onBeforeUnmount, reactive, ref } from 'vue'

import {
  createSource,
  deleteSource,
  listIdentities,
  listSources,
  syncSource,
  updateSource,
  type Identity,
  type Source,
  type SourceRequest,
} from '../api/client'
import StatusMark, { type StatusLevel } from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { useFailure } from '../failure'
import { messageFor, useI18n, type MessageKey } from '../i18n'
import { useSession } from '../session'

const KINDS = ['ansible', 'netbox', 'opennebula', 'freeipa'] as const
const INTERVALS = [0, 15, 60, 360, 1440] as const
const SYNC_LEVEL: Record<Source['lastStatus'], StatusLevel> = { ok: 'good', never: 'warning', failed: 'critical' }
const COUNTS = ['created', 'updated', 'unchanged', 'restored', 'missing', 'archived', 'excluded'] as const

const { t, dateTime, number } = useI18n()
const session = useSession()
const { failure, report } = useFailure()
const controller = new AbortController()

const sources = ref<Source[]>([])
const identities = ref<Identity[]>([])
const loaded = ref(false)
const busy = ref('')
const editing = ref<Source>()

const blank = () => ({
  name: '',
  kind: 'ansible' as Source['kind'],
  ansibleMode: 'upload' as 'upload' | 'url',
  url: '',
  account: '',
  secret: '',
  filter: '',
  devices: false,
  caCertificate: '',
  inventory: '',
  identityId: '',
  username: 'drydock',
  port: 22,
  intervalMinutes: 0,
  archiveAfterDays: 30,
})
const form = reactive(blank())

// only returns the key to preselect: the one that exists, if there is just one.
const only = (list: Identity[]) => (list.length === 1 ? (list[0]?.id ?? '') : '')

const needsUrl = computed(() => form.kind !== 'ansible' || form.ansibleMode === 'url')
const needsAccount = computed(() => form.kind === 'opennebula' || form.kind === 'freeipa')
const secretLabel = computed<MessageKey>(() =>
  form.kind === 'ansible' || form.kind === 'netbox' ? 'source.token' : 'source.password',
)
const ready = computed(() => {
  if (!form.name || !form.identityId || !form.username) return false
  if (needsUrl.value && !form.url) return false
  if (needsAccount.value && !form.account) return false
  if (form.kind !== 'ansible' && !form.secret && !editing.value?.hasSecret) return false
  if (form.kind === 'ansible' && form.ansibleMode === 'upload' && !form.inventory.trim() && !editing.value?.uploadedHosts) return false
  return true
})

async function refresh() {
  try {
    sources.value = await listSources({ signal: controller.signal })
    loaded.value = true
  } catch (error) {
    report(error)
  }
}

async function run(key: string, action: () => Promise<unknown>) {
  if (busy.value) return
  busy.value = key
  failure.value = undefined
  try {
    await action()
    await refresh()
  } catch (error) {
    report(error)
  } finally {
    busy.value = ''
  }
}

function reset() {
  editing.value = undefined
  Object.assign(form, blank(), { identityId: only(identities.value) })
}

function edit(source: Source) {
  editing.value = source
  Object.assign(form, blank(), {
    name: source.name,
    kind: source.kind,
    ansibleMode: source.url ? 'url' : 'upload',
    url: source.url,
    account: source.account,
    filter: source.filter,
    devices: source.devices,
    identityId: source.identityId,
    username: source.username,
    port: source.port,
    intervalMinutes: source.intervalMinutes,
    archiveAfterDays: source.archiveAfterDays,
  })
  document.getElementById('source-form-title')?.scrollIntoView({ block: 'start' })
}

const save = () =>
  run('save', async () => {
    const request: SourceRequest = {
      name: form.name,
      kind: form.kind,
      url: needsUrl.value ? form.url : undefined,
      account: needsAccount.value ? form.account : undefined,
      // Left out when empty: the stored secret is kept.
      secret: form.secret || undefined,
      filter: form.kind === 'netbox' ? form.filter : undefined,
      devices: form.kind === 'netbox' ? form.devices : undefined,
      caCertificate: form.caCertificate.trim() || undefined,
      inventory: !needsUrl.value && form.inventory.trim() ? form.inventory : undefined,
      identityId: form.identityId,
      username: form.username,
      port: form.port,
      intervalMinutes: form.intervalMinutes,
      archiveAfterDays: form.archiveAfterDays,
    }
    if (editing.value) await updateSource(editing.value.id, request, { signal: controller.signal })
    else await createSource(request, { signal: controller.signal })
    reset()
  })

async function loadFile(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  if (file) form.inventory = await file.text()
  input.value = ''
}

onBeforeUnmount(() => controller.abort())
void refresh()
if (session.can('admin')) {
  listIdentities({ signal: controller.signal }).then((list) => {
    identities.value = list
    if (!editing.value) form.identityId = only(list)
  }, report)
}
</script>

<template>
  <div class="machine-head">
    <div class="crumbs"><RouterLink to="/inventory">{{ t('nav.inventory') }}</RouterLink></div>
  </div>

  <section class="zone" aria-labelledby="sources-title">
    <div class="zone-head">
      <span class="zone-ref">A1</span>
      <h1 id="sources-title" class="zone-title"><TitleHint :hint="t('source.titleAbout')">{{ t('source.title') }}</TitleHint></h1>
      <p class="zone-sub">{{ t('source.sub') }}</p>
    </div>

    <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>

    <article v-for="source in sources" :key="source.id" class="identity" :data-testid="`source-${source.name}`">
      <header>
        <strong>{{ source.name }}</strong>
        <span class="tag">{{ t(`source.kind.${source.kind}`) }}</span>
        <RouterLink :to="{ path: '/inventory', query: { source: source.id } }">
          {{ t('inv.sub', { count: source.machines }) }}
        </RouterLink>
        <span class="actions push">
          <button
            v-if="session.can('operator')"
            class="action primary"
            type="button"
            :disabled="busy !== ''"
            @click="run(source.id, () => syncSource(source.id, { signal: controller.signal }))"
          >
            {{ t(busy === source.id ? 'source.syncing' : 'source.sync') }}
          </button>
          <button v-if="session.can('admin')" class="action" type="button" :disabled="busy !== ''" @click="edit(source)">
            {{ t('source.edit') }}
          </button>
          <button
            v-if="session.can('admin')"
            class="action"
            type="button"
            :disabled="busy !== ''"
            @click="run('delete', () => deleteSource(source.id, { signal: controller.signal }))"
          >
            {{ t('source.delete') }}
          </button>
        </span>
      </header>

      <p class="verdict small" data-testid="source-status">
        <StatusMark :level="SYNC_LEVEL[source.lastStatus]">{{ t(`source.status.${source.lastStatus}`) }}</StatusMark>
        <template v-if="source.lastStatus === 'failed'"> — {{ t(messageFor('source.error', source.lastError) ?? 'source.error.failed') }}</template>
        <template v-if="source.lastSyncAt"> · {{ dateTime(source.lastSyncAt) }}</template>
        <template v-if="source.intervalMinutes > 0"> · {{ t('source.every', { minutes: source.intervalMinutes }) }}</template>
      </p>
      <p v-if="source.lastStatus === 'failed'" class="hint">{{ t('source.failedHint') }}</p>

      <dl v-if="source.lastSyncAt" class="facts counts">
        <template v-for="key in COUNTS" :key="key">
          <dt class="label">{{ t(`source.count.${key}`) }}</dt>
          <dd class="num" :data-testid="`count-${key}`">{{ number(source.summary[key]) }}</dd>
        </template>
      </dl>

      <div v-if="source.summary.conflicts.length > 0" data-testid="conflicts">
        <div class="label"><StatusMark level="serious" /> {{ t('source.conflicts', { count: source.summary.conflicts.length }) }}</div>
        <ul class="plain">
          <li v-for="conflict in source.summary.conflicts" :key="conflict.name">
            <span class="mono">{{ conflict.name }}</span> ({{ conflict.address }}) — {{ t(`source.conflict.${conflict.reason}`) }}
            <RouterLink v-if="conflict.machineId" :to="`/inventory/${conflict.machineId}`">{{ t('source.seeMachine') }}</RouterLink>
          </li>
        </ul>
        <p class="hint">{{ t('source.conflictHint') }}</p>
      </div>
      <div v-if="source.summary.rejected.length > 0" data-testid="rejected">
        <div class="label"><StatusMark level="warning" /> {{ t('source.rejected', { count: source.summary.rejected.length }) }}</div>
        <ul class="plain">
          <li v-for="item in source.summary.rejected" :key="item.name + item.reason">
            <span class="mono">{{ item.name }}</span> — {{ t(`source.reject.${item.reason}`) }}
          </li>
        </ul>
      </div>
    </article>
    <p v-if="loaded && sources.length === 0" class="list-note">{{ t('source.empty') }}</p>
  </section>

  <section class="zone" aria-labelledby="source-form-title">
    <div class="zone-head">
      <span class="zone-ref">A2</span>
      <h2 id="source-form-title" class="zone-title">
        {{ editing ? t('source.editTitle', { name: editing.name }) : t('source.new') }}
      </h2>
    </div>
    <p v-if="!session.can('admin')" class="notice">{{ t('source.restricted') }}</p>
    <p v-else-if="identities.length === 0" class="notice">{{ t('machine.noIdentity') }}</p>
    <form v-else class="form" novalidate @submit.prevent="save">
      <div class="field-row">
        <div class="field">
          <label class="label" for="s-kind">{{ t('source.kindLabel') }}</label>
          <select id="s-kind" v-model="form.kind" :disabled="editing !== undefined">
            <option v-for="kind in KINDS" :key="kind" :value="kind">{{ t(`source.kind.${kind}`) }}</option>
          </select>
        </div>
        <div class="field">
          <label class="label" for="s-name">{{ t('identity.name') }}</label>
          <input id="s-name" v-model.trim="form.name" type="text" maxlength="100" autocomplete="off" />
        </div>
      </div>
      <p class="hint">{{ t(`source.about.${form.kind}`) }}</p>

      <fieldset v-if="form.kind === 'ansible'" class="field">
        <label class="choice"><input v-model="form.ansibleMode" type="radio" value="upload" /> {{ t('source.upload') }}</label>
        <label class="choice"><input v-model="form.ansibleMode" type="radio" value="url" /> {{ t('source.byUrl') }}</label>
      </fieldset>

      <div v-if="!needsUrl" class="field">
        <label class="label" for="s-inventory">{{ t('source.inventory') }}</label>
        <textarea
          id="s-inventory"
          v-model="form.inventory"
          rows="8"
          spellcheck="false"
          autocomplete="off"
          aria-describedby="s-inventory-hint"
          :placeholder="editing?.uploadedHosts ? t('source.keepInventory', { count: editing.uploadedHosts }) : ''"
        ></textarea>
        <div class="actions">
          <input type="file" accept=".ini,.yml,.yaml,.txt,text/plain" :aria-label="t('source.file')" @change="loadFile" />
        </div>
        <div id="s-inventory-hint" class="hint">{{ t('source.inventoryHint') }}</div>
      </div>

      <div v-if="needsUrl" class="field">
        <label class="label" for="s-url">{{ t('source.url') }}</label>
        <input id="s-url" v-model.trim="form.url" type="url" maxlength="500" autocomplete="off" placeholder="https://" aria-describedby="s-url-hint" />
        <div id="s-url-hint" class="hint">{{ t('source.urlHint') }}</div>
      </div>
      <div v-if="needsUrl" class="field-row">
        <div v-if="needsAccount" class="field">
          <label class="label" for="s-account">{{ t('machine.account') }}</label>
          <input id="s-account" v-model.trim="form.account" type="text" maxlength="100" autocomplete="off" />
        </div>
        <div class="field">
          <label class="label" for="s-secret">{{ t(secretLabel) }}</label>
          <input
            id="s-secret"
            v-model="form.secret"
            type="password"
            maxlength="4096"
            autocomplete="new-password"
            aria-describedby="s-secret-hint"
            :placeholder="editing?.hasSecret ? t('source.keepSecret') : ''"
          />
          <div id="s-secret-hint" class="hint">{{ t('source.secretHint') }}</div>
        </div>
      </div>
      <div v-if="form.kind === 'netbox'" class="field-row">
        <div class="field">
          <label class="label" for="s-filter">{{ t('source.filter') }}</label>
          <input id="s-filter" v-model.trim="form.filter" type="text" maxlength="300" autocomplete="off" placeholder="status=active&tag=linux" />
        </div>
        <label class="choice"><input v-model="form.devices" type="checkbox" /> {{ t('source.devices') }}</label>
      </div>
      <div v-if="needsUrl" class="field">
        <label class="label" for="s-ca">{{ t('source.ca') }}</label>
        <textarea
          id="s-ca"
          v-model="form.caCertificate"
          rows="3"
          spellcheck="false"
          autocomplete="off"
          :placeholder="editing?.hasCaCertificate ? t('source.keepCa') : '-----BEGIN CERTIFICATE-----'"
        ></textarea>
      </div>

      <div class="label">{{ t('source.access') }}</div>
      <div class="field-row">
        <div class="field">
          <label class="label" for="s-identity">{{ t('machine.identity') }}</label>
          <select id="s-identity" v-model="form.identityId">
            <option v-for="identity in identities" :key="identity.id" :value="identity.id">{{ identity.name }}</option>
          </select>
        </div>
        <div class="field">
          <label class="label" for="s-user">{{ t('machine.account') }}</label>
          <input id="s-user" v-model.trim="form.username" type="text" maxlength="32" autocomplete="off" aria-describedby="s-user-hint" />
          <div id="s-user-hint" class="hint">{{ t('machine.usernameHint') }}</div>
        </div>
        <div class="field narrow">
          <label class="label" for="s-port">{{ t('machine.port') }}</label>
          <input id="s-port" v-model.number="form.port" type="number" min="1" max="65535" />
        </div>
      </div>

      <div class="field-row">
        <div class="field">
          <label class="label" for="s-interval">{{ t('source.interval') }}</label>
          <select id="s-interval" v-model.number="form.intervalMinutes">
            <option v-for="minutes in INTERVALS" :key="minutes" :value="minutes">
              {{ minutes === 0 ? t('source.manual') : t('source.every', { minutes }) }}
            </option>
          </select>
        </div>
        <div class="field narrow">
          <label class="label" for="s-archive">{{ t('source.archiveAfter') }}</label>
          <input id="s-archive" v-model.number="form.archiveAfterDays" type="number" min="0" max="3650" aria-describedby="s-archive-hint" />
        </div>
      </div>
      <div id="s-archive-hint" class="hint">{{ t('source.archiveHint') }}</div>

      <div class="actions spaced">
        <button class="action primary" type="submit" :disabled="busy !== '' || !ready">
          {{ t(editing ? 'machine.save' : 'source.create') }}
        </button>
        <button v-if="editing" class="action" type="button" @click="reset">{{ t('source.cancel') }}</button>
      </div>
    </form>
  </section>
</template>
