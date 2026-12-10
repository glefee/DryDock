<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'

import { addSecurityKey, ApiError, deleteSecurityKey, getAccountFactors, securityKeyOptions, type AccountFactors, type SecurityKey } from '../api/client'
import StatusMark from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { messageFor, useI18n, type MessageKey } from '../i18n'
import { createKey, keysSupported } from '../webauthn'

const { t, dateTime } = useI18n()
const controller = new AbortController()
const reauth = `/auth/login?fresh=1&return=${encodeURIComponent('/account/factors')}`

const factors = ref<AccountFactors>()
const name = ref('')
const busy = ref(false)
const failure = ref<MessageKey>()
const added = ref('')
const supported = keysSupported()

const unavailable = computed<MessageKey | undefined>(() => {
  if (!factors.value) return undefined
  if (factors.value.reason === 'identity_provider') return 'factors.provider'
  if (factors.value.reason === 'no_domain') return 'factors.noDomain'
  if (!supported) return 'factors.unsupported'
  return undefined
})

function report(error: unknown) {
  if (error instanceof DOMException && error.name === 'AbortError') return
  if (error instanceof DOMException && error.name === 'NotAllowedError') {
    failure.value = 'factors.cancelled'
    return
  }
  if (error instanceof DOMException && error.name === 'InvalidStateError') {
    failure.value = 'factors.error.key_known'
    return
  }
  const code = error instanceof ApiError ? error.code : 'unexpected'
  failure.value = messageFor('factors.error', code) ?? messageFor('error', code) ?? 'factors.error.unexpected'
}

async function load() {
  try {
    factors.value = await getAccountFactors({ signal: controller.signal })
  } catch (error) {
    report(error)
  }
}

async function add() {
  if (busy.value) return
  busy.value = true
  failure.value = undefined
  added.value = ''
  try {
    const { publicKey } = await securityKeyOptions({
      signal: controller.signal,
    })
    const key = await addSecurityKey(name.value.trim(), await createKey(publicKey), { signal: controller.signal })
    added.value = key.name
    name.value = ''
    await load()
  } catch (error) {
    report(error)
  } finally {
    busy.value = false
  }
}

async function remove(key: SecurityKey) {
  if (busy.value || !window.confirm(t('factors.removeConfirm', { name: key.name }))) return
  busy.value = true
  failure.value = undefined
  added.value = ''
  try {
    await deleteSecurityKey(key.id, { signal: controller.signal })
    await load()
  } catch (error) {
    report(error)
  } finally {
    busy.value = false
  }
}

onBeforeUnmount(() => controller.abort())
void load()
</script>

<template>
  <section class="zone" aria-labelledby="factors-title">
    <div class="zone-head">
      <span class="zone-ref">S1</span>
      <h1 id="factors-title" class="zone-title">
        <TitleHint :hint="t('factors.titleAbout')">
          {{ t('factors.title') }}
        </TitleHint>
      </h1>
      <p class="zone-sub">{{ t('factors.sub') }}</p>
    </div>
    <p v-if="failure" class="notice" role="alert">
      <StatusMark level="critical" /> {{ t(failure) }}
      <a v-if="failure === 'error.recent_login_required'" :href="reauth">{{ t('remedy.reauth') }}</a>
    </p>
    <p v-if="added" class="notice" role="status" data-testid="factors-added"><StatusMark level="good" /> {{ t('factors.added', { name: added }) }}</p>

    <p v-if="factors?.reason === 'identity_provider'" class="notice" data-testid="factors-unavailable">
      {{ t('factors.provider') }}
    </p>
    <div v-else-if="factors" class="auth-split">
      <div>
        <table data-testid="factors-list">
          <thead>
            <tr>
              <th>{{ t('factors.factor') }}</th>
              <th>
                <TitleHint :hint="t('factors.nameAbout')">
                  {{ t('factors.name') }}
                </TitleHint>
              </th>
              <th>{{ t('factors.created') }}</th>
              <th>
                <TitleHint :hint="t('factors.usedAbout')">
                  {{ t('factors.used') }}
                </TitleHint>
              </th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="key in factors.keys" :key="key.id">
              <td>
                <StatusMark level="good">{{ t('factors.key') }}</StatusMark>
              </td>
              <td>{{ key.name }}</td>
              <td>{{ dateTime(key.createdAt) }}</td>
              <td>
                {{ key.lastUsedAt ? dateTime(key.lastUsedAt) : t('factors.never') }}
              </td>
              <td class="end">
                <button class="action" type="button" :disabled="busy" @click="remove(key)">
                  {{ t('factors.remove') }}
                </button>
              </td>
            </tr>
            <tr>
              <td>
                <StatusMark :level="factors.totp ? 'good' : 'warning'">
                  {{ t('factors.totp') }}
                </StatusMark>
              </td>
              <td>—</td>
              <td>—</td>
              <td>—</td>
              <td class="end">
                <span class="hint">{{ t('factors.totpReset') }}</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <form class="auth-panel" aria-labelledby="add-key-title" @submit.prevent="add">
        <h3 id="add-key-title">
          <TitleHint :hint="t('factors.addAbout')">
            {{ t('factors.add') }}
          </TitleHint>
        </h3>
        <p v-if="unavailable" class="notice" data-testid="factors-unavailable">
          {{ t(unavailable) }}
        </p>
        <template v-else>
          <label class="field">
            <span class="label">{{ t('factors.keyName') }}</span>
            <input v-model="name" required maxlength="64" autocomplete="off" data-testid="factors-name" />
          </label>
          <div class="actions">
            <button class="action primary" type="submit" :disabled="busy || !name.trim()" data-testid="factors-add">
              {{ t('factors.addButton') }}
            </button>
          </div>
          <p class="auth-note">{{ t('factors.recent') }}</p>
          <p class="auth-note warn">{{ t('factors.two') }}</p>
        </template>
        <h3>{{ t('factors.kept') }}</h3>
        <ul class="auth-checks">
          <li>
            <StatusMark level="good">{{ t('factors.keptPublic') }}</StatusMark>
          </li>
          <li>
            <StatusMark level="good">{{ t('factors.keptOrigin') }}</StatusMark>
          </li>
          <li>
            <StatusMark level="good">{{ t('factors.keptAudit') }}</StatusMark>
          </li>
        </ul>
      </form>
    </div>
  </section>
</template>
