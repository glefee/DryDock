<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'

import { ApiError, createToken, listTokens, revokeToken, type CreatedToken, type Role, type Token } from '../api/client'
import StatusMark from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { messageFor, useI18n, type MessageKey } from '../i18n'
import { allows, useSession } from '../session'

const ROLES: Role[] = ['viewer', 'operator', 'admin']

const { t, date, dateTime } = useI18n()
const session = useSession()
const controller = new AbortController()

const tokens = ref<Token[]>([])
const loaded = ref(false)
const failure = ref<MessageKey>()
const created = ref<CreatedToken>()
const copied = ref(false)

const name = ref('')
const role = ref<Role>('viewer')
const days = ref(30)
const submitting = ref(false)

const ownRole = computed(() => (session.state.kind === 'authenticated' ? session.state.session.role : 'viewer'))
const grantable = computed(() => ROLES.filter((candidate) => allows(ownRole.value, candidate)))
const valid = computed(() => {
  const length = name.value.trim().length
  return length >= 1 && length <= 80 && Number.isInteger(days.value) && days.value >= 1 && days.value <= 365
})

function report(error: unknown) {
  if (error instanceof DOMException && error.name === 'AbortError') return
  const code = error instanceof ApiError ? error.code : 'unexpected'
  if (code === 'unauthenticated') session.expire()
  failure.value = messageFor('error', code) ?? 'error.unexpected'
}

async function refresh() {
  try {
    tokens.value = await listTokens({ signal: controller.signal })
    loaded.value = true
  } catch (error) {
    report(error)
  }
}

async function submit() {
  if (!valid.value || submitting.value) return
  submitting.value = true
  failure.value = undefined
  try {
    created.value = await createToken({ name: name.value.trim(), role: role.value, expiresInDays: days.value }, { signal: controller.signal })
    copied.value = false
    name.value = ''
    await refresh()
  } catch (error) {
    report(error)
  } finally {
    submitting.value = false
  }
}

async function revoke(token: Token) {
  failure.value = undefined
  try {
    await revokeToken(token.id, { signal: controller.signal })
    await refresh()
  } catch (error) {
    report(error)
  }
}

async function copy() {
  if (!created.value) return
  try {
    await navigator.clipboard.writeText(created.value.secret)
    copied.value = true
  } catch {
  }
}

onBeforeUnmount(() => controller.abort())
void refresh()
</script>

<template>
  <section class="zone" aria-labelledby="tokens-title">
    <div class="zone-head">
      <span class="zone-ref">A1</span>
      <h1 id="tokens-title" class="zone-title"><TitleHint :hint="t('tokens.titleAbout')">{{ t('tokens.title') }}</TitleHint></h1>
      <p class="zone-sub">{{ t('tokens.sub') }}</p>
    </div>

    <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>

    <div v-if="created" class="secret" role="status">
      <h2 class="detail-sub">{{ t('tokens.secretTitle') }}</h2>
      <p>{{ t('tokens.secretText') }}</p>
      <code class="mono" data-testid="token-secret">{{ created.secret }}</code>
      <div class="actions">
        <button class="action" type="button" @click="copy">{{ t(copied ? 'tokens.copied' : 'tokens.copy') }}</button>
        <button class="action primary" type="button" @click="created = undefined">{{ t('tokens.done') }}</button>
      </div>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th class="label">{{ t('tokens.name') }}</th>
            <th class="label">{{ t('tokens.role') }}</th>
            <th class="label">{{ t('tokens.created') }}</th>
            <th class="label">{{ t('tokens.expires') }}</th>
            <th class="label">{{ t('tokens.lastUsed') }}</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="token in tokens" :key="token.id">
            <td class="what">{{ token.name }}</td>
            <td>{{ t(`role.${token.role}`) }}</td>
            <td class="num nowrap">{{ date(token.createdAt) }}</td>
            <td class="num nowrap">{{ date(token.expiresAt) }}</td>
            <td class="num nowrap">{{ token.lastUsedAt ? dateTime(token.lastUsedAt) : t('tokens.never') }}</td>
            <td class="end">
              <button class="action" type="button" @click="revoke(token)">{{ t('tokens.revoke') }}</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-if="loaded && tokens.length === 0" class="list-note">{{ t('tokens.empty') }}</p>
  </section>

  <section class="zone" aria-labelledby="new-token">
    <div class="zone-head">
      <span class="zone-ref">A2</span>
      <h2 id="new-token" class="zone-title">{{ t('tokens.new') }}</h2>
    </div>
    <form class="form" novalidate @submit.prevent="submit">
      <div class="field">
        <label class="label" for="token-name">{{ t('tokens.name') }}</label>
        <input id="token-name" v-model="name" type="text" maxlength="80" autocomplete="off" aria-describedby="token-name-hint" />
        <div id="token-name-hint" class="hint">{{ t('tokens.nameHint') }}</div>
      </div>
      <div class="field-row">
        <div class="field">
          <label class="label" for="token-role">{{ t('tokens.role') }}</label>
          <select id="token-role" v-model="role" aria-describedby="token-role-hint">
            <option v-for="candidate in grantable" :key="candidate" :value="candidate">{{ t(`role.${candidate}`) }}</option>
          </select>
          <div id="token-role-hint" class="hint">{{ t('tokens.roleHint') }}</div>
        </div>
        <div class="field">
          <label class="label" for="token-days">{{ t('tokens.days') }}</label>
          <input id="token-days" v-model.number="days" type="number" min="1" max="365" step="1" aria-describedby="token-days-hint" />
          <div id="token-days-hint" class="hint">{{ t('tokens.daysHint') }}</div>
        </div>
      </div>
      <div class="actions">
        <button class="action primary" type="submit" :disabled="!valid || submitting">{{ t('tokens.create') }}</button>
      </div>
    </form>
  </section>
</template>
