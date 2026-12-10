<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'
import { useRoute } from 'vue-router'

import { ApiError, getSignInMethods, keySignInOptions, signInCode, signInKey, signInPassword, type SignInMethods } from '../api/client'
import { keysSupported, useKey } from '../webauthn'
import StatusMark from '../components/StatusMark.vue'
import { messageFor, useI18n, type MessageKey } from '../i18n'

const { t } = useI18n()
const route = useRoute()
const controller = new AbortController()

const outcome = computed(() => {
  const value = route.query.login
  return value === 'denied' || value === 'failed' ? value : undefined
})
const fresh = computed(() => route.query.fresh === '1')

// Where to go once signed in: the page asked for, never another site.
const target = computed(() => {
  const asked = route.query.return
  if (typeof asked === 'string' && asked.startsWith('/') && !asked.startsWith('//')) return asked
  return route.path === '/login' || route.query.login ? '/' : route.fullPath
})

const ssoURL = computed(() => {
  const query = new URLSearchParams({ return: target.value })
  if (fresh.value) query.set('fresh', '1')
  return `/auth/oidc?${query}`
})

const methods = ref<SignInMethods>()
const step = ref<'password' | 'code' | 'key'>('password')
const hasKey = ref(false)
const username = ref('')
const password = ref('')
const code = ref('')
const busy = ref(false)
const failure = ref<MessageKey>()

function fail(error: unknown) {
  if (error instanceof DOMException && error.name === 'AbortError') return
  const reason = error instanceof ApiError ? error.code : 'unexpected'
  failure.value = messageFor('login', reason) ?? 'login.error'
  if (reason === 'challenge_expired') step.value = 'password'
}

async function load() {
  try {
    methods.value = await getSignInMethods({ signal: controller.signal })
  } catch (error) {
    fail(error)
  }
}

async function submitPassword() {
  if (busy.value) return
  busy.value = true
  failure.value = undefined
  try {
    const next = await signInPassword(username.value, password.value, { signal: controller.signal })
    password.value = ''
    hasKey.value = next.key && keysSupported()
    step.value = hasKey.value ? 'key' : 'code'
  } catch (error) {
    fail(error)
  } finally {
    busy.value = false
  }
}

async function submitCode() {
  if (busy.value) return
  busy.value = true
  failure.value = undefined
  try {
    const signedIn = await signInCode(code.value, target.value, { signal: controller.signal })
    window.location.assign(signedIn.return)
  } catch (error) {
    code.value = ''
    fail(error)
    busy.value = false
  }
}

async function submitKey() {
  if (busy.value) return
  busy.value = true
  failure.value = undefined
  try {
    const { publicKey } = await keySignInOptions({ signal: controller.signal })
    const signedIn = await signInKey(await useKey(publicKey), target.value, { signal: controller.signal })
    window.location.assign(signedIn.return)
  } catch (error) {
    if (error instanceof DOMException && error.name === 'NotAllowedError') failure.value = 'login.key_cancelled'
    else fail(error)
    busy.value = false
  }
}

function restart() {
  step.value = 'password'
  code.value = ''
  failure.value = undefined
}

onBeforeUnmount(() => controller.abort())
void load()
</script>

<template>
  <div class="signin" role="region" aria-labelledby="signin-title">
    <header>
      <h1 id="signin-title">{{ t(fresh ? 'login.freshTitle' : 'login.title') }}</h1>
      <p v-if="fresh" class="hint">{{ t('login.freshText') }}</p>
    </header>

    <p v-if="outcome" class="notice" role="alert">
      <StatusMark :level="outcome === 'denied' ? 'serious' : 'critical'" />
      {{ t(outcome === 'denied' ? 'login.denied' : 'login.failed') }}
    </p>

    <section v-if="methods?.oidc">
      <a class="action primary" :href="ssoURL" data-testid="signin-sso">{{ t('login.sso') }}</a>
      <span class="hint">{{ t('login.text') }}</span>
    </section>

    <section v-if="methods?.local" data-testid="signin-local">
      <div v-if="methods.oidc" class="signin-or">{{ t(methods.ldap ? 'login.orDirectory' : 'login.or') }}</div>
      <ol class="signin-steps">
        <li :aria-current="step === 'password' ? 'step' : undefined">{{ t('login.step1') }}</li>
        <li :aria-current="step !== 'password' ? 'step' : undefined">{{ t('login.step2') }}</li>
      </ol>
      <form v-if="step === 'password'" class="signin-form" @submit.prevent="submitPassword">
        <label>
          {{ t('login.username') }}
          <input v-model="username" autocomplete="username" autocapitalize="none" spellcheck="false" required />
        </label>
        <label>
          {{ t('login.password') }}
          <input v-model="password" type="password" autocomplete="current-password" required />
        </label>
        <button class="action" type="submit" :disabled="busy">{{ t('login.continue') }}</button>
      </form>
      <form v-else-if="step === 'key'" class="signin-form" data-testid="signin-key" @submit.prevent="submitKey">
        <span>{{ t('login.keyTouch') }}</span>
        <span class="hint">{{ t('login.keyHint', { username }) }}</span>
        <button class="action primary" type="submit" :disabled="busy">{{ t('login.keyUse') }}</button>
        <button class="action" type="button" :disabled="busy" @click="step = 'code'">{{ t('login.keyToCode') }}</button>
        <button class="signin-back" type="button" @click="restart">{{ t('login.back') }}</button>
      </form>
      <form v-else class="signin-form" @submit.prevent="submitCode">
        <label>
          {{ t('login.code') }}
          <input
            v-model="code"
            class="signin-code"
            inputmode="numeric"
            autocomplete="one-time-code"
            pattern="[0-9]{6}"
            maxlength="6"
            required
            autofocus
          />
        </label>
        <button class="action" type="submit" :disabled="busy">{{ t('login.verify') }}</button>
        <button v-if="hasKey" class="action" type="button" :disabled="busy" @click="step = 'key'">{{ t('login.codeToKey') }}</button>
        <button class="signin-back" type="button" @click="restart">{{ t('login.back') }}</button>
      </form>
      <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>
      <p class="hint">{{ t('login.lockHint') }}</p>
    </section>

    <p v-if="methods && !methods.oidc && !methods.local" class="notice" role="alert">
      <StatusMark level="serious" /> {{ t('login.none') }}
    </p>
    <p v-else-if="!methods && failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>
  </div>
</template>
