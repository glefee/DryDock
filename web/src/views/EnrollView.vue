<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'

import { ApiError, finishEnrollment, startEnrollment, type Enrollment } from '../api/client'
import StatusMark from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { messageFor, useI18n, type MessageKey } from '../i18n'

const { t, dateTime } = useI18n()
const controller = new AbortController()

// The secret travels in the fragment, which browsers never send; it leaves
// the address bar and the history as soon as it is read.
const token = window.location.hash.slice(1)
if (token) window.history.replaceState(null, '', window.location.pathname)

const enrollment = ref<Enrollment>()
const password = ref('')
const confirmation = ref('')
const code = ref('')
const busy = ref(false)
const done = ref(false)
const failure = ref<MessageKey>()

const qrSource = computed(() =>
  enrollment.value ? `data:image/svg+xml;base64,${btoa(enrollment.value.qr)}` : '',
)
const mismatch = computed(() => confirmation.value !== '' && confirmation.value !== password.value)
const groupedSecret = computed(() => enrollment.value?.secret.match(/.{1,4}/g)?.join(' ') ?? '')

function fail(error: unknown) {
  if (error instanceof DOMException && error.name === 'AbortError') return
  const reason = error instanceof ApiError ? error.code : 'unexpected'
  failure.value = messageFor('enroll', reason) ?? 'enroll.error'
}

async function load() {
  if (!token) {
    failure.value = 'enroll.link_invalid'
    return
  }
  try {
    enrollment.value = await startEnrollment(token, { signal: controller.signal })
  } catch (error) {
    fail(error)
  }
}

async function submit() {
  if (busy.value || mismatch.value) return
  busy.value = true
  failure.value = undefined
  try {
    await finishEnrollment(token, password.value, code.value, { signal: controller.signal })
    password.value = confirmation.value = code.value = ''
    done.value = true
  } catch (error) {
    code.value = ''
    fail(error)
  } finally {
    busy.value = false
  }
}

onBeforeUnmount(() => controller.abort())
void load()
</script>

<template>
  <section class="zone" aria-labelledby="enroll-title">
    <div class="zone-head">
      <span class="zone-ref">A1</span>
      <h1 id="enroll-title" class="zone-title">
        <TitleHint :hint="t('enroll.titleAbout')">{{ t(enrollment?.purpose === 'reset' ? 'enroll.titleReset' : 'enroll.title') }}</TitleHint>
      </h1>
      <p v-if="enrollment" class="zone-sub">
        {{ t('enroll.sub', { name: enrollment.name, username: enrollment.username, when: dateTime(enrollment.expiresAt) }) }}
      </p>
    </div>

    <p v-if="done" class="notice" role="status" data-testid="enroll-done">
      <StatusMark level="good" /> {{ t('enroll.done') }} <a href="/login">{{ t('enroll.signIn') }}</a>
    </p>
    <p v-else-if="failure && !enrollment" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>

    <form v-if="enrollment && !done" class="enroll" @submit.prevent="submit">
      <fieldset class="enroll-step">
        <legend class="label">{{ t('enroll.step1') }}</legend>
        <p class="hint">{{ t(enrollment.directory ? 'enroll.directoryHint' : 'enroll.passwordRules') }}</p>
        <input :value="enrollment.username" autocomplete="username" hidden readonly />
        <label v-if="enrollment.directory" class="field">
          <span>{{ t('enroll.directoryPassword') }}</span>
          <input v-model="password" type="password" autocomplete="current-password" maxlength="1024" required data-testid="enroll-directory-password" />
        </label>
        <label v-else class="field">
          <span>{{ t('enroll.password') }}</span>
          <input v-model="password" type="password" autocomplete="new-password" minlength="14" maxlength="128" required />
        </label>
        <label v-if="!enrollment.directory" class="field">
          <span>{{ t('enroll.confirm') }}</span>
          <input
            v-model="confirmation"
            type="password"
            autocomplete="new-password"
            required
            :aria-invalid="mismatch"
            aria-describedby="enroll-mismatch"
          />
        </label>
        <p v-if="mismatch && !enrollment.directory" id="enroll-mismatch" class="hint">{{ t('enroll.mismatch') }}</p>
      </fieldset>

      <fieldset class="enroll-step">
        <legend class="label">{{ t('enroll.step2') }}</legend>
        <p class="hint">{{ t('enroll.scan') }}</p>
        <div class="enroll-factor">
          <img class="enroll-qr" :src="qrSource" :alt="t('enroll.qrAlt')" width="180" height="180" />
          <div>
            <span class="label">{{ t('enroll.secret') }}</span>
            <code class="enroll-secret" data-testid="enroll-secret">{{ groupedSecret }}</code>
            <p class="hint">{{ t('enroll.secretHint') }}</p>
          </div>
        </div>
        <label class="field">
          <span>{{ t('enroll.code') }}</span>
          <input
            v-model="code"
            class="signin-code"
            inputmode="numeric"
            autocomplete="one-time-code"
            pattern="[0-9]{6}"
            maxlength="6"
            required
          />
        </label>
      </fieldset>

      <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>
      <div class="actions">
        <button class="action primary" type="submit" :disabled="busy || mismatch">{{ t('enroll.submit') }}</button>
      </div>
    </form>
  </section>
</template>
