<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'

import {
  decideAuthChange,
  deleteMail,
  getMail,
  setMail,
  testMail,
  type AuthChange,
  type AuthChangeResult,
  type MailRequest,
  type MailSettings,
  type MailTestResult,
} from '../api/client'
import StatusMark from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { useFailure } from '../failure'
import { useI18n, type MessageKey } from '../i18n'
import { useSession } from '../session'
import { useSettingsMenu } from '../settingsMenu'

type Security = MailRequest['security']
type Stage = MailTestResult['stages'][number]

const refreshMenu = useSettingsMenu()
const { t, dateTime } = useI18n()
const session = useSession()
const { failure, report } = useFailure()
const controller = new AbortController()

const PRESETS: { name: string; host: string; port: number; security: Security }[] = [
  { name: 'Mailjet', host: 'in-v3.mailjet.com', port: 587, security: 'starttls' },
  { name: 'Brevo', host: 'smtp-relay.brevo.com', port: 587, security: 'starttls' },
  { name: 'Amazon SES', host: 'email-smtp.eu-west-1.amazonaws.com', port: 587, security: 'starttls' },
  { name: 'Microsoft 365', host: 'smtp.office365.com', port: 587, security: 'starttls' },
]
const STAGES: Stage[] = ['reach', 'tls', 'auth', 'sender', 'recipient', 'data']
const reauth = `/auth/login?fresh=1&return=${encodeURIComponent('/settings/mail')}`

const view = ref<MailSettings>()
const busy = ref(false)
const applied = ref<MessageKey>()
const form = ref({ host: '', port: 587, security: 'starttls' as Security, username: '', sender: '', notify: '', ca: '' })
// password is undefined while the stored one is kept.
const password = ref<string>()
const recipient = ref(session.state.kind === 'authenticated' ? (session.state.session.email ?? '') : '')
const result = ref<{ outcome: MailTestResult; settings: string; recipient: string }>()

const pending = computed(() => view.value?.changes ?? [])
const locked = computed(() => view.value?.source === 'environment')
const stored = computed(() => view.value?.source === 'console' && !!view.value.passwordSet)

function request(): MailRequest {
  const f = form.value
  return {
    host: f.host.trim(),
    port: Number(f.port),
    security: f.security,
    username: f.username.trim(),
    password: password.value === '' && !stored.value ? undefined : password.value,
    sender: f.sender.trim(),
    notify: f.notify.trim() || undefined,
    ca: f.ca.trim() || undefined,
  }
}

// tested reports whether the last test passed with the settings now in the form.
const tested = computed(() => result.value?.outcome.ok === true && result.value.settings === JSON.stringify(request()))

function fill(settings: MailSettings) {
  form.value = {
    host: settings.host ?? '',
    port: settings.port ?? 587,
    security: settings.security ?? 'starttls',
    username: settings.username ?? '',
    sender: settings.sender ?? '',
    notify: settings.notify ?? '',
    ca: settings.ca ?? '',
  }
  password.value = settings.source === 'console' && settings.passwordSet ? undefined : ''
}

async function load() {
  try {
    view.value = await getMail({ signal: controller.signal })
    fill(view.value)
  } catch (error) {
    report(error)
  }
}

function preset(p: (typeof PRESETS)[number]) {
  form.value = { ...form.value, host: p.host, port: p.port, security: p.security }
}

function security(value: Security) {
  form.value.security = value
  if (value === 'tls' && form.value.port === 587) form.value.port = 465
  if (value === 'starttls' && form.value.port === 465) form.value.port = 587
}

async function test() {
  if (busy.value) return
  busy.value = true
  failure.value = undefined
  applied.value = undefined
  const settings = request()
  try {
    const outcome = await testMail({ settings, recipient: recipient.value.trim() }, { signal: controller.signal })
    result.value = { outcome, settings: JSON.stringify(settings), recipient: recipient.value.trim() }
  } catch (error) {
    result.value = undefined
    report(error)
  } finally {
    busy.value = false
  }
}

async function run(change: () => Promise<AuthChangeResult>) {
  if (busy.value) return
  busy.value = true
  failure.value = undefined
  applied.value = undefined
  try {
    const out = await change()
    applied.value = out.change.outcome === 'pending' ? 'auth.proposed' : 'auth.applied'
    result.value = undefined
    await load()
    refreshMenu()
  } catch (error) {
    report(error)
  } finally {
    busy.value = false
  }
}

function remove() {
  if (window.confirm(t('mail.removeConfirm'))) void run(() => deleteMail({ signal: controller.signal }))
}

function passed(stage: Stage): boolean {
  return result.value?.outcome.stages.includes(stage) ?? false
}

function stageText(stage: Stage, ok: boolean): string {
  const r = result.value
  return t(`mail.stage.${stage}.${ok ? 'ok' : 'failed'}`, {
    server: r ? `${JSON.parse(r.settings).host}:${JSON.parse(r.settings).port}` : '',
    to: r?.recipient ?? '',
  })
}

function rows(c: AuthChange): { key: MessageKey; was: string; now: string; changed: boolean }[] {
  const m = c.mail
  if (!m || !view.value) return []
  const v = view.value
  const server = (host?: string, port?: number) => (host ? `${host}:${port}` : '—')
  const list = [
    { key: 'mail.field.server' as MessageKey, was: server(v.host, v.port), now: server(m.host, m.port) },
    { key: 'mail.field.security' as MessageKey, was: v.security ? t(`mail.security.${v.security}`) : '—', now: t(`mail.security.${m.security}`) },
    { key: 'mail.field.username' as MessageKey, was: v.username || '—', now: m.username || '—' },
    { key: 'mail.field.sender' as MessageKey, was: v.sender || '—', now: m.sender },
    { key: 'mail.field.notify' as MessageKey, was: v.notify || '—', now: m.notify || '—' },
    { key: 'mail.field.ca' as MessageKey, was: t(v.ca ? 'mail.ca.set' : 'mail.ca.none'), now: t(m.caSet ? 'mail.ca.set' : 'mail.ca.none') },
  ].map((row) => ({ ...row, changed: row.was !== row.now }))
  list.splice(3, 0, {
    key: 'mail.field.password',
    was: t(v.passwordSet ? 'mail.password.stored' : 'mail.password.none'),
    now: t(m.passwordChanged ? 'mail.password.replaced' : 'mail.password.kept'),
    changed: m.passwordChanged,
  })
  return list
}

onBeforeUnmount(() => controller.abort())
if (session.can('admin')) void load()
</script>

<template>
  <section class="zone" aria-labelledby="mail-title">
    <div class="zone-head">
      <span class="zone-ref">C1</span>
      <h1 id="mail-title" class="zone-title"><TitleHint :hint="t('mail.titleAbout')">{{ t('mail.title') }}</TitleHint></h1>
    </div>
    <p v-if="!session.can('admin')" class="notice">{{ t('mail.restricted') }}</p>
    <p v-if="failure" class="notice" role="alert" data-testid="mail-failure">
      <StatusMark level="critical" /> {{ t(failure === 'error.recent_login_required' ? 'auth.error.reauth' : failure) }}
      <a v-if="failure === 'error.recent_login_required'" :href="reauth">{{ t('remedy.reauth') }}</a>
    </p>
    <p v-if="applied" class="notice" role="status" data-testid="mail-applied">
      <StatusMark :level="applied === 'auth.proposed' ? 'warning' : 'good'" /> {{ t(applied) }}
    </p>

    <template v-if="view">
      <div v-for="c in pending" :key="c.id" class="auth-pending" role="region" :aria-label="t(c.action === 'mail.remove' ? 'auth.change.mailRemove' : 'auth.change.mail')" data-testid="mail-pending">
        <h3>
          <StatusMark level="warning" />
          {{ t('auth.pending.title', { change: t(c.action === 'mail.remove' ? 'auth.change.mailRemove' : 'auth.change.mail') }) }}
        </h3>
        <p class="hint">{{ t('mail.pending.by', { who: c.proposer, when: dateTime(c.proposedAt), expires: dateTime(c.expiresAt) }) }}</p>
        <div v-if="c.mail" class="mail-diff" role="table" :aria-label="t('mail.pending.diff')">
          <div role="row" class="head">
            <span role="columnheader">{{ t('mail.pending.setting') }}</span>
            <span role="columnheader">{{ t('mail.pending.current') }}</span>
            <span role="columnheader">{{ t('mail.pending.proposed') }}</span>
          </div>
          <div v-for="row in rows(c)" :key="row.key" role="row" :class="{ changed: row.changed }">
            <span role="rowheader">{{ t(row.key) }}</span>
            <span role="cell" class="was">{{ row.was }}</span>
            <span role="cell" class="now">{{ row.now }}</span>
          </div>
        </div>
        <div class="actions">
          <button v-if="!c.mine" class="action primary" type="button" :disabled="busy" @click="run(() => decideAuthChange(c.id, true))">
            {{ t('auth.pending.approve') }}
          </button>
          <button class="action" type="button" :disabled="busy" @click="run(() => decideAuthChange(c.id, false))">
            {{ t(c.mine ? 'auth.pending.withdraw' : 'auth.pending.reject') }}
          </button>
          <span v-if="c.mine" class="hint">{{ t('auth.pending.mine') }}</span>
        </div>
      </div>

      <div class="auth-summary">
        <div>
          <span class="label"><TitleHint :hint="t('mail.summary.sourceAbout')">{{ t('mail.summary.source') }}</TitleHint></span>
          <strong data-testid="mail-source">
            <StatusMark :level="view.source === 'none' ? 'warning' : 'good'">{{ t(`mail.source.${view.source}`) }}</StatusMark>
          </strong>
          <span v-if="view.source === 'console' && view.updatedBy && view.updatedAt" class="hint">
            {{ t('mail.summary.updated', { who: view.updatedBy, when: dateTime(view.updatedAt) }) }}
          </span>
          <span v-else-if="view.source === 'environment'" class="hint"><code>DRYDOCK_SMTP_*</code></span>
          <span v-else class="hint">{{ t('mail.summary.noneHint') }}</span>
        </div>
        <div>
          <span class="label"><TitleHint :hint="t('mail.summary.serverAbout')">{{ t('mail.summary.server') }}</TitleHint></span>
          <strong><code>{{ view.host ? `${view.host}:${view.port}` : '—' }}</code></strong>
          <span v-if="view.sender" class="hint">{{ t('mail.summary.from', { sender: view.sender }) }}</span>
        </div>
        <div>
          <span class="label"><TitleHint :hint="t('mail.summary.notifyAbout')">{{ t('mail.summary.notify') }}</TitleHint></span>
          <strong v-if="view.notify"><code>{{ view.notify }}</code></strong>
          <strong v-else><StatusMark level="warning">{{ t('mail.summary.notifyNone') }}</StatusMark></strong>
          <span class="hint">{{ t('mail.summary.notifyHint') }}</span>
        </div>
      </div>

      <p v-if="locked" class="auth-lock" data-testid="mail-locked">{{ t('mail.locked') }}</p>

      <div v-else class="mail-editor">
        <form class="mail-form" aria-labelledby="mail-title" @submit.prevent="test">
          <fieldset>
            <legend class="label">{{ t('mail.group.service') }}</legend>
            <div class="field">
              <span class="label"><TitleHint :hint="t('mail.presetAbout')">{{ t('mail.preset') }}</TitleHint></span>
              <span class="actions">
                <button v-for="p in PRESETS" :key="p.name" class="action" type="button" @click="preset(p)">{{ p.name }}</button>
              </span>
            </div>
            <div class="mail-row">
              <label class="field">
                <span class="label">{{ t('mail.field.host') }}</span>
                <input v-model="form.host" data-testid="mail-host" required maxlength="253" autocapitalize="none" spellcheck="false" autocomplete="off" />
              </label>
              <label class="field mail-port">
                <span class="label">{{ t('mail.field.port') }}</span>
                <input v-model.number="form.port" data-testid="mail-port" type="number" min="1" max="65535" required />
              </label>
            </div>
            <label class="field">
              <span class="label"><TitleHint :hint="t('mail.field.securityAbout')">{{ t('mail.field.security') }}</TitleHint></span>
              <select :value="form.security" @change="security(($event.target as HTMLSelectElement).value as Security)">
                <option value="starttls">{{ t('mail.security.starttls') }}</option>
                <option value="tls">{{ t('mail.security.tls') }}</option>
              </select>
            </label>
            <label class="field">
              <span class="label"><TitleHint :hint="t('mail.field.caAbout')">{{ t('mail.field.ca') }}</TitleHint></span>
              <textarea v-model="form.ca" rows="3" spellcheck="false" :placeholder="t('mail.field.caPlaceholder')"></textarea>
            </label>
          </fieldset>

          <fieldset>
            <legend class="label">{{ t('mail.group.account') }}</legend>
            <label class="field">
              <span class="label">{{ t('mail.field.username') }}</span>
              <input v-model="form.username" maxlength="256" autocapitalize="none" spellcheck="false" autocomplete="off" />
            </label>
            <div v-if="password === undefined" class="field">
              <span class="label"><TitleHint :hint="t('mail.field.passwordAbout')">{{ t('mail.field.password') }}</TitleHint></span>
              <span class="mail-secret">
                <span data-testid="mail-password-stored">{{ t('mail.password.storedLong') }}</span>
                <button class="action" type="button" @click="password = ''">{{ t('mail.password.replace') }}</button>
              </span>
            </div>
            <label v-else class="field">
              <span class="label"><TitleHint :hint="t('mail.field.passwordAbout')">{{ t('mail.field.password') }}</TitleHint></span>
              <input v-model="password" type="password" maxlength="1024" autocomplete="new-password" />
              <button v-if="stored" class="action" type="button" @click="password = undefined">{{ t('mail.password.keep') }}</button>
            </label>
          </fieldset>

          <fieldset>
            <legend class="label">{{ t('mail.group.addresses') }}</legend>
            <label class="field">
              <span class="label"><TitleHint :hint="t('mail.field.senderAbout')">{{ t('mail.field.sender') }}</TitleHint></span>
              <input v-model="form.sender" data-testid="mail-sender" required maxlength="320" autocomplete="off" />
            </label>
            <label class="field">
              <span class="label"><TitleHint :hint="t('mail.field.notifyAbout')">{{ t('mail.field.notify') }}</TitleHint></span>
              <input v-model="form.notify" data-testid="mail-notify" type="email" maxlength="320" autocomplete="off" />
            </label>
          </fieldset>
        </form>

        <aside class="auth-panel" aria-labelledby="test-title">
          <h3 id="test-title"><TitleHint :hint="t('mail.test.titleAbout')">{{ t('mail.test.title') }}</TitleHint></h3>
          <label class="field">
            <span class="label">{{ t('mail.test.recipient') }}</span>
            <input v-model="recipient" type="email" required maxlength="320" autocomplete="email" />
          </label>
          <div class="actions">
            <button class="action" type="button" :disabled="busy || !recipient || !form.host || !form.sender" data-testid="mail-test" @click="test">
              {{ t('mail.test.send') }}
            </button>
          </div>
          <ul v-if="result" class="auth-checks" :aria-label="t('mail.test.result')" data-testid="mail-result">
            <template v-for="stage in STAGES" :key="stage">
              <li v-if="passed(stage)"><StatusMark level="good">{{ stageText(stage, true) }}</StatusMark></li>
              <li v-else-if="result.outcome.failed === stage">
                <StatusMark level="critical">
                  <span>{{ stageText(stage, false) }}<small class="hint">{{ t(`mail.stage.${stage}.advice`) }}</small></span>
                </StatusMark>
              </li>
            </template>
          </ul>
          <p v-if="result && result.outcome.ok && !tested" class="auth-note warn">{{ t('mail.test.stale') }}</p>
          <div class="actions">
            <button class="action primary" type="button" :disabled="busy || !tested" data-testid="mail-save" @click="run(() => setMail(request(), { signal: controller.signal }))">
              {{ t('mail.save') }}
            </button>
            <button v-if="view.source === 'console'" class="action danger" type="button" :disabled="busy" @click="remove">{{ t('mail.remove') }}</button>
          </div>
          <p class="auth-note warn">{{ t('mail.note.fourEyes') }}</p>
          <p class="auth-note">{{ t('mail.note.secret') }}</p>
        </aside>
      </div>
    </template>
  </section>
</template>
