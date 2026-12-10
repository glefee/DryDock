<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'

import {
  decideAuthChange,
  deleteLDAP,
  getLDAP,
  setLDAP,
  testLDAP,
  type AuthChange,
  type AuthChangeResult,
  type LDAPRequest,
  type LDAPSettings,
  type LDAPTestResult,
} from '../api/client'
import StatusMark from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { useFailure } from '../failure'
import { useI18n, type MessageKey } from '../i18n'
import { useSession } from '../session'
import { useSettingsMenu } from '../settingsMenu'

type GroupMode = LDAPRequest['groupMode']
type Stage = LDAPTestResult['stages'][number]

const refreshMenu = useSettingsMenu()
const { t, dateTime } = useI18n()
const session = useSession()
const { failure, report } = useFailure()
const controller = new AbortController()

const ATTRIBUTES = ['uid', 'sAMAccountName', 'userPrincipalName', 'mail']
const STAGES: Stage[] = ['reach', 'tls', 'bind', 'search', 'password', 'groups']
const reauth = `/auth/login?fresh=1&return=${encodeURIComponent('/settings/authentication/ldap')}`

const view = ref<LDAPSettings>()
const busy = ref(false)
const applied = ref<MessageKey>()
const form = ref({
  urls: '',
  ca: '',
  bindDN: '',
  userBase: '',
  userAttr: 'uid',
  userFilter: '(objectClass=person)',
  groupMode: 'memberof' as GroupMode,
  groupBase: '',
  adminGroup: '',
  operatorGroup: '',
  viewerGroup: '',
})
// password is undefined while the stored one is kept.
const password = ref<string>()
const probe = ref({ username: '', password: '' })
const result = ref<{ outcome: LDAPTestResult; settings: string }>()

const pending = computed(() => view.value?.changes ?? [])
const stored = computed(() => view.value?.source === 'console' && !!view.value.passwordSet)

function request(): LDAPRequest {
  const f = form.value
  const optional = (s: string) => s.trim() || undefined
  return {
    urls: f.urls.split(/\s+/).filter(Boolean),
    ca: optional(f.ca),
    bindDN: f.bindDN.trim(),
    password: password.value,
    userBase: f.userBase.trim(),
    userAttr: f.userAttr.trim(),
    userFilter: optional(f.userFilter),
    groupMode: f.groupMode,
    groupBase: f.groupMode === 'member' ? optional(f.groupBase) : undefined,
    adminGroup: optional(f.adminGroup),
    operatorGroup: optional(f.operatorGroup),
    viewerGroup: optional(f.viewerGroup),
  }
}

// tested reports whether the last test passed with the settings now in the form.
const tested = computed(() => result.value?.outcome.ok === true && result.value.settings === JSON.stringify(request()))

function fill(settings: LDAPSettings) {
  if (settings.source === 'console') {
    form.value = {
      urls: (settings.urls ?? []).join(' '),
      ca: settings.ca ?? '',
      bindDN: settings.bindDN ?? '',
      userBase: settings.userBase ?? '',
      userAttr: settings.userAttr ?? 'uid',
      userFilter: settings.userFilter ?? '',
      groupMode: settings.groupMode ?? 'memberof',
      groupBase: settings.groupBase ?? '',
      adminGroup: settings.adminGroup ?? '',
      operatorGroup: settings.operatorGroup ?? '',
      viewerGroup: settings.viewerGroup ?? '',
    }
  }
  password.value = stored.value ? undefined : ''
}

async function load() {
  try {
    view.value = await getLDAP({ signal: controller.signal })
    fill(view.value)
  } catch (error) {
    report(error)
  }
}

async function test() {
  if (busy.value) return
  busy.value = true
  failure.value = undefined
  applied.value = undefined
  const settings = request()
  try {
    const outcome = await testLDAP({ settings, username: probe.value.username.trim(), password: probe.value.password }, { signal: controller.signal })
    result.value = { outcome, settings: JSON.stringify(settings) }
  } catch (error) {
    result.value = undefined
    report(error)
  } finally {
    probe.value.password = ''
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
  if (window.confirm(t('ldap.removeConfirm'))) void run(() => deleteLDAP({ signal: controller.signal }))
}

function passed(stage: Stage): boolean {
  return result.value?.outcome.stages.includes(stage) ?? false
}

function stageText(stage: Stage, ok: boolean): string {
  const person = result.value?.outcome.person
  const role = person?.role ? t(`role.${person.role}`) : ''
  return t(`ldap.stage.${stage}.${ok ? 'ok' : 'failed'}`, { dn: person?.dn ?? '', role })
}

function groupName(dn: string): string {
  return dn.split(',')[0]?.replace(/^cn=/i, '') ?? dn
}

function rows(c: AuthChange): { key: MessageKey; was: string; now: string; changed: boolean }[] {
  const l = c.ldap
  if (!l || !view.value) return []
  const v = view.value
  const dash = (s?: string) => s || '—'
  const list = [
    { key: 'ldap.field.urls' as MessageKey, was: dash(v.urls?.join(' ')), now: l.urls.join(' ') },
    { key: 'ldap.field.ca' as MessageKey, was: t(v.ca ? 'mail.ca.set' : 'mail.ca.none'), now: t(l.caSet ? 'mail.ca.set' : 'mail.ca.none') },
    { key: 'ldap.field.bindDN' as MessageKey, was: dash(v.bindDN), now: l.bindDN },
    { key: 'ldap.field.userBase' as MessageKey, was: dash(v.userBase), now: l.userBase },
    { key: 'ldap.field.userAttr' as MessageKey, was: dash(v.userAttr), now: l.userAttr },
    { key: 'ldap.field.userFilter' as MessageKey, was: dash(v.userFilter), now: dash(l.userFilter) },
    { key: 'ldap.field.adminGroup' as MessageKey, was: dash(v.adminGroup), now: dash(l.adminGroup) },
    { key: 'ldap.field.operatorGroup' as MessageKey, was: dash(v.operatorGroup), now: dash(l.operatorGroup) },
    { key: 'ldap.field.viewerGroup' as MessageKey, was: dash(v.viewerGroup), now: dash(l.viewerGroup) },
  ].map((row) => ({ ...row, changed: row.was !== row.now }))
  list.splice(3, 0, {
    key: 'ldap.field.password',
    was: t(v.passwordSet ? 'mail.password.stored' : 'mail.password.none'),
    now: t(l.passwordChanged ? 'mail.password.replaced' : 'mail.password.kept'),
    changed: l.passwordChanged,
  })
  return list
}

function changeName(c: AuthChange): string {
  return t(c.action === 'ldap.remove' ? 'auth.change.ldapRemove' : 'auth.change.ldap')
}

onBeforeUnmount(() => controller.abort())
if (session.can('admin')) void load()
</script>

<template>
  <section class="zone" aria-labelledby="ldap-title">
    <div class="zone-head">
      <span class="zone-ref">C1</span>
      <h1 id="ldap-title" class="zone-title"><TitleHint :hint="t('ldap.titleAbout')">{{ t('ldap.title') }}</TitleHint></h1>
    </div>
    <p v-if="!session.can('admin')" class="notice">{{ t('mail.restricted') }}</p>
    <p v-if="failure" class="notice" role="alert" data-testid="ldap-failure">
      <StatusMark level="critical" /> {{ t(failure === 'error.recent_login_required' ? 'auth.error.reauth' : failure) }}
      <a v-if="failure === 'error.recent_login_required'" :href="reauth">{{ t('remedy.reauth') }}</a>
    </p>
    <p v-if="applied" class="notice" role="status" data-testid="ldap-applied">
      <StatusMark :level="applied === 'auth.proposed' ? 'warning' : 'good'" /> {{ t(applied) }}
    </p>

    <template v-if="view">
      <div v-for="c in pending" :key="c.id" class="auth-pending" role="region" :aria-label="changeName(c)" data-testid="ldap-pending">
        <h3><StatusMark level="warning" /> {{ t('auth.pending.title', { change: changeName(c) }) }}</h3>
        <p class="hint">{{ t('ldap.pending.by', { who: c.proposer, when: dateTime(c.proposedAt), expires: dateTime(c.expiresAt) }) }}</p>
        <div v-if="c.ldap" class="mail-diff" role="table" :aria-label="t('mail.pending.diff')">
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
          <span class="label">{{ t('ldap.summary.state') }}</span>
          <strong data-testid="ldap-state">
            <StatusMark :level="view.source === 'console' ? 'good' : 'warning'">{{ t(view.source === 'console' ? 'ldap.on' : 'ldap.off') }}</StatusMark>
          </strong>
          <span v-if="view.updatedBy && view.updatedAt" class="hint">{{ t('mail.summary.updated', { who: view.updatedBy, when: dateTime(view.updatedAt) }) }}</span>
        </div>
        <div>
          <span class="label"><TitleHint :hint="t('ldap.summary.serverAbout')">{{ t('ldap.summary.server') }}</TitleHint></span>
          <strong><code>{{ view.urls?.[0] ?? '—' }}</code></strong>
          <span v-if="(view.urls?.length ?? 0) > 1" class="hint">{{ t('ldap.summary.more', { count: (view.urls?.length ?? 1) - 1 }) }}</span>
        </div>
        <div>
          <span class="label"><TitleHint :hint="t('ldap.summary.factorAbout')">{{ t('ldap.summary.factor') }}</TitleHint></span>
          <strong>{{ t('ldap.summary.factorValue') }}</strong>
          <span class="hint">{{ t('ldap.summary.factorHint') }}</span>
        </div>
      </div>

      <div class="mail-editor">
        <form class="mail-form" aria-labelledby="ldap-title" @submit.prevent="test">
          <fieldset>
            <legend class="label">{{ t('ldap.group.server') }}</legend>
            <label class="field">
              <span class="label"><TitleHint :hint="t('ldap.field.urlsAbout')">{{ t('ldap.field.urls') }}</TitleHint></span>
              <input v-model="form.urls" data-testid="ldap-urls" required spellcheck="false" autocomplete="off" placeholder="ldaps://annuaire.exemple.fr:636" />
              <span class="hint">{{ t('ldap.field.urlsHint') }}</span>
            </label>
            <label class="field">
              <span class="label"><TitleHint :hint="t('mail.field.caAbout')">{{ t('mail.field.ca') }}</TitleHint></span>
              <textarea v-model="form.ca" data-testid="ldap-ca" rows="3" spellcheck="false" :placeholder="t('mail.field.caPlaceholder')"></textarea>
            </label>
          </fieldset>

          <fieldset>
            <legend class="label">{{ t('ldap.group.service') }}</legend>
            <label class="field">
              <span class="label"><TitleHint :hint="t('ldap.field.bindDNAbout')">{{ t('ldap.field.bindDN') }}</TitleHint></span>
              <input v-model="form.bindDN" data-testid="ldap-bind-dn" required spellcheck="false" autocomplete="off" />
            </label>
            <div v-if="password === undefined" class="field">
              <span class="label"><TitleHint :hint="t('mail.field.passwordAbout')">{{ t('ldap.field.password') }}</TitleHint></span>
              <span class="mail-secret">
                <span data-testid="ldap-password-stored">{{ t('mail.password.storedLong') }}</span>
                <button class="action" type="button" @click="password = ''">{{ t('mail.password.replace') }}</button>
              </span>
            </div>
            <label v-else class="field">
              <span class="label"><TitleHint :hint="t('mail.field.passwordAbout')">{{ t('ldap.field.password') }}</TitleHint></span>
              <input v-model="password" data-testid="ldap-bind-password" type="password" maxlength="1024" autocomplete="new-password" />
              <button v-if="stored" class="action" type="button" @click="password = undefined">{{ t('mail.password.keep') }}</button>
            </label>
          </fieldset>

          <fieldset>
            <legend class="label">{{ t('ldap.group.people') }}</legend>
            <label class="field">
              <span class="label"><TitleHint :hint="t('ldap.field.userBaseAbout')">{{ t('ldap.field.userBase') }}</TitleHint></span>
              <input v-model="form.userBase" data-testid="ldap-user-base" required spellcheck="false" autocomplete="off" />
            </label>
            <div class="mail-row">
              <label class="field">
                <span class="label"><TitleHint :hint="t('ldap.field.userFilterAbout')">{{ t('ldap.field.userFilter') }}</TitleHint></span>
                <input v-model="form.userFilter" data-testid="ldap-user-filter" spellcheck="false" autocomplete="off" />
              </label>
              <label class="field">
                <span class="label"><TitleHint :hint="t('ldap.field.userAttrAbout')">{{ t('ldap.field.userAttr') }}</TitleHint></span>
                <select v-model="form.userAttr">
                  <option v-for="a in ATTRIBUTES" :key="a" :value="a">{{ a }}</option>
                </select>
              </label>
            </div>
            <label class="field">
              <span class="label"><TitleHint :hint="t('ldap.field.groupModeAbout')">{{ t('ldap.field.groupMode') }}</TitleHint></span>
              <select v-model="form.groupMode">
                <option value="memberof">{{ t('ldap.groupMode.memberof') }}</option>
                <option value="member">{{ t('ldap.groupMode.member') }}</option>
              </select>
            </label>
            <label v-if="form.groupMode === 'member'" class="field">
              <span class="label">{{ t('ldap.field.groupBase') }}</span>
              <input v-model="form.groupBase" required spellcheck="false" autocomplete="off" />
            </label>
          </fieldset>

          <fieldset>
            <legend class="label"><TitleHint :hint="t('ldap.group.rolesAbout')">{{ t('ldap.group.roles') }}</TitleHint></legend>
            <label class="field">
              <span class="label">{{ t('role.admin') }}</span>
              <input v-model="form.adminGroup" data-testid="ldap-admin-group" spellcheck="false" autocomplete="off" />
            </label>
            <label class="field">
              <span class="label">{{ t('role.operator') }}</span>
              <input v-model="form.operatorGroup" data-testid="ldap-operator-group" spellcheck="false" autocomplete="off" />
            </label>
            <label class="field">
              <span class="label">{{ t('role.viewer') }}</span>
              <input v-model="form.viewerGroup" data-testid="ldap-viewer-group" spellcheck="false" autocomplete="off" />
            </label>
          </fieldset>
        </form>

        <aside class="auth-panel" aria-labelledby="ldap-test-title">
          <h3 id="ldap-test-title"><TitleHint :hint="t('ldap.test.titleAbout')">{{ t('ldap.test.title') }}</TitleHint></h3>
          <form class="auth-panel-form" @submit.prevent="test">
            <label class="field">
              <span class="label">{{ t('ldap.test.username') }}</span>
              <input v-model="probe.username" data-testid="ldap-test-username" required autocapitalize="none" spellcheck="false" autocomplete="off" />
            </label>
            <label class="field">
              <span class="label">{{ t('ldap.test.password') }}</span>
              <input v-model="probe.password" data-testid="ldap-test-password" type="password" required autocomplete="off" />
            </label>
            <div class="actions">
              <button class="action" type="submit" :disabled="busy" data-testid="ldap-test">{{ t('ldap.test.run') }}</button>
            </div>
          </form>
          <ul v-if="result" class="auth-checks" :aria-label="t('mail.test.result')" data-testid="ldap-result">
            <template v-for="stage in STAGES" :key="stage">
              <li v-if="passed(stage)"><StatusMark level="good">{{ stageText(stage, true) }}</StatusMark></li>
              <li v-else-if="result.outcome.failed === stage">
                <StatusMark level="critical">
                  <span>{{ stageText(stage, false) }}<small class="hint">{{ t(`ldap.stage.${stage}.advice`) }}</small></span>
                </StatusMark>
              </li>
            </template>
            <li v-if="result.outcome.person && result.outcome.person.groups.length">
              <StatusMark :level="result.outcome.person.role ? 'good' : 'critical'">
                <span>
                  {{ t('ldap.test.groups', { groups: result.outcome.person.groups.map(groupName).join(', ') }) }}
                </span>
              </StatusMark>
            </li>
          </ul>
          <p v-if="result && result.outcome.ok && !tested" class="auth-note warn">{{ t('mail.test.stale') }}</p>
          <p class="auth-note">{{ t('ldap.note.noPassword') }}</p>
          <div class="actions">
            <button class="action primary" type="button" :disabled="busy || !tested" data-testid="ldap-save" @click="run(() => setLDAP(request(), { signal: controller.signal }))">
              {{ t(view.source === 'console' ? 'ldap.save' : 'ldap.enable') }}
            </button>
            <button v-if="view.source === 'console'" class="action danger" type="button" :disabled="busy" @click="remove">{{ t('ldap.remove') }}</button>
          </div>
          <p class="auth-note warn">{{ t('mail.note.fourEyes') }}</p>
          <p class="auth-note">{{ t('ldap.note.sessions') }}</p>
        </aside>
      </div>
    </template>
  </section>
</template>
