<script setup lang="ts">
import { computed, onBeforeUnmount, reactive, ref } from 'vue'

import {
  createAlertRule,
  createChannel,
  deleteAlertRule,
  deleteChannel,
  listAlertRules,
  listChannels,
  listGroups,
  listNotifications,
  testChannel,
  type AlertRule,
  type AlertRuleRequest,
  type ChannelList,
  type CreatedChannel,
  type Group,
  type Notification,
} from '../api/client'
import StatusMark, { type StatusLevel } from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { useFailure } from '../failure'
import { useI18n } from '../i18n'
import { useSession } from '../session'

type Level = AlertRuleRequest['level']
type Event = AlertRuleRequest['events'][number]

const LEVELS: Level[] = ['exploited', 'critical', 'high', 'medium', 'low']
const EVENTS: Event[] = ['vulnerability', 'regression', 'digest']
const STATUS: Record<Notification['status'], StatusLevel> = { queued: 'warning', sending: 'warning', sent: 'good', failed: 'critical' }

const { t, locale, dateTime } = useI18n()
const session = useSession()
const { failure, report } = useFailure()
const controller = new AbortController()

const channels = ref<ChannelList>()
const rules = ref<AlertRule[]>([])
const groups = ref<Group[]>([])
const sent = ref<Notification[]>([])
const created = ref<CreatedChannel>()
const tested = ref<string>()
const busy = ref(false)

const channel = reactive({ name: '', kind: 'email' as 'email' | 'webhook', recipients: '', url: '', language: locale.startsWith('fr') ? ('fr' as const) : ('en' as const) })
const rule = reactive({
  name: '',
  channelId: '',
  groupId: '',
  level: 'critical' as Level,
  events: ['vulnerability', 'regression'] as Event[],
  day: 1,
  time: '08:00',
  zone: Intl.DateTimeFormat().resolvedOptions().timeZone,
})
const DAYS = [1, 2, 3, 4, 5, 6, 7] as const
const clock = (minutes: number) => `${String(Math.floor(minutes / 60)).padStart(2, '0')}:${String(minutes % 60).padStart(2, '0')}`
const DELIVERY_ERRORS = ['channel_unavailable', 'mail_not_configured', 'mail_failed', 'webhook_refused', 'webhook_failed', 'internal'] as const
const deliveryError = (code: string) =>
  (DELIVERY_ERRORS as readonly string[]).includes(code) ? t(`alerts.error.${code as (typeof DELIVERY_ERRORS)[number]}`) : code

const addresses = computed(() =>
  channel.recipients
    .split(/[\s,;]+/)
    .map((item) => item.trim())
    .filter((item) => item !== ''),
)
const channelValid = computed(
  () => channel.name.trim() !== '' && (channel.kind === 'email' ? addresses.value.length > 0 : channel.url.trim() !== ''),
)
const ruleValid = computed(
  () => rule.name.trim() !== '' && rule.channelId !== '' && rule.events.length > 0 && (!rule.events.includes('digest') || (/^\d\d:\d\d$/.test(rule.time) && rule.zone.trim() !== '')),
)

async function refresh() {
  try {
    const [list, sentList] = await Promise.all([listAlertRules({ signal: controller.signal }), listNotifications({ signal: controller.signal })])
    rules.value = list
    sent.value = sentList
    if (session.can('admin')) {
      const [channelList, groupList] = await Promise.all([listChannels({ signal: controller.signal }), listGroups({ signal: controller.signal })])
      channels.value = channelList
      groups.value = groupList
      if (rule.channelId === '' && channelList.channels.length > 0) rule.channelId = channelList.channels[0]?.id ?? ''
    }
  } catch (error) {
    report(error)
  }
}

async function act(action: () => Promise<unknown>) {
  if (busy.value) return
  busy.value = true
  failure.value = undefined
  try {
    await action()
    await refresh()
  } catch (error) {
    report(error)
  } finally {
    busy.value = false
  }
}

function addChannel() {
  if (!channelValid.value) return
  void act(async () => {
    created.value = await createChannel(
      channel.kind === 'email'
        ? { name: channel.name.trim(), kind: 'email', language: channel.language, recipients: addresses.value }
        : { name: channel.name.trim(), kind: 'webhook', language: channel.language, url: channel.url.trim() },
      { signal: controller.signal },
    )
    channel.name = ''
    channel.recipients = ''
    channel.url = ''
  })
}

function addRule() {
  if (!ruleValid.value) return
  void act(async () => {
    const [hours, minutes] = rule.time.split(':').map(Number)
    await createAlertRule(
      {
        name: rule.name.trim(),
        channelId: rule.channelId,
        groupId: rule.groupId || undefined,
        level: rule.level,
        events: [...rule.events],
        digest: { day: rule.day, start: (hours ?? 0) * 60 + (minutes ?? 0), timeZone: rule.zone.trim() },
      },
      { signal: controller.signal },
    )
    rule.name = ''
  })
}

function test(id: string, name: string) {
  void act(async () => {
    await testChannel(id, { signal: controller.signal })
    tested.value = name
  })
}

onBeforeUnmount(() => controller.abort())
void refresh()
</script>

<template>
  <div class="machine-head">
    <div class="crumbs"><RouterLink to="/activity">{{ t('nav.activity') }}</RouterLink></div>
  </div>

  <section class="zone" aria-labelledby="alerts-title">
    <div class="zone-head">
      <span class="zone-ref">A2</span>
      <h1 id="alerts-title" class="zone-title"><TitleHint :hint="t('alerts.titleAbout')">{{ t('alerts.title') }}</TitleHint></h1>
      <p class="zone-sub">{{ t('alerts.sub') }}</p>
    </div>
    <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>
    <p v-if="tested" class="notice" role="status"><StatusMark level="good" /> {{ t('alerts.tested', { name: tested }) }}</p>
  </section>

  <section v-if="session.can('admin') && channels" class="zone" aria-labelledby="channels-title">
    <div class="zone-head">
      <span class="zone-ref">B1</span>
      <h2 id="channels-title" class="zone-title">{{ t('alerts.channels') }}</h2>
      <p class="zone-sub">{{ t('alerts.channelsSub') }}</p>
    </div>
    <p v-if="!channels.mailConfigured" class="notice" data-testid="no-mail"><StatusMark level="warning" /> {{ t('alerts.noMail') }}</p>

    <div v-if="created?.secret" class="secret" role="status">
      <h3 class="detail-sub">{{ t('alerts.secretTitle') }}</h3>
      <p>{{ t('alerts.secretText') }}</p>
      <code class="mono" data-testid="channel-secret">{{ created.secret }}</code>
      <div class="actions">
        <button class="action primary" type="button" @click="created = undefined">{{ t('alerts.secretDone') }}</button>
      </div>
    </div>

    <div v-if="channels.channels.length > 0" class="table-wrap">
      <table data-testid="channels">
        <thead>
          <tr>
            <th class="label">{{ t('alerts.name') }}</th>
            <th class="label">{{ t('alerts.kind') }}</th>
            <th class="label">{{ t('alerts.destination') }}</th>
            <th class="label">{{ t('alerts.language') }}</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in channels.channels" :key="item.id">
            <td class="what">{{ item.name }}</td>
            <td>{{ t(`alerts.kind.${item.kind}`) }}</td>
            <td class="mono">{{ item.kind === 'email' ? item.recipients.join(', ') : item.url }}</td>
            <td>{{ item.language.toUpperCase() }}</td>
            <td class="end nowrap">
              <button class="action" type="button" :disabled="busy" @click="test(item.id, item.name)">{{ t('alerts.test') }}</button>
              <button class="action" type="button" :disabled="busy" @click="act(() => deleteChannel(item.id, { signal: controller.signal }))">
                {{ t('alerts.delete') }}
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else class="list-note">{{ t('alerts.noChannel') }}</p>

    <form class="form" novalidate @submit.prevent="addChannel">
      <h3 class="detail-sub">{{ t('alerts.newChannel') }}</h3>
      <div class="field-row">
        <div class="field">
          <label class="label" for="channel-name">{{ t('alerts.name') }}</label>
          <input id="channel-name" v-model="channel.name" type="text" maxlength="80" autocomplete="off" />
        </div>
        <div class="field">
          <label class="label" for="channel-kind">{{ t('alerts.kind') }}</label>
          <select id="channel-kind" v-model="channel.kind">
            <option value="email">{{ t('alerts.kind.email') }}</option>
            <option value="webhook">{{ t('alerts.kind.webhook') }}</option>
          </select>
        </div>
        <div class="field">
          <label class="label" for="channel-language">{{ t('alerts.language') }}</label>
          <select id="channel-language" v-model="channel.language">
            <option value="fr">Français</option>
            <option value="en">English</option>
          </select>
        </div>
      </div>
      <div v-if="channel.kind === 'email'" class="field">
        <label class="label" for="channel-recipients">{{ t('alerts.recipients') }}</label>
        <textarea id="channel-recipients" v-model="channel.recipients" class="mono" rows="2" aria-describedby="channel-recipients-hint"></textarea>
        <div id="channel-recipients-hint" class="hint">{{ t('alerts.recipientsHint') }}</div>
      </div>
      <div v-else class="field">
        <label class="label" for="channel-url">{{ t('alerts.url') }}</label>
        <input id="channel-url" v-model="channel.url" class="mono" type="url" maxlength="500" aria-describedby="channel-url-hint" />
        <div id="channel-url-hint" class="hint">{{ t('alerts.urlHint') }}</div>
      </div>
      <div class="actions">
        <button class="action primary" type="submit" :disabled="!channelValid || busy">{{ t('alerts.addChannel') }}</button>
      </div>
    </form>
  </section>

  <section class="zone" aria-labelledby="rules-title">
    <div class="zone-head">
      <span class="zone-ref">B2</span>
      <h2 id="rules-title" class="zone-title">{{ t('alerts.rules') }}</h2>
      <p class="zone-sub">{{ t('alerts.rulesSub') }}</p>
    </div>
    <div v-if="rules.length > 0" class="table-wrap">
      <table data-testid="rules">
        <thead>
          <tr>
            <th class="label">{{ t('alerts.name') }}</th>
            <th class="label">{{ t('alerts.channel') }}</th>
            <th class="label">{{ t('alerts.scope') }}</th>
            <th class="label">{{ t('alerts.level') }}</th>
            <th class="label">{{ t('alerts.events') }}</th>
            <th v-if="session.can('admin')"></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in rules" :key="item.id">
            <td class="what">{{ item.name }}</td>
            <td>{{ item.channel.name }}</td>
            <td>{{ item.group?.name ?? t('alerts.fleet') }}</td>
            <td>{{ t(`alerts.level.${item.level}`) }}</td>
            <td>
              {{ item.events.map((event) => t(`alerts.event.${event}`)).join(', ') }}
              <small v-if="item.events.includes('digest')" class="detail">
                {{ t('alerts.digestWhen', { day: t(`win.day.${item.digest.day}` as 'win.day.1'), time: clock(item.digest.start), zone: item.digest.timeZone }) }}
              </small>
            </td>
            <td v-if="session.can('admin')" class="end">
              <button class="action" type="button" :disabled="busy" @click="act(() => deleteAlertRule(item.id, { signal: controller.signal }))">
                {{ t('alerts.delete') }}
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else class="list-note">{{ t('alerts.noRule') }}</p>

    <form v-if="session.can('admin') && channels && channels.channels.length > 0" class="form" novalidate @submit.prevent="addRule">
      <h3 class="detail-sub">{{ t('alerts.newRule') }}</h3>
      <div class="field-row">
        <div class="field">
          <label class="label" for="rule-name">{{ t('alerts.name') }}</label>
          <input id="rule-name" v-model="rule.name" type="text" maxlength="80" autocomplete="off" />
        </div>
        <div class="field">
          <label class="label" for="rule-channel">{{ t('alerts.channel') }}</label>
          <select id="rule-channel" v-model="rule.channelId">
            <option v-for="item in channels.channels" :key="item.id" :value="item.id">{{ item.name }}</option>
          </select>
        </div>
        <div class="field">
          <label class="label" for="rule-group">{{ t('alerts.scope') }}</label>
          <select id="rule-group" v-model="rule.groupId">
            <option value="">{{ t('alerts.fleet') }}</option>
            <option v-for="item in groups" :key="item.id" :value="item.id">{{ item.name }}</option>
          </select>
        </div>
        <div class="field">
          <label class="label" for="rule-level">{{ t('alerts.level') }}</label>
          <select id="rule-level" v-model="rule.level" aria-describedby="rule-level-hint">
            <option v-for="level in LEVELS" :key="level" :value="level">{{ t(`alerts.level.${level}`) }}</option>
          </select>
        </div>
      </div>
      <div id="rule-level-hint" class="hint">{{ t('alerts.levelHint') }}</div>
      <fieldset class="field">
        <legend class="label">{{ t('alerts.events') }}</legend>
        <div class="field-row">
          <label v-for="event in EVENTS" :key="event" class="choice">
            <input v-model="rule.events" type="checkbox" :value="event" />
            {{ t(`alerts.event.${event}`) }}
          </label>
        </div>
      </fieldset>
      <div v-if="rule.events.includes('digest')" class="field-row" data-testid="digest-schedule">
        <div class="field">
          <label class="label" for="digest-day">{{ t('alerts.digestDay') }}</label>
          <select id="digest-day" v-model.number="rule.day">
            <option v-for="day in DAYS" :key="day" :value="day">{{ t(`win.dayLong.${day}`) }}</option>
          </select>
        </div>
        <div class="field">
          <label class="label" for="digest-time">{{ t('alerts.digestTime') }}</label>
          <input id="digest-time" v-model="rule.time" type="time" required />
        </div>
        <div class="field">
          <label class="label" for="digest-zone">{{ t('win.zone') }}</label>
          <input id="digest-zone" v-model.trim="rule.zone" class="mono" type="text" maxlength="64" required />
        </div>
      </div>
      <div class="actions">
        <button class="action primary" type="submit" :disabled="!ruleValid || busy">{{ t('alerts.addRule') }}</button>
      </div>
    </form>
  </section>

  <section class="zone" aria-labelledby="sent-title">
    <div class="zone-head">
      <span class="zone-ref">B3</span>
      <h2 id="sent-title" class="zone-title">{{ t('alerts.sent') }}</h2>
      <p class="zone-sub">{{ t('alerts.sentSub') }}</p>
    </div>
    <div class="toolbar">
      <button class="action" type="button" :disabled="busy" @click="act(async () => {})">{{ t('alerts.refresh') }}</button>
    </div>
    <div v-if="sent.length > 0" class="table-wrap">
      <table class="dense" data-testid="notifications">
        <thead>
          <tr>
            <th class="label">{{ t('activity.when') }}</th>
            <th class="label">{{ t('alerts.subject') }}</th>
            <th class="label">{{ t('alerts.channel') }}</th>
            <th class="label">{{ t('alerts.rule') }}</th>
            <th class="label">{{ t('alerts.status') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in sent" :key="item.id">
            <td class="num nowrap">{{ dateTime(item.sentAt ?? item.createdAt) }}</td>
            <td>{{ item.subject }}</td>
            <td>{{ item.channel }}</td>
            <td>{{ item.rule ?? '—' }}</td>
            <td>
              <StatusMark :level="STATUS[item.status]">{{ t(`alerts.status.${item.status}`) }}</StatusMark>
              <small v-if="item.attempts > 1" class="detail">{{ t('alerts.attempts', { count: item.attempts }) }}</small>
              <small v-if="item.error" class="detail">{{ deliveryError(item.error) }}</small>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else class="list-note">{{ t('alerts.noSent') }}</p>
  </section>
</template>
