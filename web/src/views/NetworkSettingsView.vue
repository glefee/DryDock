<script setup lang="ts">
import { onBeforeUnmount } from 'vue'

import StatusMark from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { useI18n } from '../i18n'
import { useInstanceSettings } from '../settingsStore'

const { t, dateTime } = useI18n()
const controller = new AbortController()
const { settings, busy, failure, load, save } = useInstanceSettings(controller.signal)

onBeforeUnmount(() => controller.abort())
void load()
</script>

<template>
  <section class="zone" aria-labelledby="outbound-title">
    <div class="zone-head">
      <span class="zone-ref">B1</span>
      <h1 id="outbound-title" class="zone-title"><TitleHint :hint="t('settings.outboundAbout')">{{ t('settings.outbound') }}</TitleHint></h1>
      <p class="zone-sub">{{ t('settings.outboundSub') }}</p>
    </div>
    <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>
    <template v-if="settings">
      <div class="field">
        <label class="choice">
          <input
            type="checkbox"
            :checked="settings.webhookPrivateNetworks"
            :disabled="busy"
            aria-describedby="private-hint"
            data-testid="webhook-private"
            @change="save({ webhookPrivateNetworks: ($event.target as HTMLInputElement).checked })"
          />
          {{ t('settings.webhookPrivate') }}
        </label>
        <div id="private-hint" class="hint">{{ t('settings.webhookPrivateHint') }}</div>
      </div>
      <p class="verdict small" data-testid="webhook-private-state">
        <StatusMark :level="settings.webhookPrivateNetworks ? 'warning' : 'good'">
          {{ t(settings.webhookPrivateNetworks ? 'settings.privateOn' : 'settings.privateOff') }}
        </StatusMark>
        <template v-if="settings.updatedBy && settings.updatedAt">
          · {{ t('settings.updated', { who: settings.updatedBy, when: dateTime(settings.updatedAt) }) }}
        </template>
      </p>
    </template>
  </section>
</template>
