<script setup lang="ts">
import StatusMark from '../components/StatusMark.vue'
import { messageFor, useI18n } from '../i18n'
import { useSession } from '../session'

defineProps<{ code: string }>()

const { t } = useI18n()
const session = useSession()
</script>

<template>
  <section class="zone" aria-labelledby="unavailable">
    <div class="label">{{ t('unavailable.eyebrow') }}</div>
    <p id="unavailable" class="verdict"><StatusMark level="critical" /> <strong>{{ t('home.down') }}</strong></p>
    <p data-testid="reason">{{ t(messageFor('error', code) ?? 'error.unexpected') }}</p>
    <button class="action" type="button" @click="session.refresh()">{{ t('home.retry') }}</button>
  </section>
</template>
