<script setup lang="ts">
import { useI18n } from '../i18n'

const { t } = useI18n()
</script>

<template>
  <section class="zone" aria-labelledby="notfound">
    <div class="label">{{ t('notfound.eyebrow') }}</div>
    <p id="notfound" class="verdict">{{ t('notfound.text') }}</p>
    <RouterLink to="/">{{ t('notfound.back') }}</RouterLink>
  </section>
</template>
