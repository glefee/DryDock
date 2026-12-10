<script setup lang="ts">
import { computed, onBeforeUnmount, reactive, ref, watch } from 'vue'

import { getGroupWindows, setGroupWindows, type Group, type MaintenanceWindow } from '../api/client'
import { useFailure } from '../failure'
import { useI18n } from '../i18n'
import { useSession } from '../session'
import StatusMark from './StatusMark.vue'

const props = defineProps<{ groups: Group[]; zone: string }>()

const { t } = useI18n()
const session = useSession()
const { failure, report } = useFailure()
const controller = new AbortController()

const DAYS = [1, 2, 3, 4, 5, 6, 7] as const
const groupId = ref('')
const windows = ref<MaintenanceWindow[]>()
const busy = ref(false)
const draft = reactive({ days: [] as number[], start: '22:00', hours: 2, zone: Intl.DateTimeFormat().resolvedOptions().timeZone })

const group = computed(() => props.groups.find((item) => item.id === groupId.value))
const clock = (minutes: number) => `${String(Math.floor(minutes / 60)).padStart(2, '0')}:${String(minutes % 60).padStart(2, '0')}`

async function load() {
  windows.value = undefined
  if (groupId.value === '') return
  try {
    windows.value = await getGroupWindows(groupId.value, { signal: controller.signal })
  } catch (error) {
    report(error)
  }
}

async function save(next: MaintenanceWindow[]) {
  if (busy.value || groupId.value === '') return
  busy.value = true
  failure.value = undefined
  try {
    windows.value = await setGroupWindows(groupId.value, next.map(({ days, start, duration, timeZone }) => ({ days, start, duration, timeZone })), {
      signal: controller.signal,
    })
    draft.days = []
  } catch (error) {
    report(error)
  } finally {
    busy.value = false
  }
}

function add() {
  const [hours, minutes] = draft.start.split(':').map(Number)
  const added: MaintenanceWindow = {
    days: [...draft.days].sort(),
    start: (hours ?? 0) * 60 + (minutes ?? 0),
    duration: Math.round(draft.hours * 60),
    timeZone: draft.zone,
  }
  void save([...(windows.value ?? []), added])
}

watch(groupId, load)
watch(
  () => props.groups,
  (list) => {
    if (groupId.value === '' && list.length > 0) groupId.value = list[0]?.id ?? ''
  },
  { immediate: true },
)
onBeforeUnmount(() => controller.abort())
</script>

<template>
  <section class="zone" aria-labelledby="windows-title">
    <div class="zone-head">
      <span class="zone-ref">{{ zone }}</span>
      <h2 id="windows-title" class="zone-title">{{ t('win.title') }}</h2>
      <p class="zone-sub">{{ t('win.sub') }}</p>
    </div>
    <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>

    <div class="toolbar">
      <div class="field inline">
        <label class="label" for="windows-group">{{ t('win.group') }}</label>
        <select id="windows-group" v-model="groupId">
          <option v-for="item in groups" :key="item.id" :value="item.id">{{ item.name }}</option>
        </select>
      </div>
    </div>

    <template v-if="group && windows">
      <ul v-if="windows.length > 0" class="plain" data-testid="windows">
        <li v-for="(window, index) in windows" :key="index">
          <StatusMark :level="window.open ? 'good' : 'warning'">{{ t(window.open ? 'win.open' : 'win.closed') }}</StatusMark>
          {{
            t('win.summary', {
              days: window.days.map((day) => t(`win.day.${day}` as 'win.day.1')).join(', '),
              start: clock(window.start),
              hours: window.duration / 60,
              zone: window.timeZone,
            })
          }}
          <button v-if="session.can('admin')" class="action" type="button" :disabled="busy" @click="save(windows.filter((_, other) => other !== index))">
            {{ t('win.remove') }}
          </button>
        </li>
      </ul>
      <p v-else class="list-note">{{ t('win.none') }}</p>

      <form v-if="session.can('admin')" class="form" @submit.prevent="add">
        <fieldset class="field">
          <legend class="label">{{ t('win.days') }}</legend>
          <div class="days">
            <label v-for="day in DAYS" :key="day" class="day">
              <input v-model="draft.days" type="checkbox" :value="day" />
              {{ t(`win.day.${day}`) }}
            </label>
          </div>
        </fieldset>
        <div class="field-row">
          <div class="field">
            <label class="label" for="window-start">{{ t('win.start') }}</label>
            <input id="window-start" v-model="draft.start" type="time" required />
          </div>
          <div class="field narrow">
            <label class="label" for="window-hours">{{ t('win.duration') }}</label>
            <input id="window-hours" v-model.number="draft.hours" type="number" min="0.25" max="24" step="0.25" required />
          </div>
          <div class="field">
            <label class="label" for="window-zone">{{ t('win.zone') }}</label>
            <input id="window-zone" v-model.trim="draft.zone" class="mono" type="text" maxlength="64" required />
          </div>
        </div>
        <div class="actions spaced">
          <button class="action" type="submit" :disabled="busy || draft.days.length === 0">{{ t('win.add') }}</button>
        </div>
      </form>
    </template>
  </section>
</template>
