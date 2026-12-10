<script setup lang="ts">
import { onBeforeUnmount, ref } from 'vue'
import { useRouter } from 'vue-router'

import { createGroup, createGroupRemediations, createGroupUpdates, deleteGroup, listBaselines, listGroups, setGroupBaseline, type Baseline, type Group } from '../api/client'
import GroupWindows from '../components/GroupWindows.vue'
import PeriodPicker from '../components/PeriodPicker.vue'
import ProfilePicker, { fromChoice, toChoice } from '../components/ProfilePicker.vue'
import StatusMark from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { useFailure } from '../failure'
import { useI18n } from '../i18n'
import { useSession } from '../session'

const { t, number } = useI18n()
const session = useSession()
const { failure, report } = useFailure()
const controller = new AbortController()
const router = useRouter()

const groups = ref<Group[]>([])
const baselines = ref<Baseline[]>([])
const loaded = ref(false)
const name = ref('')
const description = ref('')
const busy = ref(false)

async function refresh() {
  try {
    ;[groups.value, baselines.value] = await Promise.all([listGroups({ signal: controller.signal }), listBaselines({ signal: controller.signal })])
    loaded.value = true
  } catch (error) {
    report(error)
  }
}

async function run(action: () => Promise<unknown>) {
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

function assign(group: Group, choice: string, hours: number) {
  const chosen = fromChoice(choice)
  const request = chosen.baselineId && hours > 0 ? { ...chosen, everyHours: hours } : chosen
  return run(() => setGroupBaseline(group.id, request, { signal: controller.signal }))
}

const remediate = (group: Group) =>
  run(async () => {
    const batch = await createGroupRemediations(group.id, undefined, { signal: controller.signal })
    await router.push({ path: `/compliance/batches/${batch.batchId}`, state: { skipped: batch.skipped } })
  })

const updateGroup = (group: Group) =>
  run(async () => {
    const batch = await createGroupUpdates(group.id, {}, { signal: controller.signal })
    await router.push({ path: `/compliance/batches/${batch.batchId}`, state: { skipped: batch.skipped } })
  })

const create = () =>
  run(async () => {
    await createGroup({ name: name.value.trim(), description: description.value.trim() }, { signal: controller.signal })
    name.value = ''
    description.value = ''
  })

onBeforeUnmount(() => controller.abort())
void refresh()
</script>

<template>
  <div class="machine-head">
    <div class="crumbs"><RouterLink to="/inventory">{{ t('nav.inventory') }}</RouterLink></div>
  </div>

  <section class="zone" aria-labelledby="groups-title">
    <div class="zone-head">
      <span class="zone-ref">A1</span>
      <h1 id="groups-title" class="zone-title"><TitleHint :hint="t('group.titleAbout')">{{ t('group.title') }}</TitleHint></h1>
      <p class="zone-sub">{{ t('group.sub') }}</p>
    </div>

    <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>

    <div v-if="groups.length > 0" class="table-wrap">
      <table>
        <thead>
          <tr>
            <th class="label">{{ t('group.name') }}</th>
            <th class="label">{{ t('machine.description') }}</th>
            <th class="label">{{ t('group.profile') }}</th>
            <th class="label end">{{ t('identity.machines') }}</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="group in groups" :key="group.id">
            <td class="what">{{ group.name }}</td>
            <td>{{ group.description }}</td>
            <td>
              <ProfilePicker
                v-if="session.can('operator')"
                :id="`group-profile-${group.id}`"
                :model-value="toChoice(group.baseline)"
                :baselines="baselines"
                :none="t('group.noProfile')"
                :disabled="busy"
                :aria-label="`${t('group.profile')} — ${group.name}`"
                @update:model-value="(choice: string) => assign(group, choice, group.baseline?.everyHours ?? 0)"
              />
              <PeriodPicker
                v-if="session.can('operator') && group.baseline"
                :id="`group-period-${group.id}`"
                :model-value="group.baseline.everyHours ?? 0"
                :disabled="busy"
                :aria-label="`${t('period.label')} — ${group.name}`"
                @update:model-value="(hours: number) => assign(group, toChoice(group.baseline), hours)"
              />
              <template v-else-if="group.baseline">
                {{ group.baseline.baselineName }} · {{ group.baseline.profileTitle }}
                <template v-if="group.baseline.everyHours"> · {{ t('period.every', { count: group.baseline.everyHours }) }}</template>
              </template>
            </td>
            <td class="end num">{{ number(group.machines) }}</td>
            <td class="end">
              <button
                v-if="session.can('operator') && group.machines > 0"
                class="action"
                type="button"
                :disabled="busy"
                :aria-label="`${t('group.remediate')} — ${group.name}`"
                @click="remediate(group)"
              >
                {{ t('group.remediate') }}
              </button>
              <button
                v-if="session.can('operator') && group.machines > 0"
                class="action"
                type="button"
                :disabled="busy"
                :aria-label="`${t('group.update')} — ${group.name}`"
                @click="updateGroup(group)"
              >
                {{ t('group.update') }}
              </button>
              <button v-if="session.can('operator')" class="action" type="button" :disabled="busy" @click="run(() => deleteGroup(group.id))">
                {{ t('group.delete') }}
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else-if="loaded" class="list-note">{{ t('group.empty') }}</p>
  </section>

  <GroupWindows v-if="groups.length > 0" :groups="groups" zone="A2" />

  <section v-if="session.can('operator')" class="zone" aria-labelledby="new-group">
    <div class="zone-head">
      <span class="zone-ref">A2</span>
      <h2 id="new-group" class="zone-title">{{ t('group.new') }}</h2>
    </div>
    <form class="form" novalidate @submit.prevent="create">
      <div class="field-row">
        <div class="field">
          <label class="label" for="group-name">{{ t('group.name') }}</label>
          <input id="group-name" v-model="name" type="text" maxlength="80" autocomplete="off" />
        </div>
        <div class="field">
          <label class="label" for="group-description">{{ t('machine.description') }}</label>
          <input id="group-description" v-model="description" type="text" maxlength="500" autocomplete="off" />
        </div>
      </div>
      <div class="actions">
        <button class="action primary" type="submit" :disabled="busy || !name.trim()">{{ t('group.create') }}</button>
      </div>
    </form>
  </section>
</template>
