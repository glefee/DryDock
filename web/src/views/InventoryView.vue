<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useRoute } from 'vue-router'

import { listGroups, listMachines, type Group, type Machine } from '../api/client'
import StatusMark from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { useFailure } from '../failure'
import { useI18n } from '../i18n'
import { STATUS_LEVEL, system } from '../machines'
import { useSession } from '../session'

const { t, dateTime } = useI18n()
const session = useSession()
const { failure, report } = useFailure()
const controller = new AbortController()

const machines = ref<Machine[]>([])
const groups = ref<Group[]>([])
const tags = ref<string[]>([])
const loaded = ref(false)
const query = ref('')
const tag = ref('')
const group = ref('')
const route = useRoute()
const source = computed(() => (typeof route.query.source === 'string' ? route.query.source : ''))

const filtered = computed(() => query.value !== '' || tag.value !== '' || group.value !== '' || source.value !== '')

async function refresh() {
  try {
    machines.value = await listMachines(
      { q: query.value.trim(), tag: tag.value, group: group.value, source: source.value },
      { signal: controller.signal },
    )
    if (!filtered.value) tags.value = [...new Set(machines.value.flatMap((machine) => [...machine.tags, ...machine.sourceTags]))].sort()
    loaded.value = true
  } catch (error) {
    report(error)
  }
}

let timer: ReturnType<typeof setTimeout> | undefined
watch(query, () => {
  clearTimeout(timer)
  timer = setTimeout(refresh, 250)
})
watch([tag, group, source], refresh)

onBeforeUnmount(() => {
  clearTimeout(timer)
  controller.abort()
})
void refresh()
listGroups({ signal: controller.signal }).then((list) => (groups.value = list), report)
</script>

<template>
  <section class="zone" aria-labelledby="inventory-title">
    <div class="zone-head">
      <span class="zone-ref">A1</span>
      <h1 id="inventory-title" class="zone-title"><TitleHint :hint="t('inv.titleAbout')">{{ t('inv.title') }}</TitleHint></h1>
      <p class="zone-sub" data-testid="machine-count">{{ t('inv.sub', { count: machines.length }) }}</p>
    </div>

    <div class="toolbar">
      <div class="field inline">
        <label class="label" for="inv-search">{{ t('inv.search') }}</label>
        <input id="inv-search" v-model="query" type="search" :placeholder="t('inv.searchHint')" maxlength="100" />
      </div>
      <div class="field inline">
        <label class="label" for="inv-tag">{{ t('inv.tag') }}</label>
        <select id="inv-tag" v-model="tag">
          <option value="">{{ t('inv.allTags') }}</option>
          <option v-for="name in tags" :key="name" :value="name">{{ name }}</option>
        </select>
      </div>
      <div class="field inline">
        <label class="label" for="inv-group">{{ t('inv.group') }}</label>
        <select id="inv-group" v-model="group">
          <option value="">{{ t('inv.allGroups') }}</option>
          <option v-for="item in groups" :key="item.id" :value="item.id">{{ item.name }}</option>
        </select>
      </div>
      <div class="actions push">
        <RouterLink v-if="session.can('operator')" class="action" to="/inventory/identities">{{ t('inv.identities') }}</RouterLink>
        <RouterLink class="action" to="/inventory/groups">{{ t('inv.groups') }}</RouterLink>
        <RouterLink class="action" to="/inventory/sources">{{ t('inv.sources') }}</RouterLink>
        <RouterLink class="action" to="/inventory/software">{{ t('inv.software') }}</RouterLink>
        <RouterLink v-if="session.can('admin')" class="action" to="/inventory/scan">{{ t('inv.scan') }}</RouterLink>
        <RouterLink v-if="session.can('operator')" class="action primary" to="/inventory/new">{{ t('inv.add') }}</RouterLink>
      </div>
    </div>

    <p v-if="source" class="notice">
      {{ t('inv.fromSource') }} <RouterLink to="/inventory">{{ t('inv.allMachines') }}</RouterLink>
    </p>
    <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>

    <div v-if="machines.length > 0" class="table-wrap">
      <table class="dense">
        <thead>
          <tr>
            <th class="label">{{ t('inv.name') }}</th>
            <th class="label">{{ t('inv.address') }}</th>
            <th class="label">{{ t('inv.system') }}</th>
            <th class="label">{{ t('inv.sudo') }}</th>
            <th class="label">{{ t('inv.status') }}</th>
            <th class="label">{{ t('inv.checked') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="machine in machines" :key="machine.id">
            <td class="what">
              <RouterLink :to="`/inventory/${machine.id}`" class="mono">{{ machine.name }}</RouterLink>
              <small>
                <span v-for="item in machine.groups" :key="item.id" class="tag">{{ item.name }}</span>
                <span v-for="name in [...machine.sourceTags, ...machine.tags]" :key="name" class="tag">{{ name }}</span>
                <StatusMark v-if="machine.missingSince" level="serious">{{ t('inv.missing') }}</StatusMark>
              </small>
            </td>
            <td class="mono">{{ machine.address }}<template v-if="machine.port !== 22">:{{ machine.port }}</template></td>
            <td>{{ system(machine) || '—' }}</td>
            <td>{{ t(`sudo.${machine.sudoProfile}`) }}</td>
            <td>
              <StatusMark :level="STATUS_LEVEL[machine.status]">{{ t(`status.${machine.status}`) }}</StatusMark>
            </td>
            <td class="num nowrap">{{ machine.checkedAt ? dateTime(machine.checkedAt) : t('inv.never') }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else-if="loaded" class="list-note">{{ t(filtered ? 'inv.empty' : 'inv.none') }}</p>
  </section>
</template>
