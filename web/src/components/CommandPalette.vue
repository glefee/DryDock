<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'

import type { Role } from '../api/client'

import { useI18n, type MessageKey } from '../i18n'
import { cveIn, matches, searchDocs, type DocHit, type DocPage } from '../search'
import { SECTIONS } from '../sections'
import { useSession } from '../session'

interface Page {
  path: string
  label: MessageKey
  detail?: MessageKey
  role?: Role
}

interface Result {
  key: string
  kind: 'page' | 'cve' | 'doc'
  href: string
  title: string
  detail?: string
  hit?: DocHit
}

const SECTION_ABOUT: Partial<Record<string, MessageKey>> = {
  '/urgent': 'vuln.urgentTitleAbout',
  '/compliance': 'baseline.titleAbout',
  '/vulnerabilities': 'vuln.titleAbout',
  '/lifecycle': 'life.titleAbout',
  '/inventory': 'inv.titleAbout',
  '/activity': 'activity.titleAbout',
}

const PAGES: readonly Page[] = [
  ...SECTIONS.filter((section) => !section.href).map((section) => ({ path: section.path, label: section.label, detail: SECTION_ABOUT[section.path] })),
  { path: '/inventory/new', label: 'inv.add', role: 'operator' },
  { path: '/inventory/identities', label: 'inv.identities', detail: 'identity.titleAbout', role: 'operator' },
  { path: '/inventory/groups', label: 'inv.groups', detail: 'group.titleAbout' },
  { path: '/inventory/sources', label: 'inv.sources', detail: 'source.titleAbout' },
  { path: '/inventory/software', label: 'inv.software', detail: 'soft.search.titleAbout' },
  { path: '/inventory/scan', label: 'inv.scan', detail: 'scan.titleAbout', role: 'admin' },
  { path: '/activity/alerts', label: 'activity.alerts', detail: 'alerts.titleAbout' },
  { path: '/account/tokens', label: 'account.tokens', detail: 'tokens.titleAbout' },
  { path: '/access', label: 'account.access', detail: 'access.titleAbout', role: 'admin' },
  { path: '/settings', label: 'account.settings', detail: 'settings.titleAbout', role: 'admin' },
  { path: '/settings/authentication', label: 'settings.authentication', detail: 'auth.titleAbout', role: 'admin' },
  { path: '/settings/authentication/ldap', label: 'auth.ldap', detail: 'ldap.titleAbout', role: 'admin' },
  { path: '/settings/mail', label: 'settings.mail', detail: 'mail.titleAbout', role: 'admin' },
  { path: '/settings/compliance', label: 'settings.target', detail: 'settings.targetAbout', role: 'admin' },
]
const PAGE_LIMIT = 6
const DOC_LIMIT = 8

const i18n = useI18n()
const { t } = i18n
const session = useSession()
const router = useRouter()

const dialog = ref<HTMLDialogElement>()
const input = ref<HTMLInputElement>()
const list = ref<HTMLOListElement>()
const query = ref('')
const indexes = new Map<string, Promise<DocPage[]>>()
const docs = ref<DocHit[]>([])
const failed = ref(false)

const language = computed(() => i18n.locale.split('-')[0] ?? 'fr')
const docsRoot = computed(() => `/docs/${language.value}`)

const results = computed<Result[]>(() => {
  const out: Result[] = []
  const cve = cveIn(query.value)
  if (cve) out.push({ key: `cve:${cve}`, kind: 'cve', href: `/vulnerabilities/${cve}`, title: t('palette.openCve', { id: cve }) })
  const pages = PAGES.filter((page) => !page.role || session.can(page.role))
    .map((page) => ({ page, title: t(page.label), detail: page.detail ? t(page.detail) : undefined }))
    .filter((item) => query.value.trim() === '' || matches(query.value, `${item.title} ${item.detail ?? ''}`))
  for (const item of query.value.trim() === '' ? pages : pages.slice(0, PAGE_LIMIT)) {
    out.push({ key: `page:${item.page.path}`, kind: 'page', href: item.page.path, title: item.title, detail: item.detail })
  }
  for (const hit of docs.value) {
    const anchor = hit.section.a ? `#${hit.section.a}` : ''
    out.push({ key: `doc:${hit.page.u}${anchor}`, kind: 'doc', href: `${docsRoot.value}${hit.page.u}${anchor}`, title: hit.page.t, detail: hit.section.h, hit })
  }
  return out
})

function index(): Promise<DocPage[]> {
  const url = `${docsRoot.value}/search-index.json`
  let loading = indexes.get(url)
  if (!loading) {
    loading = fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json' } }).then((response) => {
      if (!response.ok) throw new Error(`search index: ${response.status}`)
      return response.json() as Promise<DocPage[]>
    })
    loading.catch(() => indexes.delete(url))
    indexes.set(url, loading)
  }
  return loading
}

let latest = 0
watch([query, docsRoot], async ([value]) => {
  const ticket = ++latest
  if (value.trim() === '') {
    docs.value = []
    failed.value = false
    return
  }
  try {
    const hits = searchDocs(await index(), value, DOC_LIMIT)
    if (ticket === latest) {
      docs.value = hits
      failed.value = false
    }
  } catch {
    if (ticket === latest) {
      docs.value = []
      failed.value = true
    }
  }
})

// The dialog only exists while open, so that a closed one adds nothing to
// the page it covers.
const shown = ref(false)

async function open() {
  if (shown.value) return
  shown.value = true
  await nextTick()
  dialog.value?.showModal()
  input.value?.focus()
  input.value?.select()
}

function close() {
  dialog.value?.close()
}

function onClose() {
  shown.value = false
}

function go(result: Result) {
  close()
  if (result.kind === 'doc') window.location.assign(result.href)
  else void router.push(result.href)
}

function links(): HTMLAnchorElement[] {
  return Array.from(list.value?.querySelectorAll('a') ?? [])
}

function onInputKey(event: KeyboardEvent) {
  if (event.key === 'Escape') {
    // A search field would only clear itself on the first press.
    event.preventDefault()
    close()
  } else if (event.key === 'Enter') {
    event.preventDefault()
    const first = results.value[0]
    if (first) go(first)
  } else if (event.key === 'ArrowDown') {
    event.preventDefault()
    links()[0]?.focus()
  }
}

function onListKey(event: KeyboardEvent) {
  if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return
  const all = links()
  const at = all.indexOf(document.activeElement as HTMLAnchorElement)
  if (at === -1) return
  event.preventDefault()
  if (event.key === 'ArrowUp' && at === 0) input.value?.focus()
  else all[event.key === 'ArrowUp' ? at - 1 : Math.min(at + 1, all.length - 1)]?.focus()
}

function onClick(event: MouseEvent, result: Result) {
  if (event.ctrlKey || event.metaKey || event.shiftKey || event.button !== 0) return
  event.preventDefault()
  go(result)
}

function onBackdrop(event: MouseEvent) {
  // A click on the backdrop lands on the dialog itself.
  if (event.target === dialog.value) close()
}

function onKey(event: KeyboardEvent) {
  if ((event.ctrlKey || event.metaKey) && !event.altKey && event.key.toLowerCase() === 'k') {
    event.preventDefault()
    open()
  }
}

onMounted(() => document.addEventListener('keydown', onKey))
onBeforeUnmount(() => document.removeEventListener('keydown', onKey))

watch(results, () => void nextTick(() => list.value?.scrollTo({ top: 0 })))

defineExpose({ open })
</script>

<template>
  <dialog v-if="shown" ref="dialog" class="search" aria-labelledby="palette-title" data-testid="palette" @click="onBackdrop" @close="onClose">
    <form method="dialog" class="search-form">
      <div class="field">
        <label id="palette-title" class="label" for="palette-input">{{ t('tools.command') }}</label>
        <input
          id="palette-input"
          ref="input"
          v-model="query"
          type="search"
          autocomplete="off"
          spellcheck="false"
          :placeholder="t('palette.placeholder')"
          aria-describedby="palette-hint"
          @keydown="onInputKey"
        />
      </div>
      <button class="action" type="submit">{{ t('palette.close') }}</button>
    </form>
    <p id="palette-hint" class="hint">{{ t('palette.hint') }}</p>
    <ol ref="list" class="search-results" aria-live="polite" @keydown="onListKey">
      <li v-for="result in results" :key="result.key" :data-kind="result.kind">
        <a :href="result.kind === 'doc' ? result.href : router.resolve(result.href).href" @click="onClick($event, result)">
          <span class="search-kind">{{ t(`palette.kind.${result.kind}`) }}</span>
          <span class="search-page">{{ result.title }}</span>
          <span v-if="result.kind === 'doc' && result.detail" class="search-section">{{ result.detail }}</span>
          <p v-if="result.kind === 'page' && result.detail" class="search-snippet">{{ result.detail }}</p>
          <p v-if="result.hit" class="search-snippet">
            <template v-if="result.hit.before">… </template>
            <template v-for="(part, at) in result.hit.parts" :key="at">
              <mark v-if="part.mark">{{ part.text }}</mark>
              <template v-else>{{ part.text }}</template>
            </template>
            <template v-if="result.hit.after"> …</template>
          </p>
        </a>
      </li>
      <li v-if="failed" class="search-status">{{ t('palette.failed') }}</li>
      <li v-else-if="results.length === 0" class="search-status">{{ t('palette.none') }}</li>
    </ol>
  </dialog>
</template>
