import type { CardQuery, CardResult, CardRow, DashboardCard, DashboardCatalogue } from '../api/client'
import type { I18n, MessageKey } from '../i18n'
import { messageFor } from '../i18n'
import { STATUS_LEVEL } from '../machines'

export type Visual = DashboardCard['visual']
export const VISUALS: readonly Visual[] = ['indicator', 'line', 'area', 'bars', 'columns', 'donut', 'table', 'heatmap']
export const WIDTHS = [2, 3, 4, 6, 8, 12] as const
export const PERIODS = [7, 30, 90, 365] as const
export const MAX_CATEGORIES = 6

// The server answers the same question as fits() in internal/dashboard.
export function fits(visual: Visual, query: CardQuery): boolean {
  const dim = query.dimension ?? ''
  switch (visual) {
    case 'indicator':
      return dim === ''
    case 'line':
    case 'area':
      return dim === 'day'
    case 'donut':
      return dim !== '' && dim !== 'day' && !query.split
    case 'heatmap':
      return dim !== '' && !!query.split
    default:
      return dim !== ''
  }
}

// What a visual draws best when the query allows several.
export function preferredVisual(query: CardQuery): Visual {
  const dim = query.dimension ?? ''
  if (dim === '') return 'indicator'
  if (dim === 'day') return query.split ? 'area' : 'line'
  if (dim === 'cve' || dim === 'item' || dim === 'machine' && query.dataset === 'machines') return 'table'
  return 'bars'
}

export function key(...parts: string[]): MessageKey {
  return parts.join('.') as MessageKey
}

export const datasetLabel = (dataset: string) => key('dash.dataset', dataset)
export const datasetAbout = (dataset: string) => key('dash.dataset', dataset, 'about')
export const measureLabel = (dataset: string, measure: string) => key('dash.measure', dataset, measure)
export const dimensionLabel = (dimension: string) => key('dash.dimension', dimension || 'none')
export const visualLabel = (visual: string) => key('dash.visual', visual)

// Colours that carry a meaning, by dimension and value.
const SEMANTIC: Record<string, Record<string, string>> = {
  severity: { critical: 'var(--status-critical)', high: 'var(--status-serious)', medium: 'var(--status-warning)', low: 'var(--status-good)', unknown: 'var(--ink-3)' },
  support: { ended: 'var(--status-critical)', ending: 'var(--status-serious)', supported: 'var(--status-good)', unknown: 'var(--ink-3)' },
  evaluation: { recent: 'var(--status-good)', stale: 'var(--status-warning)', never: 'var(--ink-3)' },
  reboot: { yes: 'var(--status-warning)', no: 'var(--status-good)', unknown: 'var(--ink-3)' },
  state: { pending: 'var(--status-warning)', active: 'var(--series)' },
  eol: { ended: 'var(--status-critical)' },
}
const JOB_STATUS: Record<string, string> = { succeeded: 'var(--status-good)', failed: 'var(--status-critical)', running: 'var(--series)', cancelled: 'var(--ink-3)' }
const LEVEL_COLOUR = { good: 'var(--status-good)', warning: 'var(--status-warning)', serious: 'var(--status-serious)', critical: 'var(--status-critical)' }

export function semanticColour(dataset: string, dimension: string, value: string): string | undefined {
  if (dimension === 'status') {
    if (dataset === 'operations') return JOB_STATUS[value]
    const level = STATUS_LEVEL[value as keyof typeof STATUS_LEVEL]
    return level ? LEVEL_COLOUR[level] : undefined
  }
  return SEMANTIC[dimension]?.[value]
}

// The values of a split in their natural order when they have one, else as found.
export function orderSplits(dimension: string, values: readonly string[]): string[] {
  const known = Object.keys(SEMANTIC[dimension] ?? {})
  const rank = (v: string) => (known.includes(v) ? known.indexOf(v) : known.length)
  return [...values].sort((a, b) => rank(a) - rank(b))
}

// A colour per value of a split: its meaning if it has one, else the next category.
export function palette(dataset: string, dimension: string, values: readonly string[]): Map<string, string> {
  const out = new Map<string, string>()
  let next = 0
  for (const value of values) {
    const meaning = semanticColour(dataset, dimension, value)
    if (meaning) out.set(value, meaning)
    else if (value === OTHER) out.set(value, 'var(--ink-3)')
    else out.set(value, `var(--cat-${(next++ % MAX_CATEGORIES) + 1})`)
  }
  return out
}

export const OTHER = '\u0000other'

// Keeps the first categories of a split and folds the others into one.
export function foldSplits(rows: readonly CardRow[], dimension: string): CardRow[] {
  if (SEMANTIC[dimension] || dimension === 'status') return [...rows]
  const totals = new Map<string, number>()
  for (const row of rows) if (row.split !== undefined) totals.set(row.split, (totals.get(row.split) ?? 0) + row.value)
  if (totals.size <= MAX_CATEGORIES) return [...rows]
  const kept = new Set([...totals.entries()].sort((a, b) => b[1] - a[1]).slice(0, MAX_CATEGORIES - 1).map(([k]) => k))
  const folded = new Map<string, CardRow>()
  for (const row of rows) {
    if (row.split === undefined || kept.has(row.split)) {
      folded.set(`${row.key}\u0000${row.split ?? ''}`, row)
      continue
    }
    const id = `${row.key}\u0000${OTHER}`
    const prev = folded.get(id)
    folded.set(id, { ...row, split: OTHER, splitLabel: undefined, value: (prev?.value ?? 0) + row.value })
  }
  return [...folded.values()]
}

export function valueLabel(i18n: I18n, dataset: string, dimension: string, value: string, label?: string): string {
  const { t } = i18n
  if (value === OTHER) return t('dash.other')
  switch (dimension) {
    case 'severity':
      return t(messageFor('vuln.severity', value) ?? 'vuln.severity.unknown')
    case 'status': {
      const found = dataset === 'operations' ? messageFor('job.status', value) : messageFor('status', value)
      return found ? t(found) : value
    }
    case 'day':
      return new Intl.DateTimeFormat(i18n.locale, { day: 'numeric', month: 'short', timeZone: 'UTC' }).format(Date.parse(`${value}T00:00:00Z`))
    case 'expiry':
      return new Intl.DateTimeFormat(i18n.locale, { month: 'short', year: 'numeric', timeZone: 'UTC' }).format(Date.parse(`${value}-01T00:00:00Z`))
    case 'eol': {
      if (value === 'ended') return t('dash.value.eol.ended')
      const [year, quarter] = value.split('-Q')
      return t('dash.quarter', { q: quarter ?? '', year: year ?? '' })
    }
    case 'group':
      if (value === 'none') return t('dash.value.noGroup')
      break
    case 'support':
    case 'evaluation':
    case 'reboot':
    case 'state':
    case 'age':
    case 'kind': {
      const found = messageFor(`dash.value.${dimension}`, value)
      if (found) return t(found)
    }
  }
  return label || value || t('dash.value.unknown')
}

export function rowLabel(i18n: I18n, query: CardQuery, row: CardRow): string {
  return valueLabel(i18n, query.dataset, query.dimension ?? '', row.key, row.label)
}

export function splitLabel(i18n: I18n, query: CardQuery, row: CardRow): string {
  return valueLabel(i18n, query.dataset, query.split ?? '', row.split ?? '', row.splitLabel)
}

export function formatValue(i18n: I18n, unit: CardResult['unit'], value: number): string {
  switch (unit) {
    case 'percent':
      return `${i18n.number(Math.round(value * 10) / 10)} %`
    case 'days':
      return i18n.t('dash.unit.days', { n: Math.round(value) })
  }
  return i18n.number(Math.round(value * 10) / 10)
}

// Where a row of a card leads, when there is a page for it.
export function linkOf(query: CardQuery, row: CardRow): string | undefined {
  const dim = query.dimension
  if (dim === 'machine') return `/inventory/${row.key}`
  if (dim === 'cve') return `/vulnerabilities/${row.key}`
  return undefined
}

export function cardTitle(i18n: I18n, card: DashboardCard): string {
  if (card.titleKey) {
    const found = messageFor('dash.card', card.titleKey.replace(/^dash\.card\./, ''))
    if (found) return i18n.t(found)
  }
  return card.title || i18n.t(measureLabel(card.query.dataset, card.query.measure))
}

// What a card shows, in words: its own description, or one built from its query.
export function cardAbout(i18n: I18n, card: DashboardCard, groupName: (id: string) => string): string {
  if (card.descriptionKey) {
    const found = messageFor('dash.card', card.descriptionKey.replace(/^dash\.card\./, ''))
    if (found) return i18n.t(found)
  }
  if (card.description) return card.description
  return describe(i18n, card.query, groupName)
}

export function describe(i18n: I18n, query: CardQuery, groupName: (id: string) => string): string {
  const { t } = i18n
  const parts = [t(measureLabel(query.dataset, query.measure))]
  if (query.dimension) parts.push(t('dash.by', { what: t(dimensionLabel(query.dimension)).toLowerCase() }))
  if (query.split) parts.push(t('dash.then', { what: t(dimensionLabel(query.split)).toLowerCase() }))
  const filters = filterWords(i18n, query, groupName)
  if (filters.length > 0) parts.push(filters.join(', '))
  return `${parts.join(' · ')}.`
}

export function filterWords(i18n: I18n, query: CardQuery, groupName: (id: string) => string): string[] {
  const { t } = i18n
  const f = query.filters
  const out: string[] = []
  if (f.groupId) out.push(t('dash.filterSays.group', { group: groupName(f.groupId) }))
  if (f.severityMin) out.push(t('dash.filterSays.severityMin', { severity: valueLabel(i18n, query.dataset, 'severity', f.severityMin).toLowerCase() }))
  if (f.exploited !== undefined) out.push(t(f.exploited ? 'dash.filterSays.exploited' : 'dash.filterSays.notExploited'))
  if (f.fixable !== undefined) out.push(t(f.fixable ? 'dash.filterSays.fixable' : 'dash.filterSays.notFixable'))
  if (f.minAgeDays !== undefined) out.push(t('dash.filterSays.minAgeDays', { n: f.minAgeDays }))
  if (f.status) out.push(t(key('dash.filterSays.status', f.status)))
  if (f.support) out.push(t('dash.filterSays.support', { support: valueLabel(i18n, query.dataset, 'support', f.support).toLowerCase() }))
  if (f.reboot !== undefined) out.push(t(f.reboot ? 'dash.filterSays.reboot' : 'dash.filterSays.noReboot'))
  if (f.evaluation) out.push(t('dash.filterSays.evaluation', { evaluation: valueLabel(i18n, query.dataset, 'evaluation', f.evaluation).toLowerCase() }))
  if (f.expiresWithinDays !== undefined) out.push(t('dash.filterSays.expiresWithinDays', { n: f.expiresWithinDays }))
  if (f.state) out.push(t('dash.filterSays.state', { state: valueLabel(i18n, query.dataset, 'state', f.state).toLowerCase() }))
  if (f.kind) out.push(t('dash.filterSays.kind', { kind: valueLabel(i18n, query.dataset, 'kind', f.kind).toLowerCase() }))
  return out
}

export type Dataset = DashboardCatalogue['datasets'][number]

export function newCardId(cards: readonly DashboardCard[]): string {
  let n = cards.length + 1
  while (cards.some((card) => card.id === `card-${n}`)) n++
  return `card-${n}`
}
