import { describe, expect, it } from 'vitest'

import { translate, type I18n } from '../i18n'
import { cardAbout, cardTitle, describe as describeQuery, fits, foldSplits, MAX_CATEGORIES, newCardId, OTHER, orderSplits, palette, preferredVisual, valueLabel } from './model'

const i18n: I18n = {
  locale: 'fr-FR',
  t: (key, values) => translate('fr-FR', key, values),
  number: (value) => new Intl.NumberFormat('fr-FR').format(value),
  dateTime: (value) => String(value),
  date: (value) => String(value),
}

describe('fits', () => {
  it('keeps a trend for the days and an indicator for a single figure', () => {
    expect(fits('line', { dataset: 'vulnerabilities', measure: 'cves', dimension: 'day', filters: {} })).toBe(true)
    expect(fits('line', { dataset: 'vulnerabilities', measure: 'cves', dimension: 'machine', filters: {} })).toBe(false)
    expect(fits('indicator', { dataset: 'vulnerabilities', measure: 'cves', filters: {} })).toBe(true)
    expect(fits('donut', { dataset: 'vulnerabilities', measure: 'cves', filters: {} })).toBe(false)
  })

  it('proposes a visual that fits', () => {
    const query = { dataset: 'machines', measure: 'machines', dimension: 'os', filters: {} }
    expect(fits(preferredVisual(query), query)).toBe(true)
  })
})

describe('colours', () => {
  it('gives severities their meaning and orders them from the worst', () => {
    expect(orderSplits('severity', ['low', 'critical', 'high'])).toEqual(['critical', 'high', 'low'])
    expect(palette('vulnerabilities', 'severity', ['critical']).get('critical')).toBe('var(--status-critical)')
  })

  it('folds the categories past the palette into one', () => {
    const rows = Array.from({ length: MAX_CATEGORIES + 3 }, (_, i) => ({ key: 'day', split: `g${i}`, value: 10 - i }))
    const folded = foldSplits(rows, 'group')
    // Five categories and Other: six colours at most.
    expect(folded).toHaveLength(MAX_CATEGORIES)
    expect(folded.find((row) => row.split === OTHER)?.value).toBe(5 + 4 + 3 + 2)
  })
})

describe('words', () => {
  it('names values and falls back on a word for an empty one', () => {
    expect(valueLabel(i18n, 'machines', 'eol', '2027-Q1')).toBe('T1 2027')
    expect(valueLabel(i18n, 'machines', 'os', '')).toBe('Inconnu')
    expect(valueLabel(i18n, 'vulnerabilities', 'severity', 'high')).toBe('Élevée')
  })

  it('translates the cards of a default dashboard and describes the others', () => {
    const card = { id: 'x', width: 6 as const, visual: 'bars' as const, query: { dataset: 'vulnerabilities', measure: 'cves', dimension: 'machine', filters: { severityMin: 'high' as const } } }
    expect(cardTitle(i18n, { ...card, titleKey: 'dash.card.exposedMachines' })).toBe('Machines les plus exposées')
    expect(cardTitle(i18n, card)).toBe('CVE ouvertes')
    expect(cardAbout(i18n, card, () => '')).toBe(describeQuery(i18n, card.query, () => ''))
    expect(describeQuery(i18n, card.query, () => '')).toBe('CVE ouvertes · par machine · sévérité élevée ou plus.')
  })

  it('gives a new card an identifier no other card has', () => {
    const cards = [{ id: 'card-1', width: 6 as const, visual: 'bars' as const, query: { dataset: 'machines', measure: 'machines', filters: {} } }]
    expect(cards.map((c) => c.id)).not.toContain(newCardId(cards))
  })
})
