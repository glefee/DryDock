import { describe, expect, it } from 'vitest'

import { en } from './en'
import { fr } from './fr'
import { isLocale, matchLocale, messageFor, translate } from './index'

describe('catalogues', () => {
  it('provide the same keys in every language', () => {
    expect(Object.keys(en).sort()).toEqual(Object.keys(fr).sort())
  })

  it('leave no message empty', () => {
    for (const [key, text] of [...Object.entries(fr), ...Object.entries(en)]) {
      expect(text.trim(), key).not.toBe('')
    }
  })

  it('use the same placeholders in every language', () => {
    const placeholders = (text: string) => [...text.matchAll(/\{(\w+)[,}]/g)].map((m) => m[1]).sort()
    for (const key of Object.keys(fr) as (keyof typeof fr)[]) {
      expect(placeholders(en[key]), key).toEqual(placeholders(fr[key]))
    }
  })
})

describe('matchLocale', () => {
  it.each([
    [['fr-FR'], 'fr-FR'],
    [['fr-CA', 'en-US'], 'fr-FR'],
    [['en-US'], 'en-GB'],
    [['EN-gb'], 'en-GB'],
    [['de-DE', 'fr'], 'fr-FR'],
    [['de-DE'], 'en-GB'],
    [[], 'en-GB'],
  ])('%j -> %s', (preferred, want) => {
    expect(matchLocale(preferred)).toBe(want)
  })
})

describe('messageFor', () => {
  it('finds the message of a known code', () => {
    expect(messageFor('error', 'forbidden')).toBe('error.forbidden')
    expect(messageFor('action', 'session.login')).toBe('action.session.login')
  })

  it('returns nothing for a code the catalogue does not know', () => {
    expect(messageFor('error', 'brand_new_code')).toBeUndefined()
    expect(messageFor('action', '__proto__')).toBeUndefined()
    expect(messageFor('error', 'constructor')).toBeUndefined()
  })
})

describe('isLocale', () => {
  it('accepts supported locales only', () => {
    expect(isLocale('fr-FR')).toBe(true)
    expect(isLocale('de-DE')).toBe(false)
    expect(isLocale(null)).toBe(false)
  })
})

describe('translate', () => {
  it('applies plural rules per language', () => {
    expect(translate('fr-FR', 'home.schemaCtx', { count: 1 })).toBe('1 migration appliquée')
    expect(translate('fr-FR', 'home.schemaCtx', { count: 3 })).toBe('3 migrations appliquées')
    expect(translate('en-GB', 'home.schemaCtx', { count: 1 })).toBe('1 migration applied')
  })

  it('inserts values as plain text', () => {
    const hostile = '<img src=x onerror=alert(1)>'
    expect(translate('fr-FR', 'dash.verdict.group', { group: hostile })).toContain(hostile)
  })
})
