import { IntlMessageFormat } from 'intl-messageformat'
import { inject, type InjectionKey } from 'vue'

import { en } from './en'
import { fr, type MessageKey } from './fr'

export type { MessageKey }

export const LOCALES = ['fr-FR', 'en-GB'] as const
export type Locale = (typeof LOCALES)[number]

const CATALOGUES: Record<Locale, Record<MessageKey, string>> = {
  'fr-FR': fr,
  'en-GB': en,
}

export type MessageValues = Record<string, string | number | Date>

export function matchLocale(preferred: readonly string[]): Locale {
  for (const tag of preferred) {
    const exact = LOCALES.find((locale) => locale.toLowerCase() === tag.toLowerCase())
    if (exact) return exact
    const language = tag.split('-')[0]?.toLowerCase()
    const sameLanguage = LOCALES.find((locale) => locale.split('-')[0] === language)
    if (sameLanguage) return sameLanguage
  }
  return 'en-GB'
}

export function isLocale(value: unknown): value is Locale {
  return typeof value === 'string' && (LOCALES as readonly string[]).includes(value)
}

const compiled = new Map<string, IntlMessageFormat>()

export function translate(locale: Locale, key: MessageKey, values?: MessageValues): string {
  const cacheKey = `${locale}\u0000${key}`
  let message = compiled.get(cacheKey)
  if (!message) {
    message = new IntlMessageFormat(CATALOGUES[locale][key], locale)
    compiled.set(cacheKey, message)
  }
  return String(message.format(values))
}

export interface I18n {
  readonly locale: Locale
  t(key: MessageKey, values?: MessageValues): string
  number(value: number): string
  dateTime(value: string | Date): string
  date(value: string | Date): string
}

export function messageFor(prefix: string, code: string): MessageKey | undefined {
  const key = `${prefix}.${code}`
  return Object.hasOwn(fr, key) ? (key as MessageKey) : undefined
}

export const I18N: InjectionKey<I18n> = Symbol('i18n')

export function useI18n(): I18n {
  const i18n = inject(I18N)
  if (!i18n) throw new Error('i18n is not provided')
  return i18n
}
