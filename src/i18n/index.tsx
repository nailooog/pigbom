/* eslint-disable react-refresh/only-export-components -- the provider and its consumer hook intentionally share one module */
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import enJson from './locales/en.json'

/* -------------------------------------------------------------------------- */
/* Locale registry                                                             */
/* -------------------------------------------------------------------------- */

export interface LocaleDescriptor {
  code: string
  /** Native language name, shown in the language menu. */
  name: string
  dir: 'ltr' | 'rtl'
}

/** All locale bundles the app ships, in menu order. */
export const LOCALES: readonly LocaleDescriptor[] = [
  { code: 'en', name: 'English', dir: 'ltr' },
  { code: 'zh-CN', name: '简体中文', dir: 'ltr' },
  { code: 'zh-TW', name: '繁體中文', dir: 'ltr' },
  { code: 'ja', name: '日本語', dir: 'ltr' },
  { code: 'ko', name: '한국어', dir: 'ltr' },
  { code: 'es', name: 'Español', dir: 'ltr' },
  { code: 'fr', name: 'Français', dir: 'ltr' },
  { code: 'de', name: 'Deutsch', dir: 'ltr' },
  { code: 'pt-BR', name: 'Português (Brasil)', dir: 'ltr' },
  { code: 'ru', name: 'Русский', dir: 'ltr' },
  { code: 'it', name: 'Italiano', dir: 'ltr' },
  { code: 'nl', name: 'Nederlands', dir: 'ltr' },
  { code: 'tr', name: 'Türkçe', dir: 'ltr' },
  { code: 'vi', name: 'Tiếng Việt', dir: 'ltr' },
  { code: 'th', name: 'ไทย', dir: 'ltr' },
  { code: 'id', name: 'Bahasa Indonesia', dir: 'ltr' },
  { code: 'pl', name: 'Polski', dir: 'ltr' },
  { code: 'uk', name: 'Українська', dir: 'ltr' },
  { code: 'ar', name: 'العربية', dir: 'rtl' },
  { code: 'hi', name: 'हिन्दी', dir: 'ltr' },
]

const LOCALE_STORAGE_KEY = 'pigbom.locale'
const DEFAULT_LOCALE = 'en'

/* -------------------------------------------------------------------------- */
/* Message loading                                                             */
/* -------------------------------------------------------------------------- */

type Messages = Record<string, string>

interface MessagesMeta {
  name?: string
  dir?: 'ltr' | 'rtl'
}

interface LocaleBundle {
  messages: Messages
  meta: MessagesMeta
}

function toMessages(raw: Record<string, unknown>): Messages {
  const messages: Messages = {}
  for (const [key, value] of Object.entries(raw)) {
    if (typeof value === 'string') messages[key] = value
  }
  return messages
}

function toMeta(raw: Record<string, unknown>): MessagesMeta {
  const meta: MessagesMeta = {}
  const value = raw['_meta']
  if (value !== null && typeof value === 'object') {
    const record = value as Record<string, unknown>
    if (typeof record['name'] === 'string') meta.name = record['name']
    const dir = record['dir']
    if (dir === 'ltr' || dir === 'rtl') meta.dir = dir
  }
  return meta
}

const EN_RAW = enJson as unknown as Record<string, unknown>
const EN_MESSAGES = toMessages(EN_RAW)

const localeLoaders = import.meta.glob<Record<string, unknown>>('./locales/*.json', {
  import: 'default',
})

const localeModules = new Map<string, LocaleBundle>([['en', { messages: EN_MESSAGES, meta: toMeta(EN_RAW) }]])

function loaderFor(code: string): (() => Promise<Record<string, unknown>>) | undefined {
  return localeLoaders[`./locales/${code}.json`]
}

async function loadLocale(code: string): Promise<LocaleBundle> {
  const cached = localeModules.get(code)
  if (cached) return cached
  const loader = loaderFor(code)
  if (!loader) return { messages: EN_MESSAGES, meta: {} }
  const raw = await loader()
  const bundle: LocaleBundle = { messages: toMessages(raw), meta: toMeta(raw) }
  localeModules.set(code, bundle)
  return bundle
}

/* -------------------------------------------------------------------------- */
/* Locale detection                                                           */
/* -------------------------------------------------------------------------- */

function isLocaleCode(value: string): boolean {
  return LOCALES.some((locale) => locale.code.toLowerCase() === value.toLowerCase())
}

function matchLocale(tag: string): string | null {
  const normalized = tag.toLowerCase()
  const locale = LOCALES.find((entry) => entry.code.toLowerCase() === normalized)
  if (locale) return locale.code
  const base = normalized.split('-')[0]
  if (!base) return null
  const prefixMatch = LOCALES.find((entry) => entry.code.toLowerCase().split('-')[0] === base)
  return prefixMatch ? prefixMatch.code : null
}

function readStoredLocale(): string | null {
  try {
    const stored = window.localStorage.getItem(LOCALE_STORAGE_KEY)
    if (stored && isLocaleCode(stored)) return stored
  } catch {
    /* Storage can be unavailable (private mode); fall through. */
  }
  return null
}

function detectLocale(): string {
  const devOverride = import.meta.env.DEV ? new URLSearchParams(window.location.search).get('lang') : null
  if (devOverride) {
    const matched = matchLocale(devOverride)
    if (matched) return matched
  }
  const stored = readStoredLocale()
  if (stored) return stored
  const languages = Array.isArray(navigator.languages) && navigator.languages.length > 0
    ? navigator.languages
    : [navigator.language]
  for (const tag of languages) {
    if (typeof tag !== 'string' || tag.length === 0) continue
    const matched = matchLocale(tag)
    if (matched) return matched
  }
  return DEFAULT_LOCALE
}

/* -------------------------------------------------------------------------- */
/* Formatting helpers                                                          */
/* -------------------------------------------------------------------------- */

function createFormatters(locale: string) {
  const numberFormat = new Intl.NumberFormat(locale)
  const dateFormat = new Intl.DateTimeFormat(locale, { year: 'numeric', month: 'short', day: 'numeric' })
  const dateTimeFormat = new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'short' })
  return { numberFormat, dateFormat, dateTimeFormat }
}

type Formatters = ReturnType<typeof createFormatters>

function dateValue(value: string | number | Date): Date | null {
  const date = value instanceof Date ? value : new Date(value)
  return Number.isNaN(date.getTime()) ? null : date
}

/* -------------------------------------------------------------------------- */
/* Context                                                                    */
/* -------------------------------------------------------------------------- */

export type TranslationParams = Record<string, string | number | undefined>

export interface I18nValue {
  /** Translate a flat dot-notation key, interpolating `{placeholder}` tokens. */
  t: (key: string, params?: TranslationParams) => string
  locale: string
  setLocale: (code: string) => Promise<void>
  dir: 'ltr' | 'rtl'
  formatNumber: (value: number, options?: Intl.NumberFormatOptions) => string
  formatDate: (value: string | number | Date, options?: Intl.DateTimeFormatOptions) => string
  formatDateTime: (value: string | number | Date) => string
  locales: readonly LocaleDescriptor[]
}

interface I18nProviderProps {
  children: ReactNode
  initial: {
    locale: string
    messages: Messages
    meta: MessagesMeta
  }
}

const I18nContext = createContext<I18nValue | null>(null)

const pluralRulesCache = new Map<string, Intl.PluralRules>()

function pluralRulesFor(locale: string): Intl.PluralRules {
  const cached = pluralRulesCache.get(locale)
  if (cached) return cached
  const rules = new Intl.PluralRules(locale)
  pluralRulesCache.set(locale, rules)
  return rules
}

function resolveMessage(key: string, params: TranslationParams | undefined, locale: string, messages: Messages): string {
  const count = params && typeof params['count'] === 'number' ? params['count'] : undefined
  const candidates: string[] = []
  if (typeof count === 'number') {
    const category = pluralRulesFor(locale).select(count)
    candidates.push(`${key}_${category}`, `${key}_other`, `${key}_one`, key)
  } else {
    candidates.push(key)
  }
  for (const candidate of candidates) {
    const localized = messages[candidate]
    if (localized !== undefined) return localized
    const fallback = EN_MESSAGES[candidate]
    if (fallback !== undefined) return fallback
  }
  return key
}

function interpolate(template: string, params: TranslationParams | undefined, formatters: Formatters): string {
  if (!params) return template
  return template.replace(/\{(\w+)\}/g, (match, name: string) => {
    const value = params[name]
    if (value === undefined || value === null) return match
    if (typeof value === 'number') return formatters.numberFormat.format(value)
    return value
  })
}

function applyDocumentLocale(locale: string, dir: 'ltr' | 'rtl') {
  const root = document.documentElement
  root.lang = locale
  root.dir = dir
}

export function I18nProvider({ children, initial }: I18nProviderProps) {
  const [locale, setLocaleCode] = useState(initial.locale)
  const [messages, setMessages] = useState<Messages>(initial.messages)
  const [metaOverrides, setMetaOverrides] = useState<Record<string, MessagesMeta>>(
    initial.meta.name !== undefined || initial.meta.dir !== undefined ? { [initial.locale]: initial.meta } : {},
  )

  const formatters = useMemo(() => createFormatters(locale), [locale])

  const dir = useMemo<'ltr' | 'rtl'>(() => {
    const override = metaOverrides[locale]?.dir
    if (override) return override
    return LOCALES.find((entry) => entry.code === locale)?.dir ?? 'ltr'
  }, [locale, metaOverrides])

  const locales = useMemo<readonly LocaleDescriptor[]>(() => {
    return LOCALES.map((entry) => {
      const override = metaOverrides[entry.code]
      return override
        ? { ...entry, name: override.name ?? entry.name, dir: override.dir ?? entry.dir }
        : entry
    })
  }, [metaOverrides])

  const setLocale = useCallback(async (code: string) => {
    const bundle = await loadLocale(code)
    const nextLocale = isLocaleCode(code) ? LOCALES.find((entry) => entry.code === code)?.code ?? code : code
    const resolvedDir = bundle.meta.dir ?? LOCALES.find((entry) => entry.code === nextLocale)?.dir ?? 'ltr'
    setMessages(bundle.messages)
    setLocaleCode(nextLocale)
    setMetaOverrides((previous) => ({ ...previous, [nextLocale]: bundle.meta }))
    try {
      window.localStorage.setItem(LOCALE_STORAGE_KEY, nextLocale)
    } catch {
      /* Preference persistence is best-effort. */
    }
    applyDocumentLocale(nextLocale, resolvedDir)
  }, [])

  const t = useCallback(
    (key: string, params?: TranslationParams) => {
      const template = resolveMessage(key, params, locale, messages)
      return interpolate(template, params, formatters)
    },
    [locale, messages, formatters],
  )

  const formatNumber = useCallback(
    (value: number, options?: Intl.NumberFormatOptions) => {
      if (!options) return formatters.numberFormat.format(value)
      return new Intl.NumberFormat(locale, options).format(value)
    },
    [locale, formatters],
  )

  const formatDate = useCallback(
    (value: string | number | Date, options?: Intl.DateTimeFormatOptions) => {
      const date = dateValue(value)
      if (!date) return ''
      if (!options) return formatters.dateFormat.format(date)
      return new Intl.DateTimeFormat(locale, options).format(date)
    },
    [locale, formatters],
  )

  const formatDateTime = useCallback(
    (value: string | number | Date) => {
      const date = dateValue(value)
      return date ? formatters.dateTimeFormat.format(date) : ''
    },
    [formatters],
  )

  const value = useMemo<I18nValue>(
    () => ({ t, locale, setLocale, dir, formatNumber, formatDate, formatDateTime, locales }),
    [t, locale, setLocale, dir, formatNumber, formatDate, formatDateTime, locales],
  )

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>
}

export function useI18n(): I18nValue {
  const value = useContext(I18nContext)
  if (!value) throw new Error('useI18n must be used inside <I18nProvider>')
  return value
}

/**
 * Resolve the initial locale and its messages before the first render so the
 * app never flashes English copy for a stored non-English locale.
 */
export async function bootstrapI18n(): Promise<I18nProviderProps['initial']> {
  const locale = detectLocale()
  const bundle = await loadLocale(locale)
  const dir = bundle.meta.dir ?? LOCALES.find((entry) => entry.code === locale)?.dir ?? 'ltr'
  applyDocumentLocale(locale, dir)
  return { locale, messages: bundle.messages, meta: bundle.meta }
}

/** Locales that could not be loaded fall back to English, so expose readiness for tests. */
export function loadedLocaleCodes(): string[] {
  return [...localeModules.keys()]
}

/** Keep the document locale in sync when the provider unmounts (defensive). */
export function useDocumentLocaleSync(locale: string, dir: 'ltr' | 'rtl') {
  useEffect(() => {
    applyDocumentLocale(locale, dir)
  }, [locale, dir])
}

// HMR safety: these modules hold React context/store singletons. A hot swap
// would orphan the existing provider, so reload the page instead.
if (import.meta.hot) {
  import.meta.hot.accept(() => {
    window.location.reload()
  })
}
