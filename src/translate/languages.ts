/**
 * Mapping from Pig BOM UI locales to the BCP-47 language tags understood by
 * the browser's built-in on-device translation API.
 *
 * Only locales that have a distinct non-English target are returned; English
 * content needs no translation.
 */
const TARGET_BY_LOCALE: Readonly<Record<string, string>> = {
  en: 'en',
  'zh-CN': 'zh',
  'zh-TW': 'zh-Hant',
  ja: 'ja',
  ko: 'ko',
  es: 'es',
  fr: 'fr',
  de: 'de',
  'pt-BR': 'pt',
  ru: 'ru',
  it: 'it',
  nl: 'nl',
  tr: 'tr',
  vi: 'vi',
  th: 'th',
  id: 'id',
  pl: 'pl',
  uk: 'uk',
  ar: 'ar',
  hi: 'hi',
}

/** Target language tag for a UI locale, or null when translation is not applicable. */
export function translationTargetFor(locale: string): string | null {
  const direct = TARGET_BY_LOCALE[locale]
  if (direct) return direct === 'en' ? null : direct
  const base = locale.split('-')[0]?.toLowerCase() ?? ''
  const fallback = TARGET_BY_LOCALE[base]
  return fallback && fallback !== 'en' ? fallback : null
}
