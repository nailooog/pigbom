/**
 * Maven version ordering, a TypeScript port of Apache Maven's
 * `org.apache.maven.artifact.versioning.ComparableVersion`.
 *
 * Handles epochs (`1:2.0`), dotted/hyphenated release components, qualifiers
 * (`alpha`/`a`, `beta`/`b`, `milestone`/`m`, `rc`/`cr`, `snapshot`, `sp`,
 * `ga`/`final`/`release`), the common `1.0-SNAPSHOT` convention, single letter
 * qualifier shorthands (`1.0a1` == `1.0-alpha-1`) and unknown qualifiers
 * (which sort after `sp`, lexicographically).
 *
 * Reference: https://maven.apache.org/pom.html#version-order-specification
 * and the ComparableVersion source (Apache License 2.0).  Unparseable input
 * falls back to the generic natural comparator; this module never throws.
 */

import { compareGenericVersions } from './generic'

interface Item {
  kind: 'int' | 'string' | 'list'
  value: number | string
  items?: Item[]
  /**
   * StringItem only: whether the qualifier directly follows a number, which
   * enables the single-letter aliases (`1.0a1` == `1.0-alpha-1`).
   */
  followedByDigit?: boolean
}

const QUALIFIERS: readonly string[] = ['alpha', 'beta', 'milestone', 'rc', 'snapshot', '', 'sp']

const ALIASES: Record<string, string> = {
  ga: '',
  final: '',
  release: '',
  cr: 'rc',
}

function intItem(value: number): Item {
  return { kind: 'int', value }
}

function stringItem(value: string, followedByDigit: boolean): Item {
  let resolved = value
  if (followedByDigit && resolved.length === 1) {
    switch (resolved) {
      case 'a':
        resolved = 'alpha'
        break
      case 'b':
        resolved = 'beta'
        break
      case 'm':
        resolved = 'milestone'
        break
      default:
        break
    }
  }
  resolved = ALIASES[resolved] ?? resolved
  return { kind: 'string', value: resolved, followedByDigit: false }
}

function listItem(): Item {
  return { kind: 'list', value: '', items: [] }
}

function parseItem(isDigit: boolean, buffer: string): Item {
  if (isDigit) {
    // Maven strips leading zeroes: "0001" == "1".
    let value = buffer
    while (value.length > 1 && value.charAt(0) === '0') value = value.slice(1)
    const parsed = Number.parseInt(value, 10)
    return intItem(Number.isFinite(parsed) ? parsed : 0)
  }
  return stringItem(buffer, false)
}

/** Normalize a list item: drop trailing null items, stopping at a value. */
function normalizeList(list: Item): void {
  const items = list.items ?? []
  for (let i = items.length - 1; i >= 0; i -= 1) {
    const item = items[i] as Item
    if (isNullItem(item)) {
      items.splice(i, 1)
    } else if (item.kind !== 'list') {
      break
    }
  }
}

function isNullItem(item: Item): boolean {
  if (item.kind === 'int') return (item.value as number) === 0
  if (item.kind === 'string') {
    return comparableQualifier(item.value as string) === comparableQualifier('')
  }
  return (item.items as Item[]).length === 0
}

function comparableQualifier(qualifier: string): string {
  const index = QUALIFIERS.indexOf(qualifier)
  return index === -1 ? `${QUALIFIERS.length}-${qualifier}` : String(index)
}

/** Compare one item against another; `null` acts as the list terminator. */
function compareItems(left: Item | null, right: Item | null): number {
  if (left === null) {
    if (right === null) return 0
    return -compareItems(right, null)
  }
  if (right === null) {
    if (left.kind === 'int') return (left.value as number) === 0 ? 0 : 1
    if (left.kind === 'string') {
      const lq = comparableQualifier(left.value as string)
      const rq = comparableQualifier('')
      return lq === rq ? 0 : lq < rq ? -1 : 1
    }
    const items = left.items ?? []
    if (items.length === 0) return 0
    return compareItems(items[0] as Item, null)
  }
  if (left.kind === 'int') {
    if (right.kind === 'int') {
      const l = left.value as number
      const r = right.value as number
      return l === r ? 0 : l < r ? -1 : 1
    }
    // "1.1 > 1-sp" and "1.1 > 1-1": numbers sort after strings and lists.
    return 1
  }
  if (left.kind === 'string') {
    if (right.kind === 'string') {
      const lq = comparableQualifier(left.value as string)
      const rq = comparableQualifier(right.value as string)
      return lq === rq ? 0 : lq < rq ? -1 : 1
    }
    // "1.any < 1.1" and "1.any < 1-1": strings sort before numbers and lists.
    return -1
  }
  // left is a list
  if (right.kind === 'list') {
    const leftItems = left.items ?? []
    const rightItems = right.items ?? []
    const limit = Math.max(leftItems.length, rightItems.length)
    for (let i = 0; i < limit; i += 1) {
      const result = compareItems(leftItems[i] ?? null, rightItems[i] ?? null)
      if (result !== 0) return result
    }
    return 0
  }
  // "1-1 < 1.0.x" (list before number) but "1-1 > 1-sp" (list after string).
  return right.kind === 'int' ? -1 : 1
}

/** Parsed ComparableVersion: epoch + a nested list of items. */
export interface ParsedMavenVersion {
  epoch: number
  items: Item[]
}

/** Parse a Maven version string. */
export function parseMavenVersion(version: string): ParsedMavenVersion {
  let text = String(version ?? '').trim().toLowerCase()
  let epoch = 0
  const colon = text.indexOf(':')
  if (colon > 0) {
    const epochRaw = text.slice(0, colon)
    if (/^\d+$/.test(epochRaw)) {
      epoch = Number.parseInt(epochRaw, 10)
      text = text.slice(colon + 1)
    }
  }

  const root = listItem()
  const stack: Item[] = [root]
  let current = root
  let isDigit = false
  let startIndex = 0
  for (let i = 0; i < text.length; i += 1) {
    const char = text.charAt(i)
    if (char === '.') {
      if (i === startIndex) {
        current.items?.push(intItem(0))
      } else {
        current.items?.push(parseItem(isDigit, text.slice(startIndex, i)))
      }
      startIndex = i + 1
    } else if (char === '-') {
      if (i === startIndex) {
        current.items?.push(intItem(0))
      } else {
        current.items?.push(parseItem(isDigit, text.slice(startIndex, i)))
      }
      startIndex = i + 1
      const next = listItem()
      current.items?.push(next)
      stack.push(next)
      current = next
    } else if (char >= '0' && char <= '9') {
      if (!isDigit && i > startIndex) {
        current.items?.push(stringItem(text.slice(startIndex, i), true))
        startIndex = i
        const next = listItem()
        current.items?.push(next)
        stack.push(next)
        current = next
      }
      isDigit = true
    } else {
      if (isDigit && i > startIndex) {
        current.items?.push(parseItem(true, text.slice(startIndex, i)))
        startIndex = i
        const next = listItem()
        current.items?.push(next)
        stack.push(next)
        current = next
      }
      isDigit = false
    }
  }
  if (text.length > startIndex) {
    current.items?.push(parseItem(isDigit, text.slice(startIndex)))
  }
  // Normalize from the innermost list outwards (matches the Java stack pop).
  for (let i = stack.length - 1; i >= 0; i -= 1) normalizeList(stack[i] as Item)

  return { epoch, items: root.items as Item[] }
}

/** Compare two parsed Maven versions. */
export function compareParsedMaven(a: ParsedMavenVersion, b: ParsedMavenVersion): number {
  if (a.epoch !== b.epoch) return a.epoch < b.epoch ? -1 : 1
  const rootA: Item = { kind: 'list', value: '', items: a.items }
  const rootB: Item = { kind: 'list', value: '', items: b.items }
  return compareItems(rootA, rootB)
}

/** Compare two Maven version strings (never throws). */
export function compareMavenVersions(a: string, b: string): number {
  try {
    return compareParsedMaven(parseMavenVersion(a), parseMavenVersion(b))
  } catch {
    return compareGenericVersions(a, b)
  }
}
