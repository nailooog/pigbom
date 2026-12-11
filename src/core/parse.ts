/**
 * Parsing entry point shared by the worker shell and the inline (Node) pool.
 *
 * The parser modules are pure; this file only decodes bytes, dispatches by the
 * path-detected format and converts exceptions into per-file error results so
 * one malformed manifest cannot abort a scan.
 */

import type { ParseTaskResult } from './internal-types'
import { detectCandidatePath } from './manifest-detection'
import { getManifestParser } from './parsers'

const decoder = new TextDecoder('utf-8', { fatal: false })

/** Parse one manifest file from its raw bytes. */
export function parseManifestBytes(path: string, bytes: Uint8Array): ParseTaskResult {
  let text: string
  try {
    text = decoder.decode(bytes)
  } catch (error) {
    return { path, error: `could not decode text: ${error instanceof Error ? error.message : String(error)}` }
  }
  return parseManifestText(path, text)
}

/** Parse one manifest file from decoded text. */
export function parseManifestText(path: string, text: string): ParseTaskResult {
  const detection = detectCandidatePath(path)
  if (!detection) return { path, error: 'not a recognized manifest file' }
  const parser = getManifestParser(detection.format)
  if (!parser) return { path, error: `no parser registered for format "${detection.format}"` }
  // Strip a UTF-8 BOM that JSON/TOML/YAML parsers would otherwise choke on.
  const normalized = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text
  try {
    const manifest = parser(path, normalized)
    return { path, manifest }
  } catch (error) {
    return { path, error: error instanceof Error ? error.message : String(error) }
  }
}
