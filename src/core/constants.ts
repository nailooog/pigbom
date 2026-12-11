/**
 * Core engine constants.
 *
 * All budget-style limits exposed to users come from `ScanOptions`; the values
 * below are either defaults for those options or hard safety rails that cap
 * memory use no matter what the caller asks for.
 */

/** Version reported in `BomDocument.generator.version` and the UI footer. */
export const CORE_VERSION = '1.0.0'

/** Product name used in generated documents and export metadata. */
export const GENERATOR_NAME = 'Pig BOM'

/** Default hard cap on archive entries. Mirrors `ScanOptions.maxFiles`. */
export const DEFAULT_MAX_FILES = 120_000

/** Default hard cap on uncompressed candidate bytes (1.5 GiB). */
export const DEFAULT_MAX_BYTES = 1.5 * 1024 ** 3

/** Default hard cap on components. Mirrors `ScanOptions.maxComponents`. */
export const DEFAULT_MAX_COMPONENTS = 50_000

/** Largest single manifest we are willing to materialize (compressed or not). */
export const MAX_CANDIDATE_BYTES = 64 * 1024 * 1024

/** Largest total set of manifest bytes materialized per scan. */
export const MAX_CANDIDATE_TOTAL_BYTES = 512 * 1024 * 1024

/** Largest support file (gradle libs catalog, central package props, ...). */
export const MAX_SUPPORT_FILE_BYTES = 16 * 1024 * 1024

/**
 * Hard cap on installed-tree candidates (node_modules package.json,
 * site-packages METADATA, ...) we are willing to materialize. Installed trees
 * are only a fallback, so this keeps pathological uploads bounded.
 */
export const MAX_INSTALLED_FILES = 25_000

/** Total byte cap for installed-tree candidates. */
export const MAX_INSTALLED_BYTES = 64 * 1024 * 1024

/** Minimum delay between two progress callbacks. */
export const PROGRESS_THROTTLE_MS = 50

/** Read window used when extracting from a streamed (tar) archive. */
export const STREAM_CHUNK_BYTES = 4 * 1024 * 1024

/** Cap on warnings kept in a single document (keeps memory/UI bounded). */
export const MAX_DOCUMENT_WARNINGS = 100

/** Cap on error strings kept per manifest. */
export const MAX_MANIFEST_ERRORS = 20

/** Cap on serialized dependency refs kept on a component. */
export const MAX_COMPONENT_DEPENDENCIES = 5_000

/** Prefix used for deterministic synthetic refs of unresolved components. */
export const UNRESOLVED_REF_PREFIX = 'urn:pigbom:unresolved'
