# Architecture

Pig BOM is a static, client-side web application. There is no application server,
no account system and no telemetry: uploaded source code, extracted manifests and
generated bills of materials never leave the browser. The only network requests are
reads of the public vulnerability database that ships with the deployment.

## System overview

```
                    ┌──────────────────────────── Browser ────────────────────────────┐
                    │                                                                  │
  user files ──────►│  UI (React)  ──► scanFiles() ──► Web Worker pool                 │
  (zip/tar/folder)  │       │                       │  streaming extraction           │
                    │       │                       │  manifest discovery              │
                    │       │                       ▼                                 │
                    │       │                parsers (npm, PyPI, Go, Cargo, Maven,      │
                    │       │                NuGet, RubyGems, Composer, …)              │
                    │       │                       │                                 │
                    │       │                       ▼                                 │
                    │       │                normalization · dedupe · graph            │
                    │       │                       │                                 │
                    │       │                       ▼                                 │
                    │       │                 BomDocument ──► tree / table / export    │
                    │       │                       │                                 │
                    │       ▼                       ▼                                 │
                    │  queryVulnerabilities() ──► local matcher                        │
                    │       │                       ▲                                 │
                    │       │   shard fetch + cache │ version comparators              │
                    │       ▼                       │                                 │
                    │  data/vuln/{ecosystem}/… ─────┘                                 │
                    └──────────────────────────────────────────────────────────────────┘
                                    ▲
                                    │ daily build
                    ┌───────────────┴──────────────── GitHub Actions ───────────────────┐
                    │ sync-vulns.yml: OSV · NVD · RustSec · Go vuln DB · PyPA ·         │
                    │                 RubySec · PHP advisories                          │
                    │        └─► normalize · dedupe · shard ──► release asset           │
                    │ deploy.yml: download DB ──► vite build ──► GitHub Pages           │
                    └──────────────────────────────────────────────────────────────────┘
```

## Layers

### 1. Data model (`src/types/`)

Frozen TypeScript contracts shared by every layer:

| File | Contents |
| --- | --- |
| `bom.ts` | `BomDocument`, `BomComponent`, `BomEdge`, `ManifestInfo`, `BomStats`, `Ecosystem` |
| `vuln.ts` | `VulnRecord`, `VulnRange`, `VulnShard`, `VulnDbMeta`, `VulnMatch`, query progress |
| `api.ts` | `scanFiles`, `queryVulnerabilities`, `exportBom` function signatures |

Components are identified by [Package URL](https://github.com/package-url/purl-spec)
(`pkg:npm/lodash@4.17.21`). The purl is simultaneously the inventory key, the widget
displayed in the UI, the vulnerability lookup key and the CycloneDX/SPDX identifier.

### 2. Scan engine (`src/core/`)

- **Intake** — `File[]` from a file picker, folder picker or drag & drop; archives are
  detected by extension and magic bytes (zip, tar, tar.gz/tgz). Multiple loose
  manifests are merged into one project.
- **Extraction** — a worker pool performs streaming extraction. Only candidate files
  (manifests, lockfiles, small text files) are materialized; binaries and vendored
  blobs are skipped. Hard limits on file count and uncompressed bytes, zip-slip safe
  path normalization, and `AbortSignal` cancellation keep hostile archives bounded.
- **Parsers** — one pure TypeScript module per ecosystem, each aware of the formats
  that ecosystem actually uses (`package-lock.json` v1–v3, `pnpm-lock.yaml`,
  `yarn.lock` v1/berry, `requirements.txt`, `poetry.lock`, `uv.lock`, `go.mod`, `Cargo.lock`,
  `pom.xml`, `gradle.lockfile`, `packages.lock.json`, `Gemfile.lock`, `composer.lock`,
  `Podfile.lock`, `Package.resolved`, `pubspec.lock`, `mix.lock`, `conan.lock`,
  `vcpkg.json`, `renv.lock`, `stack.yaml.lock`, `environment.yml`, and more).
- **Resolution** — components are normalized to purl, deduplicated across manifests,
  and the lockfile dependency graph becomes `BomEdge`s. Duplicate declarations merge
  their flags, licenses, hashes and sources; a dependency graph drives the tree view.
- **Document** — deterministic `BomDocument` with project metadata, per-ecosystem
  counts, scope statistics, warnings and scan duration.
- **Exporters** — CycloneDX 1.5 JSON, SPDX 2.3 JSON, CSV and native JSON, generated
  locally and downloaded as a `Blob`.

### 3. Vulnerability engine (`src/vuln/`)

- **Coverage** — vulnerability matching covers the 13 ecosystems with OSV-backed
  advisory data (npm, PyPI, Go, Cargo, Maven, NuGet, RubyGems, Composer, Pub, Hex,
  Swift, CRAN, Hackage) plus NVD enrichment; CocoaPods, Conan, LuaRocks, vcpkg and
  conda are inventory-only and documented as such.
- **Version order** — ecosystem-specific comparators: semver (npm, Cargo, Go, Dart, …),
  PEP 440 (PyPI), Maven ordering, RubyGems, NuGet, Composer, CocoaPods, CRAN, Hackage,
  Conan and a safe generic fallback.
- **Matching** — OSV-style `affected[]` evaluation over introduced/fixed/last-affected
  range events plus explicit version lists; the earliest fix version in the matched
  range is reported. Severity is normalized from CVSS, GHSA and ecosystem severity.
- **Loading** — the database is sharded by ecosystem and by a stable FNV-1a hash of the
  package name. The client computes only the shards required by the scanned BOM,
  fetches them concurrently, and caches them in memory and IndexedDB keyed by the
  database build timestamp. Matching is local; BOM contents are never uploaded.
- **Degradation** — cached data enables offline matching; without a cache the UI shows
  a retry state instead of failing the scan.

### 4. On-device advisory translation (`src/translate/`)

Advisory text is written in English by upstream feeds. When the UI language is
not English and the browser exposes the built-in Translator API (Chromium-based
browsers), the advisory drawer can render a translated title and details:

- availability is probed per target language without downloading anything;
- a language pair that is already installed translates automatically, while a
  downloadable pair shows an explicit action (the browser downloads the model
  once, then works offline);
- summaries and prose blocks are translated in bounded chunks; fenced code
  blocks are preserved verbatim;
- results are cached in memory and IndexedDB keyed by advisory id, modified
  timestamp and target language, so reopened advisories render instantly and
  work without the model;
- an original/translated toggle keeps the source text one click away.

No advisory text leaves the device: decoding and generation run in the browser's
local translation service. Browsers without the API simply do not show
translation controls. See `src/translate/` and the privacy notes in the README.

### 5. Data pipeline (`scripts/`, `.github/workflows/`)

The crawler is Node.js ESM (no build step, runs in CI):

1. **Collect** from independent sources — OSV.dev bulk archives (aggregated GHSA/CVE
   ranges), NVD CVE API 2.0 (CVSS/description enrichment), RustSec advisory DB,
   Go vulnerability database, PyPA advisory database, RubySec, FriendsOfPHP security
   advisories.
2. **Normalize** into the OSV-compatible `VulnRecord`, merging advisory aliases
   (CVE ↔ GHSA ↔ PYSEC ↔ RUSTSEC ↔ GO ids) into one record with unioned sources,
   references, ranges and the highest observed severity.
3. **Shard** by ecosystem and package-name bucket, emit `meta.json` with provenance
   and counts, validate the result.
4. **Publish** the database as a GitHub Release asset, then rebuild the site; the
   deploy workflow downloads the latest database before `vite build`.

Daily sync means the deployed site always serves data at most one day old, while the
repository itself stays small (a seed database is committed for local development).

## Performance decisions

The client is deliberately JavaScript-first rather than WebAssembly-first:

- Decompression uses the browser-native `DecompressionStream` (gzip) and the small,
  fast `fflate` library for zip; a multi-hundred-kilobyte WASM bundle would add
  startup cost and a separate fetch for no measurable gain on manifest-sized files.
- Parsing is I/O-light and branch-heavy; a V8 worker pool parses manifests in
  parallel while the main thread only orchestrates and renders.
- The expensive part of the product is data volume, not computation, so the design
  focuses on lazy shard loading (only packages in the BOM), IndexedDB caching,
  virtualized tables, memoized tree flattening and code-split workers/exporters.
- The worker boundary also guarantees that scanning a 50 MB archive cannot jank the UI.

WASM remains an option for future archive codecs (bzip2/zstd xz) behind the same
worker interface.

Known limitation: the final BOM assembly (dedupe, graph, stats) runs once on the
main thread after parsing, which produces a single ~0.9 s long task for a
25,000-component project. The UI stays responsive before and after it, but
moving assembly into a worker is future work. The default component cap is
50,000.

Measured on the reference build (desktop Chromium, cold cache):

| Scenario | Result |
| --- | --- |
| Demo monorepo archive (14 manifests, 111 components, 9 ecosystems) | scan ~170–250 ms; workspace renders immediately; all vulnerability shards fetched + matched ~0.6–1.3 s |
| Synthetic 5,000-component `package-lock.json` | ~0.7 s end-to-end (engine benchmark) |
| Synthetic 20,000-component lockfile | ~1.9 s, bounded memory |
| 50,000 components with the default cap | ~4.3 s, capped and memory-bounded |
| 25,000-component workspace, table view | ~0.2–0.4 s to switch, ~20–24 rows rendered, bounded scroll container |
| 25,000-component workspace, tree view after Expand all | ~0.5 s, ~22 rendered rows, no scroll jank |
| Initial production JS payload | ~110 KB gzip app + ~79 KB gzip React; parser/worker chunks load only when a scan starts |
| Committed seed vulnerability database | ~5.3 MiB, 448 shards, 3,530 advisories, 12 ecosystems in the seed (13 OSV-backed ecosystems in the full database) |

## Security and privacy

- Uploaded content is treated as hostile: bounded extraction, no `eval`/`innerHTML`
  for advisory or package text, absolute-path/traversal rejection, no remote code.
- No analytics, no cookies, no third-party runtime requests. Fonts and icons are
  bundled.
- CI secrets (`NVD_API_KEY`, `GITHUB_TOKEN`) live in GitHub Actions secrets only; the
  repository is `.gitignore`-protected against `.env*`, keys and local caches.
- The vulnerability database is public data and is summarized in
  [vulnerability-data.md](vulnerability-data.md).

## Deployment

GitHub Pages hosts the static build. `deploy.yml` runs tests, builds with the latest
vulnerability database, and publishes `dist/`. `sync-vulns.yml` refreshes the database
daily and triggers a deployment. See [DEPLOYMENT.md](DEPLOYMENT.md) for fork
instructions.

## Repository layout

```
bin/           global `pigbom` launcher for the CLI
src/
  app/         route shells and page composition
  cli/         Node.js CLI: filesystem intake, database resolution, reports
  components/  reusable UI (tables, trees, drawers, dialogs, charts)
  core/        scan engine: archives, workers, parsers, normalization, exporters
  vuln/        client matching engine, version comparators, shard cache
  i18n/        i18n runtime + locale catalogs (20 languages)
  icons/       brand, ecosystem and package icon system
  state/       zustand stores (scan, preferences, UI)
  translate/   on-device advisory translation (browser Translator API + cache)
  types/       frozen contracts
  utils/       formatting, hashing, downloads
scripts/
  cli/         CLI build / run / smoke helpers
  crawler/     multi-source advisory collectors + normalizers
  data/        database shard builder + seed generator
  icons/       reproducible icon data generator
  i18n/        locale completeness checker
public/
  data/vuln/   committed seed database (generated)
  brand/       logo, favicon, social assets
  icons/       source icon assets
  samples/     demo project archive
tests/         vitest suites for engine, comparators, crawlers
benchmarks/    pinned real-project benchmarks: scan, matching, detection, browser
docs/          architecture, deployment and data documentation
```
