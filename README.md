<div align="center">

<img src="public/brand/og.png" alt="Pig BOM" width="720" />

# Pig BOM

[**English**](README.md) · [简体中文](README.zh-CN.md)

**Software bill of materials, entirely in your browser.**

[![License: MIT](https://img.shields.io/badge/license-MIT-17161a.svg)](LICENSE)
[![Deploy](https://github.com/nailooog/pigbom/actions/workflows/deploy.yml/badge.svg)](https://github.com/nailooog/pigbom/actions/workflows/deploy.yml)
[![Live](https://img.shields.io/badge/live-nailooog.github.io%2Fpigbom-e98a9e.svg)](https://nailooog.github.io/pigbom/)
[![Client-side](https://img.shields.io/badge/processing-100%25%20client--side-e98a9e.svg)](#privacy)
[![Ecosystems](https://img.shields.io/badge/ecosystems-19-17161a.svg)](#supported-ecosystems)
[![Languages](https://img.shields.io/badge/languages-20-17161a.svg)](#languages)

**Live demo: [nailooog.github.io/pigbom](https://nailooog.github.io/pigbom/)**

Drop a source archive or project folder and get a complete inventory of every
dependency — across 19 package ecosystems — matched against a daily-refreshed
offline vulnerability database. No uploads, no account, no server.

</div>

---

## Highlights

- **Everything stays local.** Archives are streamed and manifests parsed in a Web Worker pool; BOM contents are never uploaded. The only network requests are reads of the public vulnerability database.
- **19 ecosystems, one BOM.** Node.js, Python, Go, Rust, Java, .NET, Ruby, PHP, Dart, Swift, Elixir, Objective-C/CocoaPods, C/C++ (Conan, vcpkg), R, Haskell, Lua, Conda and loose manifests — including monorepos that mix several of them.
- **Security intelligence built in.** Client-side matching against CVEs/GHSAs from eight advisory sources, covering the 13 OSV-backed package ecosystems with fixed versions, CVSS, CWEs and source links. The database refreshes daily through GitHub Actions.
- **On-device advisory translation.** In Chromium-based browsers, advisory titles and details can be translated into the interface language with the browser's built-in offline translation model — with an original/translated toggle and local caching. No advisory text leaves the device.
- **Command-line interface.** The same engine runs headless in Node.js: scan directories or archives, export CycloneDX/SPDX/CSV, match vulnerabilities offline and fail CI jobs on severity thresholds — see [docs/CLI.md](docs/CLI.md).
- **Tree and table views.** A dependency tree that follows the real lockfile graph, and a virtualized table that stays smooth on projects with tens of thousands of components.
- **Standard SBOM export.** CycloneDX 1.5, SPDX 2.3, CSV and native JSON, with purls, hashes, licenses, scopes and dependency relationships.
- **20 languages, dark/light themes.** Fully localized UI with RTL support; system-aware theming.
- **Fast by design.** Streaming archive intake, a Web Worker pool for manifest parsing, sharded lazy vulnerability data, IndexedDB caching and virtualized rendering.

## Screenshots

| Scan | Components |
| --- | --- |
| ![Home](docs/screenshots/home-light.png) | ![Component tree](docs/screenshots/workspace-tree-light.png) |

| Vulnerabilities | Dark mode |
| --- | --- |
| ![Vulnerabilities](docs/screenshots/vulnerabilities-dark.png) | ![Workspace dark](docs/screenshots/workspace-tree-dark.png) |

| Table view | Data sources |
| --- | --- |
| ![Table](docs/screenshots/workspace-table-light.png) | ![Data sources](docs/screenshots/sources-dark.png) |

| Mobile | Arabic (RTL) |
| --- | --- |
| ![Mobile](docs/screenshots/home-mobile-light.png) | ![Arabic RTL](docs/screenshots/home-ar-rtl.png) |

## Quick start

Requires Node.js 22.12 or newer.

```bash
npm ci
npm run dev      # http://127.0.0.1:5173/
```

A multi-ecosystem sample project is bundled (`public/samples/demo-project.zip`)
and available from the home page. The committed seed vulnerability database makes
security results work offline; refresh it with `npm run data:seed`.

Production build:

```bash
npm run build    # dist/, base path /pigbom/
npm run preview
```

## CLI

The same scanning, SBOM export and vulnerability-matching engines run without a
browser (Node.js 22.12+):

```bash
npm ci
npm run cli:build                    # build dist-cli/pigbom.mjs
node dist-cli/pigbom.mjs scan ./my-project

# or build-on-demand during development
npm run cli -- scan ./service.zip --format cyclonedx -o sbom.cdx.json

# CI-friendly: exit 3 when high/critical advisories are found
node dist-cli/pigbom.mjs scan . --offline --fail-on high

# one-time full offline database, then fully offline scans
node dist-cli/pigbom.mjs db update
node dist-cli/pigbom.mjs scan . --offline
```

`npm link` exposes a global `pigbom` command after building. Formats: `text`
(default), `json` (BOM plus full vulnerability matches), `cyclonedx`, `spdx`,
`csv`. All flags, database resolution and exit codes are documented in
[docs/CLI.md](docs/CLI.md).

## Supported ecosystems

| Ecosystem | Manifests and lockfiles |
| --- | --- |
| npm | `package.json`, `package-lock.json` v1–v3, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, installed `node_modules` |
| PyPI | `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `pyproject.toml`, `uv.lock`, installed `dist-info` |
| Go | `go.mod`, `go.sum` |
| Cargo | `Cargo.lock`, `Cargo.toml` |
| Maven | `pom.xml`, `gradle.lockfile`, Gradle build scripts |
| NuGet | `packages.lock.json`, `packages.config`, `*.csproj` |
| RubyGems | `Gemfile.lock`, `Gemfile` |
| Composer | `composer.lock`, `composer.json` |
| CocoaPods / Swift | `Podfile.lock`, `Package.resolved` |
| Dart / Elixir | `pubspec.lock`, `pubspec.yaml`, `mix.lock` |
| Conan / vcpkg | `conan.lock`, `conanfile.txt`, `vcpkg.json` |
| R / Haskell / Conda / LuaRocks | `renv.lock`, `stack.yaml.lock`, `cabal.project.freeze`, `environment.yml`, `luarocks.lock` |

Inventory covers all 19 ecosystem identifiers. Vulnerability matching covers
the 13 ecosystems with OSV-backed advisory data — **npm, PyPI, Go, Cargo,
Maven, NuGet, RubyGems, Composer, Pub, Hex, Swift, CRAN and Hackage** — plus
NVD-based CVSS/description enrichment; CocoaPods, Conan, LuaRocks, vcpkg and
conda are inventory-only.

## Languages

The interface ships in 20 languages — English, Simplified and Traditional
Chinese, Japanese, Korean, Spanish, French, German, Brazilian Portuguese,
Russian, Italian, Dutch, Turkish, Vietnamese, Thai, Indonesian, Polish,
Ukrainian, Arabic (RTL) and Hindi — with lazy-loaded locale bundles, `Intl`
number/date formatting, CLDR plural rules and persisted language choice.

Advisory text is authored in English. In browsers that expose the built-in
on-device translation API (Chrome/Edge), the advisory drawer translates
summaries and details into the current language on demand, preserves code
blocks, and caches translations locally for instant reopening.

## Vulnerability intelligence

The daily sync collects advisories from **OSV.dev**, **NVD**, **GitHub Advisory
Database** (via OSV aliases), **RustSec**, the **Go vulnerability database**,
**PyPA advisory database**, **RubySec** and **FriendsOfPHP security advisories**,
normalizes them into OSV-compatible records, deduplicates by CVE/GHSA alias and
publishes a sharded offline database as a GitHub Release asset. The deploy
workflow downloads the latest database before building the site.

The browser fetches only the shards for ecosystems and package-name buckets
present in the scanned BOM, caches them in IndexedDB and matches versions locally
with ecosystem-specific comparators (semver, PEP 440, Maven, RubyGems, NuGet,
Composer, …).

Details: [docs/vulnerability-data.md](docs/vulnerability-data.md).

## Privacy

Pig BOM has no backend, analytics or telemetry. Uploaded files, extracted
manifests and generated BOMs remain in browser memory and are discarded when the
tab is closed. Preferences (theme, language) are stored in `localStorage`.

On-device advisory translation runs through the browser's built-in translation
model: advisory text is processed locally and never sent to Pig BOM or any third
party. On first use the browser may download a language pack for the selected
target language, after which translation works fully offline.

## Deployment

Static site on GitHub Pages, refreshed daily by GitHub Actions. Fork setup,
workflow behavior, custom base paths and secrets are documented in
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Development

```bash
npm run dev          # dev server
npm run typecheck    # strict TypeScript
npm test             # engine, matching and crawler tests
npm run build        # production build
npm run crawl        # run the vulnerability crawlers locally
npm run data:build   # rebuild the sharded database
npm run i18n:check   # locale completeness check
npm run icons:fetch  # regenerate the bundled icon data
```

Architecture, performance decisions and extension points:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Benchmark

Performance and detection are benchmarked against pinned, real-world open-source
projects with [`npm run bench`](benchmarks/README.md). The suite downloads and
verifies release archives, measures scanning and vulnerability matching through
the production engine, checks detection on 29 real package/version pairs with
known advisories and can run a browser end-to-end variant.

| Project | Pinned ref | Components | Median scan |
| --- | --- | ---: | ---: |
| Vite (pnpm monorepo) | v8.4.2 | 168 | 2061 ms |
| Pipenv (Pipfile.lock) | v2026.12.6 | 121 | 619 ms |
| Prometheus (Go + npm) | v3.17.0 | 2136 | 2121 ms |
| Tokio (Rust) | tokio-1.54.2 | 202 | 184 ms |
| fastlane (Ruby) | 2.243.0 | 168 | 1879 ms |
| Demo project (multi-ecosystem) | bundled | 111 | 44 ms |

Aggregate: **2,946 unique components** from 76.5 MiB of real archives in ~7.2 s;
matching them against the offline database yields **517 advisories in ~1.0 s**;
the detection regression set scores **29/29 real packages with 0 false
positives**. Environment, full tables, browser measurements, baseline and
regression workflow: [benchmarks/README.md](benchmarks/README.md).

## License

[MIT](LICENSE). Third-party icon, font and vulnerability-data attributions are
listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
