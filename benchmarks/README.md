# Benchmark

Reproducible performance and detection benchmarks for Pig BOM, run against
**real open-source projects pinned by release tag and SHA-256**. Results are
machine specific; the committed `baseline.json` is the regression reference.

## Headline results

Measured on Node 24.22 / Linux x64 (Intel Xeon E5-2440 v2, 25 cores), production
build of commit `488239c`, committed seed database (3,530 advisories). Warm
passes, 3 per project. Full tables: [`results/latest.md`](results/latest.md)
(ignored by git; regenerate with `npm run bench`).

| Project | Ref | Archive MiB | Components | Manifests | Median scan | MiB/s |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Vite (pnpm monorepo) | v8.4.2 | 12.65 | 168 | 317 | 2061 ms | 6.14 |
| Pipenv (Pipfile.lock) | v2026.12.6 | 12.63 | 121 | 18 | 619 ms | 20.40 |
| Gin (Go) | v1.12.0 | 0.19 | 40 | 2 | 24 ms | 7.92 |
| Prometheus (Go + npm UI) | v3.17.0 | 6.33 | 2136 | 17 | 2121 ms | 2.98 |
| Tokio (Rust) | tokio-1.54.2 | 1.24 | 202 | 14 | 184 ms | 6.74 |
| Apache Commons Lang (Maven) | 3.22.0 | 1.48 | 7 | 1 | 225 ms | 6.58 |
| Composer (PHP) | 2.11.4 | 0.60 | 36 | 2 | 67 ms | 8.96 |
| fastlane (Ruby) | 2.243.0 | 41.38 | 168 | 13 | 1879 ms | 22.02 |
| Demo project (multi-ecosystem) | — | 0.01 | 111 | 14 | 44 ms | 0.23 |

Aggregate totals: **2,946 unique components** from 76.5 MiB of real archives,
**7.2 s** total scan time on this machine.

**Vulnerability matching** over all 2,946 real components against the seed
database: **1,009 ms**, 322 shards fetched, **517 advisories across 64 packages**
(critical 46 / high 202 / medium 177 / low 39 / unknown 53).

**Detection regression set** — 29 real package/version pairs with known
advisories: **29/29 detected** (379 advisories, 10.9 ms per case batch time),
**0 false positives** on 2 known-clean versions.

**Browser end-to-end** (production build, Chromium 1440×1000, local preview):

| Project | Components | Load | Scan → workspace | Vulnerability query | Table switch |
| --- | ---: | ---: | ---: | ---: | ---: |
| Vite | 168 | 1490 ms | 2040 ms | 229 ms | 317 ms / 22 rows |
| Pipenv | 121 | 1194 ms | 887 ms | 678 ms | 320 ms / 22 rows |
| Commons Lang | 7 | 1247 ms | 744 ms | 234 ms | 324 ms / 7 rows |
| Demo project | 111 | 1153 ms | 1064 ms | 661 ms | 344 ms / 22 rows |

## Real-world projects

`projects.json` pins each benchmark input to an upstream tag and SHA-256; the
preparation script downloads and verifies them into `.bench-cache/` (gitignored).
All projects are unmodified release archives, including their test fixtures —
that is intentional, because real repositories contain many small companion
manifests and lockfiles.

| id | Upstream | Pinned ref | Archive | Ecosystems exercised |
| --- | --- | --- | ---: | --- |
| vite | [vitejs/vite](https://github.com/vitejs/vite) | `v8.4.2` | 12.65 MiB | npm (pnpm workspace) |
| pipenv | [pypa/pipenv](https://github.com/pypa/pipenv) | `v2026.12.6` | 12.63 MiB | PyPI (Pipfile.lock) |
| gin | [gin-gonic/gin](https://github.com/gin-gonic/gin) | `v1.12.0` | 0.19 MiB | Go |
| prometheus | [prometheus/prometheus](https://github.com/prometheus/prometheus) | `v3.17.0` | 6.33 MiB | Go + npm |
| tokio | [tokio-rs/tokio](https://github.com/tokio-rs/tokio) | `tokio-1.54.2` | 1.24 MiB | Cargo |
| commons-lang | [apache/commons-lang](https://github.com/apache/commons-lang) | `rel/commons-lang-3.22.0` | 1.48 MiB | Maven |
| composer | [composer/composer](https://github.com/composer/composer) | `2.11.4` | 0.60 MiB | Composer |
| fastlane | [fastlane/fastlane](https://github.com/fastlane/fastlane) | `2.243.0` | 41.38 MiB | RubyGems + Maven/CocoaPods fixtures |
| demo | bundled | — | 0.01 MiB | multi-ecosystem (8 ecosystems) |

## What is measured

1. **Engine scan** (`benchmarks/engine.bench.test.ts`) — each archive is fed
   through the real `scanFiles` pipeline in Node: streaming TAR/GZIP intake,
   manifest discovery, worker-pool parsing (inline fallback in Node),
   deduplication, dependency graph and `BomDocument` assembly. One cold pass
   warms module caches; the median of N warm passes is reported, together with
   best-case time, throughput, component/manifest/file counts, per-ecosystem
   totals and approximate RSS delta.
2. **Vulnerability matching** — every unique component from every project is
   queried in one batch against the committed offline database served from a
   local HTTP server (exactly the requests the browser makes). Reported: shards
   fetched, wall time, advisories, affected packages and severity split.
3. **Detection regression set** (`benchmarks/detection.bench.test.ts`) — a
   curated list of real packages and versions with known advisories
   (`lodash@4.17.15`, `log4j-core@2.14.1`, `rack@2.2.2`, …) plus clean controls
   (`lodash@4.18.1`, `requests@2.33.0`). Detects regressions in range
   normalization, version comparison or the merge policy without network access.
4. **Browser end-to-end** (`scripts/bench/browser.mjs`) — production `dist/`
   served by `vite preview`; Chromium loads the app, uploads a real archive,
   waits for the workspace, then for vulnerability matching and measures the
   virtualized table switch. This captures worker startup, decompression and
   rendering costs that the Node engine benchmark cannot see.

## Running

```bash
npm ci
npm run bench            # prepare archives + engine scan + matching + detection + report
npm run bench:prepare    # download/verify pinned archives only (cached)
npm run bench:engine     # run the Vitest benchmark suites
npm run bench:report     # render benchmarks/results/latest.md
npm run bench:baseline   # promote current results to results/baseline.json
npm run bench:check      # fail if a metric regressed > BENCH_MAX_REGRESSION_PCT (default 50)
```

Environment variables:

| Variable | Default | Meaning |
| --- | --- | --- |
| `BENCH_PASSES` | `3` | Warm passes per project (median reported) |
| `BENCH_PROJECTS` | all | Comma-separated project ids |
| `BENCH_BROWSER_PROJECTS` | `vite,pipenv,commons-lang,demo` | Projects for the browser benchmark |
| `CHROMIUM_PATH` | system paths | Chromium executable for the browser benchmark |
| `BENCH_MAX_REGRESSION_PCT` | `50` | Regression threshold for `bench:check` |

Browser benchmark prerequisites: `npm run build`, `playwright-core` (dev
dependency) and a Chromium binary. It prints a skip message instead of failing
when either is unavailable.

## CI

`.github/workflows/bench.yml` runs weekly and on manual dispatch: it restores
the archive cache (keyed by `benchmarks/projects.json`), runs preparation, engine
benchmark, report generation and uploads the JSON/Markdown results as artifacts.
The browser benchmark runs there as a non-blocking step. Benchmark results do not
gate normal CI; use `npm run bench:check` locally before performance-sensitive
changes.

## Methodology notes and caveats

- Numbers are wall-clock measurements on a shared machine; expect ±10–20%
  variance. Compare medians, not single runs.
- The Node engine benchmark uses the deterministic inline parser fallback; the
  browser benchmark exercises the real Web Worker pipeline.
- The committed seed database is much smaller than the daily full database
  (~3.5k vs ~35–40k advisories), so production matching downloads more shards
  and finds more advisories. Time scales sub-linearly because only needed
  buckets are fetched.
- Test fixtures inside upstream repositories are scanned as they ship; this is
  why projects such as Vite report hundreds of manifests and some parse
  warnings. Filtering them out would hide real-world discovery costs.
- Memory is reported as approximate RSS delta because JavaScript GC timing is
  non-deterministic; `--expose-gc` is used when available.
- To add a project: append an entry to `projects.json` with a pinned release tag,
  URL and SHA-256, then run `npm run bench:prepare -- --force --project <id>`
  to verify the download. Keep archives reasonably small (< 50 MiB) so CI caches
  stay lightweight.
