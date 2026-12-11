# Third-party notices

Pig BOM is MIT-licensed. This file lists third-party assets and data that ship
with the site, with their licences and sources.

## Brand icon set — Simple Icons

- **Source:** [Simple Icons](https://simpleicons.org) `v16.40.0`,
  fetched from the [simple-icons npm package](https://www.npmjs.com/package/simple-icons)
  via jsDelivr (`https://cdn.jsdelivr.net/npm/simple-icons@16.40.0/icons/<slug>.svg`).
- **Licence:** [CC0 1.0 Universal](https://creativecommons.org/publicdomain/zero/1.0/).
- **Usage:** ecosystem logos and package brand marks in `src/icons/data/` are
  normalised from these files. Raw ecosystem SVGs are kept in
  `public/icons/ecosystems/`. Regenerate with `npm run icons:fetch`.
- **Trademarks:** all icons are trademarks of their respective owners and are
  used here solely to identify the corresponding package ecosystems and
  projects. No endorsement is implied. The hand-drawn fallback glyphs for
  `vcpkg` and unrecognised ecosystems are original work under the project
  licence.

## Wordmark typeface — Manrope

- **Source:** [Manrope](https://github.com/sharanda/manrope) by Mikhail Sharanda
  and contributors, distributed with Google Fonts.
- **Licence:** [SIL Open Font License 1.1](https://openfontlicense.org/open-font-license-official-text/).
- **Usage:** the "Pig BOM" wordmark in the logo and OG image is converted to
  vector outlines. No font files are served to visitors, so the site carries no
  webfont requests; the outline data lives in `src/icons/data/brand-paths.ts`
  and `public/brand/`.

## App fonts

The application uses the visitor's system font stack; no webfonts are bundled
or fetched at runtime. If a webfont package is added to the build later, its
licence must be recorded here.

## Vulnerability data

Offline vulnerability data may be derived from OSV, NVD, GitHub Advisory
Database, RustSec, Go Vulnerability Database and other public sources. Their
licences, attribution requirements and the normalisation pipeline are
documented in [`docs/vulnerability-data.md`](docs/vulnerability-data.md).

## JavaScript dependencies

Runtime dependencies (React, Zustand, fflate, js-yaml, smol-toml,
fast-xml-parser, TanStack Virtual) are MIT/Apache-2.0 licensed; their licence
texts remain in `node_modules/` and upstream repositories as distributed.
