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

## App fonts — Inter and JetBrains Mono

- **Sources:** [Inter](https://github.com/rsms/inter) by The Inter Project
  Authors, and [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) by
  JetBrains, distributed through the
  [`@fontsource-variable`](https://fontsource.org) packages.
- **Licence:** [SIL Open Font License 1.1](https://openfontlicense.org/open-font-license-official-text/).
- **Usage:** variable webfont files are bundled into the build and served from
  the site origin (no third-party font requests). They are imported in
  `src/main.tsx` from `@fontsource-variable/inter` and
  `@fontsource-variable/jetbrains-mono`; the OFL text ships with those packages
  and is reproduced at build time by npm's licence files.

## Vulnerability data

Offline vulnerability data may be derived from OSV, NVD, GitHub Advisory
Database, RustSec, Go Vulnerability Database and other public sources. Their
licences, attribution requirements and the normalisation pipeline are
documented in [`docs/vulnerability-data.md`](docs/vulnerability-data.md).

## JavaScript dependencies

Runtime dependencies are permissively licensed: React and React DOM (MIT),
Zustand (MIT), fflate (MIT), `yaml` (ISC), `smol-toml` (BSD-3-Clause),
`fast-xml-parser` (MIT) and `@tanstack/react-virtual` (MIT). Their licence
texts remain in `node_modules/` and upstream repositories as distributed.
Development-only tooling (Vite, TypeScript, Tailwind CSS, Vitest,
Playwright Core) is likewise MIT/ISC/Apache-2.0 licensed.
