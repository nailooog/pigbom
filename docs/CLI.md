# Command-line interface

Pig BOM ships a Node.js CLI that runs the exact same scanning, dependency
resolution, SBOM export and vulnerability-matching engines as the web app, with
no browser involved. Scanning is local; the only network access is reading the
public vulnerability database (and `pigbom db update` downloading its release
asset).

## Build and install

```bash
npm ci
npm run cli:build                 # produces dist-cli/pigbom.mjs
node dist-cli/pigbom.mjs --help
npm link                          # optional: adds a global `pigbom` command
```

`npm run cli -- <args>` builds on demand when sources changed and then runs the
CLI, which is convenient during development:

```bash
npm run cli -- --help
npm run cli -- scan ./my-project
```

Requires Node.js 22.12 or newer (same as the web app toolchain).

## Commands

```
pigbom scan <path...> [options]     Scan directories, archives or manifest files
pigbom <path...> [options]          Shorthand for "pigbom scan"
pigbom db update [--force]          Download the published offline vulnerability DB
pigbom db info                      Show the active vulnerability database
pigbom db path                      Print the active database source
pigbom --version | --help
```

Inputs may be:

- a project directory (recursively discovers manifests/lockfiles; skips `.git`,
  `node_modules`, virtualenvs and build-output folders by default),
- a `.zip`, `.tar`, `.tar.gz`/`.tgz` archive,
- one or more manifest files (`package-lock.json`, `requirements.txt`, …).

Multiple inputs are merged into a single BOM. `--include-installed` also scans
installed trees (`node_modules`, virtualenvs) as a fallback when no lockfile is
present.

## Scan options

| Option | Description |
| --- | --- |
| `-f, --format <text\|json\|cyclonedx\|spdx\|csv>` | Output format (default `text`). `json` contains the full BOM **and** vulnerability matches. |
| `-o, --output <file>` | Write output to a file; parent directories are created. |
| `--no-vuln` | Skip vulnerability matching entirely. |
| `--fail-on <critical\|high\|medium\|low\|info\|any>` | Exit with code 3 when a matching vulnerability is at or above the level. Useful in CI. |
| `--no-dev` | Exclude development dependencies. |
| `--include-installed` | Also scan installed package trees. |
| `--offline` | Never use the network: requires a local database. |
| `--db <dir\|url>` | Use a specific database directory or URL. |
| `--max-files <n>`, `--max-bytes <n>`, `--max-components <n>` | Lower the extraction/component caps. |
| `--quiet` | Suppress progress on stderr. |
| `--verbose` | Print collection details and warnings on stderr. |

## Vulnerability database resolution

The CLI resolves the database in this order:

1. `--db <dir|url>` if provided (a local directory is served through a
   loopback HTTP server so the same shard client runs unchanged),
2. the cached copy installed by `pigbom db update`
   (`$PIGBOM_CACHE_DIR` or `~/.cache/pigbom/vuln-db`),
3. with `--offline`, the committed seed database in a repository checkout
   (about 3.5k curated advisories),
4. otherwise the daily published database at
   `https://nailooog.github.io/pigbom/data/vuln/`.

For fully offline, full-database scans:

```bash
pigbom db update      # downloads the latest vuln-db release asset once
pigbom db info        # shows generatedAt, advisory count and source feeds
pigbom scan ./project --offline
```

The release asset is produced by the daily **Sync vulnerability data** workflow.
If it does not exist yet, `db update` explains how to run that workflow or use
the committed seed database. `PIGBOM_CACHE_DIR` overrides the cache location.

## Exit codes

| Code | Meaning |
| ---: | --- |
| 0 | Success. |
| 1 | Runtime failure (unreadable path, corrupt archive, database error, …). |
| 2 | Invalid command-line usage. |
| 3 | `--fail-on` threshold reached. |

## Examples

```bash
# Human-readable summary + top advisories
pigbom scan ./my-service

# Machine-readable BOM + every vulnerability match
pigbom scan ./repo -f json -o pigbom-report.json

# Standard SBOM exports
pigbom scan ./repo --no-vuln -f cyclonedx -o sbom.cdx.json
pigbom scan ./repo --no-vuln -f spdx -o sbom.spdx.json
pigbom scan ./repo --no-vuln -f csv -o components.csv

# Fail a CI job when high or critical vulnerabilities are found
pigbom scan . --offline --fail-on high

# Scan an archive with a specific database directory
pigbom scan build.zip --db ./public/data/vuln

# Diagnose database state
pigbom db path
pigbom db info
```

## CI integration

```yaml
- uses: actions/checkout@v4
- uses: actions/setup-node@v4
  with:
    node-version: 22
- run: npm ci && npm run cli:build
- run: node dist-cli/pigbom.mjs scan . --fail-on high --offline
```

`npm run cli:smoke` runs the repository's own CLI smoke test against the bundled
demo project and is executed by CI on every push.

## Notes and limitations

- Directory scans read only manifest-like files; archives are opened through
  file-backed blobs so large uploads are not copied into memory twice.
- `node_modules`/virtualenv scanning is opt-in (`--include-installed`) and
  bounded by the same caps as the web app.
- Output is English like the CLI help; the web UI remains fully localized.
- The CLI does not include the browser's on-device translation feature.
