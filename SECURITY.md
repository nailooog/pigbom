# Security policy

## Reporting a vulnerability

Report suspected vulnerabilities privately through GitHub's
[security advisory](https://github.com/nailooog/pigbom/security/advisories/new)
feature. Please do not open a public issue for undisclosed vulnerabilities.
Include the affected version, a reproduction, and the impact you observed.
Reports are acknowledged within 72 hours.

## Threat model

Pig BOM is a static, client-side application. Uploaded files, extracted
archives and generated bills of materials never leave the browser: the only
network requests are reads of the public vulnerability database shipped with
the site.

The application treats all uploaded content as hostile input:

- archives are parsed with bounded memory, file-count and byte limits;
- path traversal (zip-slip), absolute paths and symlinks are rejected;
- advisory text and package metadata are rendered as text, never as HTML;
- exporters generate files locally with `Blob` downloads and no remote calls;
- no credentials, API keys or analytics are bundled into the client.

The only server-side component is the daily GitHub Actions crawler that
builds the vulnerability database. Secrets (`NVD_API_KEY`, `GITHUB_TOKEN`) are
provided through GitHub Actions secrets and are never written to artifacts,
logs or the repository.

## Scope

- `src/` client application, `scripts/` crawler and database builders,
  `.github/workflows/` automation.
- Reports about incorrect or missing vulnerability data should reference the
  upstream advisory; data corrections are welcome as pull requests.

## Supported versions

The project is continuously deployed from `main`; only the current deployment
is supported.
