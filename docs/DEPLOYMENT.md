# Deployment

Pig BOM is a static site. Production runs on GitHub Pages, refreshed daily by
GitHub Actions. There is no server to operate.

## Local development

```bash
npm ci
npm run dev        # http://127.0.0.1:5173/
npm test           # engine and data-pipeline unit tests
npm run build      # production build in dist/ (base path /pigbom/)
npm run preview    # serve dist/ at http://127.0.0.1:4173/pigbom/
```

The repository ships a seed vulnerability database in `public/data/vuln`, so
vulnerability matching works out of the box. Refresh it from live sources with:

```bash
npm run data:seed
```

## GitHub Pages setup (fork)

1. Fork or clone the repository and push it to GitHub.
2. Open **Settings → Pages** and set **Source** to **GitHub Actions**.
3. Open **Settings → Actions → General → Workflow permissions** and allow
   **Read and write permissions** so the sync workflow can publish the database
   release asset. Allow GitHub Actions to create pull requests is not required.
4. Run the **Deploy** workflow once (`Actions → Deploy → Run workflow`). The site
   is published at `https://<owner>.github.io/<repo>/`.
5. The **Sync vulnerability data** workflow runs daily at 03:17 UTC, publishes a
   fresh database as the `vuln-db` release asset, and automatically triggers a
   new deployment. Trigger it manually from the Actions tab at any time.

If Pages is served from a custom domain or the repository is not named `pigbom`,
add a **repository variable** (Settings → Secrets and variables → Actions →
Variables) named `VITE_BASE` with the deployment base path, e.g. `/` for a
custom domain or `/my-repo/` for a differently named repository. The deploy
workflow forwards it to `npm run build`; the production default is `/pigbom/`.
`VITE_BASE` is read from the environment during the build, so set it on the
build command rather than in `.env.production`.

## Secrets

| Name | Required | Purpose |
| --- | --- | --- |
| `NVD_API_KEY` | No | Raises NVD API rate limits during the daily sync. |
| `GITHUB_TOKEN` | automatic | Publishes the database release asset and deploys Pages. |

These are provided as GitHub Actions secrets and are never written into build
output, logs or the repository.

## How the two workflows fit together

```
sync-vulns.yml  (daily / manual)
  ├─ collect + normalize + shard the database
  ├─ publish release asset: vuln-db / vuln-db.tar.gz
  └─ triggers deploy.yml on success
deploy.yml
  ├─ npm ci && npm test
  ├─ download latest vuln-db release asset (falls back to committed seed)
  ├─ npm run build
  └─ upload Pages artifact + deploy
```

A push to `main` also triggers `deploy.yml`; it always picks up the latest
published database, so the site is current after either workflow.

## Data size and limits

The database is sharded by ecosystem and package-name bucket. The deploy workflow
removes the committed seed before extracting the published database into
`public/data/vuln`. Target full size is under 80 MB uncompressed; each shard is a
small JSON file fetched lazily by the browser only when a scanned BOM contains a
package from that bucket.
