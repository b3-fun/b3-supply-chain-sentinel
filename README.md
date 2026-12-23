# Supply Chain Sentinel

Compare npm releases before you upgrade. See which advisories, licenses and deprecation notices change without running package code.

<p align="center">
  <a href="https://b3iq.org/deploy?repo=https://github.com/b3-fun/b3-supply-chain-sentinel">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="./assets/deploy-on-b3iq-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="./assets/deploy-on-b3iq-light.svg">
      <img alt="Deploy on B3IQ" src="./assets/deploy-on-b3iq-dark.svg" height="38">
    </picture>
  </a>&nbsp;&nbsp;
  <a href="https://supply-chain-sentinel.b3iq.app">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="./assets/try-live-demo-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="./assets/try-live-demo-light.svg">
      <img alt="Try Live Demo" src="./assets/try-live-demo-dark.svg" height="38">
    </picture>
  </a>
</p>

<p align="center">
  <a href="https://supply-chain-sentinel.b3iq.app"><img src="./assets/preview.png" alt="Sample comparison showing two advisories in one lodash release and none in the other" width="1040" /></a>
</p>

## Check a dependency

1. Copy the exact package and version from your lockfile, such as `@scope/name@1.2.3`. Version ranges can resolve differently.
2. On a live deployment, select **Check live** to compare the release with the registry default through deps.dev. The comparison runs no package code and uses neither a model nor a sandbox.
3. Review advisory IDs on each version, license changes and deprecation status. Missing evidence appears as unknown. Check compatibility before updating. **Recent comparisons** reopens saved data. Run the check again to refresh it.

## Run locally

From the repository root with Python 3.11 or newer, run

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt pytest
.venv/bin/python -m pytest -q
DEMO_MODE=1 DATA_DIR=./data/demo .venv/bin/python -m uvicorn app.main:app --port 8000
```

Open [localhost:8000](http://localhost:8000). **Demo mode** uses fixtures. Try `lodash@4.17.15`, `axios@0.21.1` or `request@2.88.2` with **Run demo**. The results are illustrative and may differ from current advisory data.

## Audit a project

Deploy your fork with [b3iq.yaml](./b3iq.yaml). Select **New audit** and provide a public GitHub URL or a `package.json`, `requirements.txt`, `pyproject.toml` or `Cargo.toml` manifest. Select **Run audit** to inspect dependencies and optionally check install scripts. Defaults cover up to 40 direct packages and 12 transitive checks. Choose **Compare this release** on an npm package to check its version.

The app opens with a link you share: run `b3iq app link` for one. Everyone with it sees the same saved audits and comparisons and can spend your credits. Use public package names and manifests without credentials. To let anyone in, set `access: public` in the manifest, which needs credit on your account.

## API

- Send `{"spec":"lodash@4.17.15"}` to `POST /api/npm-comparisons`. Fetch the last 12 results with `GET /api/npm-comparisons`.
- Submit a project to `POST /api/scans` and follow `GET /api/scans/{id}/stream`.
- Download a CycloneDX 1.5 SBOM from `GET /api/scans/{id}/sbom.json` or a Markdown report from `GET /api/scans/{id}/report.md`. The separate [project scorecard check](./routines/watch-deps.yaml) runs on demand.

---

Apache-2.0 · Built on [B3IQ](https://b3iq.org) · [Browse all templates](https://b3iq.org/platform/templates)
