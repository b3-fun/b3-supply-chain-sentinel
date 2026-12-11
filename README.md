# Supply Chain Sentinel

**Keyless OSS dependency, CVE, OpenSSF Scorecard, and Firecracker-isolated manifest auditor on B3IQ.** Resolves every package through `io.b3os/deps-dev`, runs zero-egress static install-hook inspection inside a disposable Firecracker microVM (`egress: deny`), exports CycloneDX 1.5 SBOMs, and monitors watchlists via B3IQ Routines.

<p>
  <a href="https://b3iq.org/deploy?repo=https://github.com/b3-fun/b3-supply-chain-sentinel">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="./assets/deploy-on-b3iq-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="./assets/deploy-on-b3iq-light.svg">
      <img alt="Deploy on B3IQ" src="./assets/deploy-on-b3iq-dark.svg" height="38">
    </picture>
  </a>&nbsp;
  <a href="https://supply-chain-sentinel.b3iq.app">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="./assets/try-live-demo-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="./assets/try-live-demo-light.svg">
      <img alt="Try Live Demo" src="./assets/try-live-demo-dark.svg" height="38">
    </picture>
  </a>
</p>

> **Try it live:** [supply-chain-sentinel.b3iq.app](https://supply-chain-sentinel.b3iq.app) · **Browse all templates:** [b3iq.org/platform/templates](https://b3iq.org/platform/templates)

<br/>

![Supply Chain Sentinel live on B3IQ](./assets/preview.png)

### Live Walkthrough (Captured with B3IQ Render)

![Supply Chain Sentinel animated demo on supply-chain-sentinel.b3iq.app](./assets/demo.gif)

---

### Architecture

![Supply Chain Sentinel B3IQ Architecture](./assets/architecture.svg)

| B3IQ Primitive | Role in Supply Chain Sentinel | Keys Needed |
| :--- | :--- | :--- |
| **`io.b3os/deps-dev`** | Pulls package versions, advisories, CVEs, licenses, and OpenSSF Scorecard metrics | None |
| **Isolated `base` Sandbox** | Disposable Firecracker microVM (`512 MiB`, `egress: deny`) inspects `postinstall` & manifest risks | None |
| **Platform Inference** | `b3os/default` writes prioritized upgrade paths and executive SBOM remediation memos | None |
| **Routine + SQLite Volume** | `watch-deps` routine + `1 GiB` `/data` SQLite audit log + CycloneDX 1.5 SBOM export | None |

---

### Quickstart

```bash
# Deploy directly from GitHub on B3IQ (zero secrets required)
npx b3iq deploy https://github.com/b3-fun/b3-supply-chain-sentinel

# Or run locally with tests
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt pytest
.venv/bin/pytest -q
DEMO_MODE=1 .venv/bin/uvicorn app.main:app --port 8000
```

<details>
<summary><strong>API, Manifests & Evals</strong></summary>

- **Supported inputs:** `package.json`, `requirements.txt`, `pyproject.toml`, `Cargo.toml`, or direct package lists (`npm`, `pypi`, `cargo`).
- **Endpoints:** `GET /healthz`, `POST /api/scans`, `GET /api/scans/:id/stream` (SSE), `GET /api/scans/:id/sbom.json` (CycloneDX 1.5), `POST /api/eval`.
- **CI Evals:** `b3iq.yaml` runs `evals/cases.jsonl` verifying CVE/typosquat detection and risk scoring.

</details>

Apache-2.0 · Built with [B3IQ](https://b3iq.org)
