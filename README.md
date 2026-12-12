<p align="center">
  <img src="./assets/hero-banner.png" alt="Supply Chain Sentinel on B3IQ" width="880" />
</p>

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
  <a href="https://supply-chain-sentinel.b3iq.app"><b>Live App</b></a> &middot;
  <a href="#live-walkthrough">Demo</a> &middot;
  <a href="#architecture">Architecture</a> &middot;
  <a href="#b3iq-vs-diy-stack">B3IQ vs. DIY</a> &middot;
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="https://b3iq.org/platform/templates">All Templates</a>
</p>

Paste a `package.json`, `requirements.txt`, `pyproject.toml`, or `Cargo.toml` to resolve CVEs, licenses, and OpenSSF Scorecards through `io.b3os/deps-dev`. A disposable `egress: deny` Firecracker VM inspects install hooks statically, exports a CycloneDX 1.5 SBOM, and tracks watchlists via B3IQ Routines.

<p align="center">
  <img src="./assets/preview.png" alt="Supply Chain Sentinel live on B3IQ" width="880" />
</p>

## Live Walkthrough

<p align="center">
  <img src="./assets/demo.gif" alt="Supply Chain Sentinel animated walkthrough on supply-chain-sentinel.b3iq.app" width="880" />
</p>

<p align="center"><em>Auditing a dependency manifest for CVEs and install-hook risks inside Firecracker on supply-chain-sentinel.b3iq.app.</em></p>

## Architecture

<p align="center">
  <img src="./assets/architecture.png" alt="Supply Chain Sentinel B3IQ architecture" width="880" />
</p>

<p align="center"><em>Zero-egress static manifest auditing paired with keyless deps.dev advisories and CycloneDX 1.5 export.</em></p>

## B3IQ vs. DIY Stack

<p align="center">
  <img src="./assets/stack-comparison.png" alt="B3IQ vs. DIY Stack — Supply Chain Sentinel" width="880" />
</p>

<p align="center"><em>Right-sized 512 MiB B3IQ service with Qwen 3.5 9B FP8 token parity (Dec 2026 list prices; solo hobby free tiers differ). Methodology and raw JSON in <a href="https://github.com/b3-fun/b3-platform-benchmarks">b3-fun/b3-platform-benchmarks</a>.</em></p>

<details>
<summary><strong>View full 3-tier cost breakdown (Solo / Team / Scale)</strong></summary>

<br/>

| Stack | Vendors | External Keys | Solo (100/mo) | Team (1,000/mo · 4 devs) | Scale (10,000/mo · 5 devs) |
| :--- | :---: | :---: | ---: | ---: | ---: |
| **B3IQ Platform** (`512 MiB` · `b3iq.yaml`) | **1** | **0** | `$6.05` | **`$10.45`** | `$54.38` |
| **Vercel + Turso + Browserless + OpenRouter** | 4 | 3 | `$0.14` | `$135.40` | `$168.00` |
| **Railway + E2B + Browserless + OpenRouter** | 4 | 3 | `$5.14` | `$196.56` | `$210.62` |

</details>

## Quickstart

```bash
# Deploy directly from GitHub on B3IQ (zero secrets required)
npx b3iq deploy https://github.com/b3-fun/b3-supply-chain-sentinel

# Local tests & offline demo
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt pytest
.venv/bin/pytest -q
DEMO_MODE=1 .venv/bin/uvicorn app.main:app --port 8000
```

<details>
<summary><strong>Supported manifests, API & CI evals</strong></summary>

<br/>

- **Supported inputs:** `package.json`, `requirements.txt`, `pyproject.toml`, `Cargo.toml`, or direct package lists (`npm`, `pypi`, `cargo`).
- **Endpoints:** `GET /healthz`, `POST /api/scans`, `GET /api/scans/:id/stream` (SSE), `GET /api/scans/:id/sbom.json` (CycloneDX 1.5), `POST /api/eval`.
- **Watchlists:** `watch-deps` routine plus `1 GiB` `/data` SQLite audit log.
- **CI evals:** `b3iq.yaml` runs `evals/cases.jsonl` verifying CVE, typosquat, and risk scoring accuracy.

</details>

---

Apache-2.0 · Built on [B3IQ](https://b3iq.org) · [Browse all templates](https://b3iq.org/platform/templates)
