# Supply Chain Sentinel

**Autonomous OSS dependency, CVE, OpenSSF Scorecard, and Firecracker-isolated manifest security auditor on B3IQ — zero external API keys.**

Paste a `package.json`, `requirements.txt`, `pyproject.toml`, or `Cargo.toml`, or enter any public GitHub repo URL. Sentinel resolves direct and transitive advisories via `io.b3os/deps-dev`, runs static lifecycle-hook and typosquat checks inside a fresh `egress: deny` Firecracker microVM, and persists CycloneDX 1.5 SBOMs, upgrade diffs, and executive briefs in SQLite.

<a href="https://b3iq.org/deploy?repo=https://github.com/b3-fun/b3-supply-chain-sentinel">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/deploy-on-b3iq-light.svg">
    <source media="(prefers-color-scheme: light)" srcset="./assets/deploy-on-b3iq-dark.svg">
    <img alt="Deploy on B3IQ" src="./assets/deploy-on-b3iq-dark.svg" height="36">
  </picture>
</a>

---

### Architecture

![Supply Chain Sentinel B3IQ Architecture](./assets/architecture.svg)

| B3IQ Primitive | Role in Supply Chain Sentinel | Keys Needed |
| :--- | :--- | :--- |
| **`io.b3os/deps-dev`** | `POST /v1/actions/call` resolves versions, licenses, CVSS v3 advisories, transitive graphs, and OpenSSF Scorecards | None |
| **`sandbox/inspector`** | Fresh `base` microVM (`1 vCPU`, `512 MiB`, `egress: deny`, `0` secrets) audits hooks/typosquats and deletes in `finally` | None |
| **Vision Scrape** | `POST /v1/vision/scrape` fetches manifests (`package.json`, `Cargo.toml`, `setup.py`, `build.rs`) while service stays `egress: deny` | None |
| **Platform Inference** | `b3os/default` writes prioritized remediation plans grounded in verified CVEs and Scorecard checks | None |
| **Scheduled Routine** | `routines/watch-deps.yaml` checks pinned packages daily at `07:00 UTC` (or on demand from the UI) | None |
| **Persistent Volume** | `1 GiB` SQLite WAL volume at `/data/sentinel.db` stores scan history, CycloneDX 1.5 SBOMs, and scan-to-scan diffs | None |

---

### Quickstart

```bash
# Deploy directly from GitHub on B3IQ (zero external secrets)
npx b3iq deploy https://github.com/b3-fun/b3-supply-chain-sentinel

# Run tests locally
uv run --python 3.12 --with-requirements requirements.txt --with pytest pytest -q

# Local preview (live gateway or offline DEMO_MODE=1)
DEMO_MODE=1 uv run --python 3.12 --with-requirements requirements.txt uvicorn app.main:app --port 8000
```

<details>
<summary><strong>API, Static Audit Rules &amp; Evals</strong></summary>

- **Static inspector checks:** npm `preinstall`/`install`/`postinstall` shell pipes and credential exfil, PyPI `--extra-index-url` dependency confusion &amp; `setup.py` `cmdclass`/`subprocess`, Cargo `build.rs` shell/network hooks, plaintext `http://` deps, wildcards, unpinned git refs, and Damerau-Levenshtein typosquat candidates.
- **Endpoints:** `GET /healthz`, `GET /api/presets`, `POST /api/scans`, `GET /api/scans/{id}/stream` (SSE), `GET /api/scans/{id}/sbom.json`, `GET /api/scans/{id}/report.md`, `POST /api/routines/watch-deps/run`, `POST /api/eval`.
- **Evals:** `b3iq.yaml` wires `evals/cases.jsonl` to `POST /api/eval` (`sbom-triage`).

</details>

Apache-2.0 · Built with [B3IQ](https://b3iq.org)
