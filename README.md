# b3-supply-chain-sentinel

[![Deploy on B3IQ](https://b3iq.org/button.svg)](https://b3iq.org/deploy?repo=https://github.com/b3-fun/b3-supply-chain-sentinel)

Audit open-source dependencies for CVEs, maintainer risk, and install-time script hooks with zero external API keys.

Paste a `package.json`, `requirements.txt`, `pyproject.toml`, or `Cargo.toml`, or point it at any public GitHub repository. Sentinel queries Google Open Source Insights (`io.b3os/deps-dev`) across direct and transitive packages, runs static manifest and hook checks inside a fresh `egress: deny` Firecracker microVM, and writes an executive remediation brief, upgrade diff, and CycloneDX 1.5 SBOM to SQLite.

## Deploy in one command

```bash
npx b3iq deploy https://github.com/b3-fun/b3-supply-chain-sentinel
```

Zero external API keys are required (you do not need a GitHub, NVD, or OpenAI token). Inside B3IQ, the service authenticates to `http://127.0.0.1:7700` through its runtime grant (`spend_cap_usd: 25`), stays locked under `egress: deny`, and persists SQLite scan history on the `scans` volume at `/data/sentinel.db`.

## What runs on B3IQ

| Capability | B3IQ primitive | External keys | What it does |
|---|---|---|---|
| CVE, version, license & OpenSSF Scorecard lookups | `io.b3os/deps-dev` (`POST /v1/actions/call`) | None | Queries `get-package`, `get-version`, `get-dependencies`, `get-advisory`, and `get-project` across direct and top transitive dependencies |
| Isolated manifest & lifecycle hook inspection | `sandbox/inspector` (`template: base`, `egress: deny`) | None | Uploads a zero-dependency Python static inspector into an ephemeral Firecracker microVM with zero secrets and zero API grant; deletes the VM in `finally` |
| Public GitHub repo manifest fetch | `vision` (`POST /v1/vision/scrape`) | None | Reads `package.json`, `pyproject.toml`, `requirements.txt`, `Cargo.toml`, plus companion `setup.py` or `build.rs` files while the service itself has no direct egress |
| Executive brief & remediation ordering | `model/b3iq/default` (`POST /v1/infer/chat/completions`) | None | Summarizes CVSS exposure, OpenSSF posture, and static findings into an action plan |
| Daily package watch | `routines/watch-deps.yaml` (`0 0 7 * * *` UTC) | None | Polls a pinned package and source repo via `io.b3os/deps-dev` on a cron schedule or on demand |
| Scan history & SBOM diffs | B3IQ Volume (`scans` mounted at `/data`) | None | Stores every scan, package row, CycloneDX SBOM, and delta vs. the prior scan of the same target in SQLite WAL mode |

## What the Firecracker inspector checks

When deep sandbox audit is enabled, Sentinel claims a fresh `base` microVM (`vcpu: 1`, `memory_mib: 512`, `egress: deny`) without vault secrets or a B3IQ API grant. It uploads the manifest data and a self-contained stdlib Python script, runs static checks, collects JSON findings, and tears down the microVM in a `finally` block even if execution errors.

Checked patterns include:

- npm `preinstall`, `install`, `postinstall`, and `prepare` scripts calling `curl | sh`, `wget`, `bash -c`, `eval`, `new Function`, base64 decoders, or reading credential env vars (`AWS_SECRET`, `NPM_TOKEN`, `~/.ssh`)
- Python `--extra-index-url` dependency confusion vectors and `setup.py` `cmdclass` or `subprocess` install overrides
- Rust `build.rs` compile-time shell/network hooks and `proc-macro` crates
- Plaintext `http://` dependency URLs, unbounded `*` wildcards, unpinned git refs, and single-edit typosquat candidates against common registry names

Untrusted manifests never execute on the application host.

## Local development

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/) (or a standard virtualenv).

```bash
cp .env.example .env
# Option A: Point at a live B3IQ gateway
B3IQ_API_URL=https://control-plane.b3iq.org B3IQ_API_KEY=<your-key> \
  uv run --with fastapi --with "uvicorn[standard]" --with httpx --with pydantic \
  uvicorn app.main:app --reload --port 8000

# Option B: Offline UI preview with local fixtures
DEMO_MODE=1 uv run --with fastapi --with "uvicorn[standard]" --with httpx --with pydantic \
  uvicorn app.main:app --reload --port 8000
```

Open `http://127.0.0.1:8000`. All frontend asset paths (`./styles.css`, `./app.js`) and API calls (`./api/...`) are relative so the app works behind both root domains and `/sbx/<host>/<port>/<token>/` path prefixes.

## API reference

| Method & Path | Purpose |
|---|---|
| `GET /healthz` | Liveness and SQLite readiness check (`{"ok": true, "db": "ok"}`) |
| `GET /api/presets` | Returns built-in npm, Python (`requirements.txt`, `pyproject.toml`), and Cargo test manifests |
| `POST /api/scans` | Starts an async audit (`{ ecosystem, manifest_text?, repo_url?, deep_sandbox_audit }`) and returns `{ id, stream_url }` |
| `GET /api/scans/{id}/stream` | Server-Sent Events stream for live stage progress, package lookups, sandbox teardown, and final snapshot |
| `GET /api/scans` | Lists saved scans from SQLite |
| `GET /api/scans/{id}` | Full scan payload including packages, advisories, OpenSSF checks, sandbox audit, SBOM diff, upgrade diff, and trace |
| `GET /api/scans/{id}/sbom.json` | Downloads a CycloneDX 1.5 JSON SBOM with `purl` identifiers and CVSS ratings |
| `GET /api/scans/{id}/report.md` | Downloads a standalone Markdown audit report |
| `DELETE /api/scans/{id}` | Deletes a scan and its package rows from SQLite |
| `GET /api/routines/watch-deps` | Returns `routines/watch-deps.yaml` and recorded routine run history |
| `POST /api/routines/watch-deps/run` | Triggers `POST /v1/routines/watch-deps/runs?wait=30` on demand |
| `POST /api/eval` | Runs deterministic SBOM risk, static-audit, manifest-parsing, and SBOM-diff cases for `evals/cases.jsonl` |

## Testing & evals

Run the unit and HTTP integration test suite (includes a local mock B3IQ gateway that executes the generated Firecracker inspector script and verifies sandbox deletion on failure):

```bash
uv run --with fastapi --with uvicorn --with httpx --with pytest pytest -v
```

`b3iq.yaml` also declares the `sbom-triage` eval suite backed by `evals/cases.jsonl` against `POST /api/eval`.

## License

Apache-2.0. See [LICENSE](LICENSE).
