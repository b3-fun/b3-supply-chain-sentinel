from __future__ import annotations

import json
import signal
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

from app.b3iq_client import B3IQClient, B3IQError
from app.comparison import compare_npm, split_npm_pin
from app.config import Settings
from app.db import SentinelDB
from app.parsers import ManifestParseError
from app.presets import PRESETS
from app.risk import evaluate_case, render_markdown_report
from app.scanner import ScanOrchestrator

ROOT_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = ROOT_DIR / "static"
ROUTINE_PATH = ROOT_DIR / "routines" / "watch-deps.yaml"


class CreateScanRequest(BaseModel):
    ecosystem: str = Field(default="auto", pattern="^(npm|pypi|cargo|auto)$")
    manifest_text: str | None = Field(default=None, max_length=512_000)
    manifest_filename: str | None = Field(default=None, max_length=256)
    repo_url: str | None = Field(default=None, max_length=512)
    deep_sandbox_audit: bool = True


class CompareRequest(BaseModel):
    spec: str = Field(max_length=343)
    include_titles: bool = False


class RunRoutineRequest(BaseModel):
    system: str = Field(default="npm", pattern="^(npm|pypi|cargo|go|maven)$")
    package_name: str = Field(default="lodash", min_length=1, max_length=214)
    version: str = Field(default="4.17.15", min_length=1, max_length=128)
    project: str = Field(default="github.com/lodash/lodash", min_length=1, max_length=220)


def create_app(settings: Settings | None = None, *, b3iq_client: B3IQClient | None = None) -> FastAPI:
    cfg = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        db = SentinelDB(cfg.db_path)
        b3iq = b3iq_client or B3IQClient(cfg)
        orchestrator = ScanOrchestrator(cfg, db, b3iq)
        app.state.settings = cfg
        app.state.db = db
        app.state.b3iq = b3iq
        app.state.orchestrator = orchestrator

        # Ensure SIGTERM triggers graceful uvicorn shutdown cleanly
        prev_sigterm = None
        try:
            prev_sigterm = signal.getsignal(signal.SIGTERM)
        except ValueError:
            pass
        try:
            yield
        finally:
            await orchestrator.shutdown()
            await b3iq.close()
            db.close()
            if prev_sigterm is not None:
                try:
                    signal.signal(signal.SIGTERM, prev_sigterm)
                except (ValueError, TypeError):
                    pass

    app = FastAPI(
        title="B3 Supply Chain Sentinel",
        version=cfg.app_version,
        description="Autonomous OSS dependency, CVE, OpenSSF Scorecard, and Firecracker-isolated manifest security auditor.",
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def cache_control_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "private, no-cache"
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        return response

    # --- Health & Metadata ---

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        db_ok = app.state.db.health_check()
        return {
            "ok": db_ok,
            "app": cfg.app_name,
            "version": cfg.app_version,
            "db": "ok" if db_ok else "error",
            "model": cfg.b3iq_model,
            "demo_mode": cfg.demo_mode,
        }

    @app.get("/api/presets")
    async def get_presets() -> dict[str, Any]:
        # Example previews always use bundled metadata, even on a live deployment.
        # They never make a gateway call or create a saved comparison.
        examples = []
        for spec in ("lodash@4.17.15", "axios@0.21.1", "request@2.88.2"):
            name, version = split_npm_pin(spec)
            examples.append({
                "id": f"sample_{name}",
                "input": {"spec": spec},
                "output": await compare_npm(app.state.b3iq, name, version, demo=True),
            })
        return {
            "comparison_examples": examples,
            "presets": PRESETS,
            "demo_mode": cfg.demo_mode,
            "model": cfg.b3iq_model,
        }

    # --- Scans CRUD & Live SSE Stream ---

    @app.post("/api/scans", status_code=202)
    async def create_scan(body: CreateScanRequest) -> dict[str, Any]:
        try:
            scan = app.state.orchestrator.start_scan(
                ecosystem=body.ecosystem,
                manifest_text=body.manifest_text,
                manifest_filename=body.manifest_filename,
                repo_url=body.repo_url,
                deep_sandbox_audit=body.deep_sandbox_audit,
            )
        except ManifestParseError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        return {
            "scan": scan,
            "id": scan["id"],
            "stream_url": f"./api/scans/{scan['id']}/stream",
        }

    @app.get("/api/scans")
    async def list_scans(limit: int = 50) -> dict[str, Any]:
        return {"scans": app.state.db.list_scans(limit=limit)}

    @app.get("/api/scans/{scan_id}")
    async def get_scan(scan_id: str) -> dict[str, Any]:
        scan = app.state.db.get_scan(scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
        return {"scan": scan}

    @app.get("/api/scans/{scan_id}/stream")
    async def stream_scan(scan_id: str) -> StreamingResponse:
        if not app.state.db.get_scan(scan_id):
            raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")

        async def event_generator():
            async for ev in app.state.orchestrator.subscribe(scan_id):
                event_name = ev.get("event") or "message"
                payload = json.dumps(ev, ensure_ascii=False)
                yield f"event: {event_name}\ndata: {payload}\n\n"

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "private, no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.get("/api/scans/{scan_id}/sbom.json")
    async def export_sbom(scan_id: str) -> Response:
        scan = app.state.db.get_scan(scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
        if not scan.get("sbom"):
            raise HTTPException(status_code=409, detail="SBOM is not ready yet; scan has not completed.")
        safe_name = "".join(ch if ch.isalnum() or ch in "-_." else "-" for ch in str(scan["target_name"]))
        return JSONResponse(
            content=scan["sbom"],
            headers={
                "Content-Disposition": f'attachment; filename="{safe_name}-{scan_id}.cdx.json"',
                "Cache-Control": "private, no-cache",
            },
        )

    @app.get("/api/scans/{scan_id}/report.md")
    async def export_markdown(scan_id: str) -> PlainTextResponse:
        scan = app.state.db.get_scan(scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
        if scan.get("status") != "completed":
            raise HTTPException(status_code=409, detail="Report is only available for completed scans.")
        safe_name = "".join(ch if ch.isalnum() or ch in "-_." else "-" for ch in str(scan["target_name"]))
        md = render_markdown_report(scan)
        return PlainTextResponse(
            content=md,
            media_type="text/markdown; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_name}-{scan_id}.md"',
                "Cache-Control": "private, no-cache",
            },
        )

    @app.delete("/api/scans/{scan_id}")
    async def delete_scan(scan_id: str) -> dict[str, Any]:
        if not app.state.db.get_scan(scan_id):
            raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
        await app.state.orchestrator.cancel_scan(scan_id)
        app.state.db.delete_scan(scan_id)
        return {"deleted": True, "id": scan_id}

    # Compare npm release metadata without submitting code to the sandbox or model.
    @app.get("/api/npm-comparisons")
    async def list_comparisons() -> dict[str, Any]:
        return {"runs": app.state.db.list_routine_runs("npm-comparison", limit=12)}

    @app.post("/api/npm-comparisons")
    async def compare_package(body: CompareRequest) -> dict[str, Any]:
        started = time.perf_counter()
        try:
            name, version = split_npm_pin(body.spec)
            output = await compare_npm(
                app.state.b3iq, name, version, demo=cfg.demo_mode, include_titles=body.include_titles
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except B3IQError as exc:
            message = ("Package or release unavailable. Check the exact name and version."
                       if exc.status == 404 else "Could not confirm both releases. Try again later.")
            raise HTTPException(status_code=404 if exc.status == 404 else 502, detail=message) from exc
        run = app.state.db.record_routine_run(
            run_id=f"compare_{uuid.uuid4().hex[:12]}",
            routine_name="npm-comparison",
            input_payload={"spec": f"{name}@{version}"},
            status="completed" if output["changes"] is not None else "partial",
            output=output,
            duration_ms=round((time.perf_counter() - started) * 1000, 2),
        )
        return {"run": run}

    # --- On-demand project scorecard routine ---

    @app.get("/api/routines/watch-deps")
    async def get_watch_routine() -> dict[str, Any]:
        yaml_text = ROUTINE_PATH.read_text(encoding="utf-8") if ROUTINE_PATH.exists() else ""
        return {
            "name": "watch-deps",
            "file": "routines/watch-deps.yaml",
            "schedule": "Manual only",
            "definition": yaml_text,
            "runs": app.state.db.list_routine_runs("watch-deps", limit=20),
        }

    @app.post("/api/routines/watch-deps/run")
    async def trigger_watch_routine(body: RunRoutineRequest) -> dict[str, Any]:
        payload = body.model_dump()
        run_id = f"run_{uuid.uuid4().hex[:10]}"
        started = time.perf_counter()

        if cfg.demo_mode:
            output = {
                "system": body.system,
                "package": body.package_name,
                "checked_version": body.version,
                "latest_version": "4.17.21" if body.package_name == "lodash" else body.version,
                "is_deprecated": False,
                "advisories": ["GHSA-p6mc-m468-83gw"] if body.package_name == "lodash" and body.version == "4.17.15" else [],
                "licenses": ["MIT"],
                "scorecard_score": 4.8,
                "scorecard_date": "2026-11-15",
                "demo_mode": True,
            }
            rec = app.state.db.record_routine_run(
                run_id=run_id,
                routine_name="watch-deps",
                input_payload=payload,
                status="completed",
                output=output,
                duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
            )
            return {"run": rec}

        try:
            res = await app.state.b3iq.run_routine("watch-deps", payload, wait_s=30)
            dur = round((time.perf_counter() - started) * 1000.0, 2)
            rec = app.state.db.record_routine_run(
                run_id=str(res.get("id") or run_id),
                routine_name="watch-deps",
                input_payload=payload,
                status=str(res.get("status") or "completed"),
                output=res.get("output") if isinstance(res, dict) and "output" in res else res,
                duration_ms=dur,
            )
            return {"run": rec}
        except B3IQError as exc:
            dur = round((time.perf_counter() - started) * 1000.0, 2)
            app.state.db.record_routine_run(
                run_id=run_id,
                routine_name="watch-deps",
                input_payload=payload,
                status="failed",
                error_message=str(exc),
                duration_ms=dur,
            )
            raise HTTPException(
                status_code=exc.status if 400 <= exc.status < 600 else 502,
                detail=exc.to_dict(),
            ) from exc

    # --- Deterministic Eval Suite Endpoint ---

    @app.post("/api/eval")
    async def run_eval(payload: dict[str, Any]) -> dict[str, Any]:
        try:
            return evaluate_case(payload)
        except (ValueError, ManifestParseError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    # --- Static Frontend Assets (relative-path safe behind /sbx/... prefixes!) ---

    @app.get("/", include_in_schema=False)
    async def serve_index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html", media_type="text/html; charset=utf-8")

    @app.api_route("/b3iq-ui.css", methods=["GET", "HEAD"], include_in_schema=False)
    async def serve_b3iq_ui() -> FileResponse:
        return FileResponse(STATIC_DIR / "b3iq-ui.css", media_type="text/css; charset=utf-8")

    @app.api_route("/b3iq-controls.css", methods=["GET", "HEAD"], include_in_schema=False)
    async def b3iq_controls_css() -> FileResponse:
        return FileResponse(STATIC_DIR / "b3iq-controls.css", media_type="text/css; charset=utf-8")

    @app.api_route("/manrope.woff2", methods=["GET", "HEAD"], include_in_schema=False)
    async def serve_manrope_font() -> FileResponse:
        return FileResponse(STATIC_DIR / "manrope.woff2", media_type="font/woff2")

    @app.api_route("/geist-mono.woff2", methods=["GET", "HEAD"], include_in_schema=False)
    async def serve_geist_mono_font() -> FileResponse:
        return FileResponse(STATIC_DIR / "geist-mono.woff2", media_type="font/woff2")

    @app.api_route("/styles.css", methods=["GET", "HEAD"], include_in_schema=False)
    async def serve_styles() -> FileResponse:
        return FileResponse(STATIC_DIR / "styles.css", media_type="text/css; charset=utf-8")

    @app.api_route("/favicon.ico", methods=["GET", "HEAD"], include_in_schema=False)
    async def serve_favicon() -> Response:
        return Response(status_code=204)

    @app.api_route("/b3iq-activity.js", methods=["GET", "HEAD"], include_in_schema=False)
    async def b3iq_activity_js() -> FileResponse:
        return FileResponse(STATIC_DIR / "b3iq-activity.js", media_type="application/javascript; charset=utf-8")

    @app.api_route("/b3iq-controls.js", methods=["GET", "HEAD"], include_in_schema=False)
    async def b3iq_controls_js() -> FileResponse:
        return FileResponse(STATIC_DIR / "b3iq-controls.js", media_type="application/javascript; charset=utf-8")

    @app.api_route("/app.js", methods=["GET", "HEAD"], include_in_schema=False)
    async def serve_script() -> FileResponse:
        return FileResponse(STATIC_DIR / "app.js", media_type="application/javascript; charset=utf-8")

    return app


app = create_app()
