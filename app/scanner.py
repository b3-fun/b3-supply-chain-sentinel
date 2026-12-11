from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from app.b3iq_client import B3IQClient, B3IQError
from app.config import Settings
from app.db import SentinelDB, utc_now_iso
from app.parsers import (
    ManifestParseError,
    ParsedDependency,
    ParsedManifest,
    parse_github_url,
    parse_manifest,
)
from app.presets import DEMO_ADVISORIES, DEMO_PACKAGES, DEMO_PROJECTS
from app.risk import (
    build_cyclonedx_sbom,
    compute_sbom_diff,
    generate_upgrade_diff,
    score_package,
    summarize_scan,
)
from app.sandbox_audit import build_sandbox_inspector_script, run_static_audit_payload

PROJECT_ID_RE = re.compile(
    r"^(github\.com|gitlab\.com|bitbucket\.org)/[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$"
)
ADVISORY_ID_RE = re.compile(r"^[A-Z][A-Z0-9]{1,15}-[A-Za-z0-9-]{4,64}$")
GATEWAY_404_CODES = {"pack_not_found", "action_not_found", "route_not_found", "endpoint_not_found"}


def _is_package_not_found(exc: B3IQError) -> bool:
    code = (exc.code or "").strip().lower()
    if code in GATEWAY_404_CODES:
        return False
    detail_lower = (exc.detail or "").lower()
    if any(
        tok in detail_lower
        for tok in (
            "pack_not_found",
            "action_not_found",
            "unknown pack",
            "unknown action",
            "no such pack",
            "no such action",
        )
    ):
        return False
    if code == "not_found":
        return True
    if exc.status == 404 and code in {
        "http_404",
        "package_not_found",
        "version_not_found",
        "resource_not_found",
    }:
        return True
    return False


@dataclass
class ScanChannel:
    events: list[dict[str, Any]] = field(default_factory=list)
    subscribers: list[asyncio.Queue[dict[str, Any] | None]] = field(default_factory=list)
    done: bool = False

    def publish(self, event_type: str, data: dict[str, Any]) -> None:
        event = {
            "event": event_type,
            "ts": utc_now_iso(),
            "data": data,
        }
        self.events.append(event)
        for q in list(self.subscribers):
            q.put_nowait(event)

    def finish(self) -> None:
        self.done = True
        for q in list(self.subscribers):
            q.put_nowait(None)


class ScanOrchestrator:
    """Runs asynchronous SBOM dependency scans, streams live SSE events, and persists to SQLite."""

    def __init__(self, settings: Settings, db: SentinelDB, b3iq: B3IQClient) -> None:
        self.settings = settings
        self.db = db
        self.b3iq = b3iq
        self._channels: dict[str, ScanChannel] = {}
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self._deleted_ids: set[str] = set()

    async def cancel_scan(self, scan_id: str) -> None:
        self._deleted_ids.add(scan_id)
        task = self._tasks.pop(scan_id, None)
        if task is not None and not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        channel = self._channels.pop(scan_id, None)
        if channel is not None and not channel.done:
            channel.finish()

    async def shutdown(self) -> None:
        tasks = list(self._tasks.values())
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        for channel in self._channels.values():
            if not channel.done:
                channel.finish()

    def start_scan(
        self,
        *,
        ecosystem: str = "auto",
        manifest_text: str | None = None,
        manifest_filename: str | None = None,
        repo_url: str | None = None,
        deep_sandbox_audit: bool = True,
    ) -> dict[str, Any]:
        """Validate input synchronously, persist initial queued record, and launch async worker."""
        cleaned_repo = (repo_url or "").strip() or None
        cleaned_manifest = (manifest_text or "").strip()

        if not cleaned_repo and not cleaned_manifest:
            raise ManifestParseError("Provide either manifest_text or a public GitHub repo_url.")

        parsed_preview: ParsedManifest | None = None
        if cleaned_repo:
            gh = parse_github_url(cleaned_repo)
            source_type = "github_repo"
            target_name = f"{gh.owner}/{gh.repo}"
            initial_eco = ecosystem if ecosystem in {"npm", "pypi", "cargo"} else "auto"
            initial_filename = manifest_filename
            initial_text = ""
        else:
            parsed_preview = parse_manifest(cleaned_manifest, ecosystem=ecosystem, filename=manifest_filename)
            source_type = "manifest"
            target_name = parsed_preview.target_name
            initial_eco = parsed_preview.ecosystem
            initial_filename = parsed_preview.filename
            initial_text = parsed_preview.raw_text

        scan_id = f"scan_{uuid.uuid4().hex[:12]}"
        record = self.db.create_scan(
            scan_id=scan_id,
            ecosystem=initial_eco,
            source_type=source_type,
            target_name=target_name,
            repo_url=cleaned_repo,
            manifest_filename=initial_filename,
            manifest_text=initial_text,
            deep_sandbox_audit=deep_sandbox_audit,
            demo_mode=self.settings.demo_mode,
        )

        channel = ScanChannel()
        self._channels[scan_id] = channel
        channel.publish(
            "stage",
            {
                "stage": "queued",
                "message": f"Scan queued for {target_name}",
                "scan_id": scan_id,
            },
        )

        task = asyncio.create_task(
            self._run_scan(
                scan_id=scan_id,
                ecosystem=ecosystem,
                manifest_filename=manifest_filename,
                repo_url=cleaned_repo,
                parsed_manifest=parsed_preview,
                deep_sandbox_audit=deep_sandbox_audit,
                channel=channel,
            ),
            name=f"sentinel-scan-{scan_id}",
        )
        self._tasks[scan_id] = task
        task.add_done_callback(lambda _t: self._tasks.pop(scan_id, None))
        return record

    async def subscribe(self, scan_id: str):
        """Async generator yielding SSE events for a scan (replays history or completed DB snapshot)."""
        channel = self._channels.get(scan_id)
        if channel is not None:
            queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
            snapshot_events = list(channel.events)
            if not channel.done:
                channel.subscribers.append(queue)
            try:
                for ev in snapshot_events:
                    yield ev
                if channel.done:
                    return
                while True:
                    try:
                        ev = await asyncio.wait_for(queue.get(), timeout=15.0)
                    except asyncio.TimeoutError:
                        yield {"event": "heartbeat", "ts": utc_now_iso(), "data": {"scan_id": scan_id}}
                        continue
                    if ev is None:
                        break
                    yield ev
            finally:
                if queue in channel.subscribers:
                    channel.subscribers.remove(queue)
            return

        # Scan not active in memory — serve terminal snapshot from SQLite if present
        scan = self.db.get_scan(scan_id)
        if not scan:
            yield {"event": "error", "ts": utc_now_iso(), "data": {"message": f"Scan '{scan_id}' not found."}}
            return
        if scan["status"] == "failed":
            yield {
                "event": "error",
                "ts": utc_now_iso(),
                "data": {"scan_id": scan_id, "message": scan.get("error_message") or "Scan failed."},
            }
            return
        yield {"event": "completed", "ts": utc_now_iso(), "data": {"scan_id": scan_id, "scan": scan}}

    async def _fetch_github_manifest(
        self,
        repo_url: str,
        ecosystem_hint: str,
        trace: list[dict[str, Any]],
        channel: ScanChannel,
    ) -> ParsedManifest:
        gh = parse_github_url(repo_url)
        branches = [gh.branch] if gh.branch else ["HEAD", "main", "master"]
        if gh.subpath and gh.subpath.split("/")[-1] in {
            "package.json",
            "requirements.txt",
            "pyproject.toml",
            "Cargo.toml",
        }:
            candidate_files = [gh.subpath]
        else:
            prefix = f"{gh.subpath}/" if gh.subpath else ""
            if ecosystem_hint == "npm":
                order = ["package.json", "pyproject.toml", "requirements.txt", "Cargo.toml"]
            elif ecosystem_hint == "cargo":
                order = ["Cargo.toml", "package.json", "pyproject.toml", "requirements.txt"]
            elif ecosystem_hint == "pypi":
                order = ["pyproject.toml", "requirements.txt", "package.json", "Cargo.toml"]
            else:
                order = ["package.json", "pyproject.toml", "requirements.txt", "Cargo.toml"]
            candidate_files = [f"{prefix}{f}" for f in order]

        if self.settings.demo_mode:
            demo_pkg = json.dumps(
                {
                    "name": f"{gh.owner}/{gh.repo}",
                    "version": "1.0.0",
                    "scripts": {"postinstall": "echo demo-hook"},
                    "dependencies": {"lodash": "4.17.15", "axios": "0.21.1", "zod": "3.24.1"},
                },
                indent=2,
            )
            trace.append(
                {
                    "step": "vision_scrape",
                    "endpoint": "/v1/vision/scrape",
                    "target": f"https://raw.githubusercontent.com/{gh.owner}/{gh.repo}/HEAD/package.json",
                    "status": "demo_fixture",
                    "duration_ms": 1.0,
                }
            )
            return parse_manifest(demo_pkg, ecosystem="npm", filename="package.json")

        channel.publish(
            "stage",
            {
                "stage": "fetch_repo",
                "message": f"Fetching manifest from {gh.project_id} via B3IQ Vision (egress-isolated service)...",
            },
        )

        last_err: str | None = None
        found_branch: str | None = None
        parsed: ParsedManifest | None = None

        for branch in branches:
            for rel_path in candidate_files:
                raw_url = f"https://raw.githubusercontent.com/{gh.owner}/{gh.repo}/{branch}/{rel_path}"
                t0 = time.perf_counter()
                try:
                    res = await self.b3iq.vision_scrape(
                        raw_url,
                        formats=["raw_html", "text"],
                        only_main_content=False,
                        engine="fetch",
                    )
                    dur = round((time.perf_counter() - t0) * 1000.0, 2)
                    status_code = int(res.get("status_code") or 200)
                    body_text = (res.get("raw_html") or res.get("text") or res.get("markdown") or "").strip()
                    trace.append(
                        {
                            "step": "vision_scrape",
                            "endpoint": "/v1/vision/scrape",
                            "target": raw_url,
                            "status": f"http_{status_code}",
                            "duration_ms": dur,
                        }
                    )
                    if status_code == 200 and body_text and not body_text.startswith("404:"):
                        fname = rel_path.split("/")[-1]
                        parsed = parse_manifest(body_text, ecosystem=ecosystem_hint, filename=fname)
                        parsed.target_name = f"{gh.owner}/{gh.repo}"
                        found_branch = branch
                        break
                except (B3IQError, ManifestParseError) as exc:
                    dur = round((time.perf_counter() - t0) * 1000.0, 2)
                    last_err = str(exc)
                    trace.append(
                        {
                            "step": "vision_scrape",
                            "endpoint": "/v1/vision/scrape",
                            "target": raw_url,
                            "status": "error",
                            "detail": str(exc)[:180],
                            "duration_ms": dur,
                        }
                    )
            if parsed is not None:
                break

        if parsed is None:
            hint = f" Last upstream response: {last_err}" if last_err else ""
            raise ManifestParseError(
                f"Could not locate package.json, pyproject.toml, requirements.txt, or Cargo.toml in {gh.canonical_url}.{hint}"
            )

        # Opportunistically grab companion imperative build files (setup.py / build.rs) for static inspection
        companion = "setup.py" if parsed.ecosystem == "pypi" else ("build.rs" if parsed.ecosystem == "cargo" else None)
        if companion and found_branch:
            comp_url = f"https://raw.githubusercontent.com/{gh.owner}/{gh.repo}/{found_branch}/{companion}"
            try:
                comp_res = await self.b3iq.vision_scrape(
                    comp_url,
                    formats=["raw_html", "text"],
                    only_main_content=False,
                    engine="fetch",
                    timeout_s=12.0,
                )
                if int(comp_res.get("status_code") or 0) == 200:
                    comp_text = (comp_res.get("raw_html") or comp_res.get("text") or "").strip()
                    if comp_text and not comp_text.startswith("404:"):
                        parsed.extra_files[companion] = comp_text[:64_000]
            except B3IQError:
                pass

        return parsed

    def _pick_version(
        self,
        requested: str | None,
        default_version: str | None,
        versions: list[dict[str, Any]],
    ) -> tuple[str | None, bool]:
        if not requested:
            return default_version, False
        version_list = [str(v.get("version") or "") for v in versions if isinstance(v, dict)]
        if requested in version_list:
            return requested, False
        # Match minor/major prefix if requested was e.g. "1.0" -> "1.0.x"
        prefix = f"{requested}."
        for v in version_list:
            if v.startswith(prefix):
                return v, False
        return requested, False

    async def _query_deps_dev(
        self,
        manifest: ParsedManifest,
        trace: list[dict[str, Any]],
        channel: ScanChannel,
    ) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        """Query io.b3os/deps-dev across direct deps, priority transitive deps, advisories, and OpenSSF Scorecards."""
        direct_deps = manifest.dependencies[: self.settings.max_direct_packages]
        sem = asyncio.Semaphore(self.settings.max_concurrency)

        if self.settings.demo_mode:
            return await self._query_deps_dev_demo(manifest, direct_deps, trace, channel)

        channel.publish(
            "stage",
            {
                "stage": "deps_dev_packages",
                "message": f"Querying io.b3os/deps-dev for {len(direct_deps)} direct {manifest.ecosystem} dependencies...",
                "total": len(direct_deps),
            },
        )

        direct_results: list[dict[str, Any]] = []
        transitive_candidates: dict[tuple[str, str], int] = {}
        direct_names = {d.name.lower() for d in direct_deps}
        gateway_failures: list[B3IQError] = []
        successful_calls = 0

        async def inspect_direct(dep: ParsedDependency) -> dict[str, Any]:
            nonlocal successful_calls
            async with sem:
                entry: dict[str, Any] = {
                    "name": dep.name,
                    "ecosystem": dep.ecosystem,
                    "spec": dep.spec,
                    "resolved_version": dep.requested_version,
                    "latest_version": None,
                    "relation": "DIRECT",
                    "section": dep.section,
                    "pinned": dep.pinned,
                    "is_deprecated": False,
                    "deprecated_reason": None,
                    "published_at": None,
                    "licenses": [],
                    "project": None,
                    "source_repo": None,
                    "homepage": None,
                    "scorecard_score": None,
                    "scorecard_date": None,
                    "scorecard_checks": [],
                    "advisory_ids": [],
                    "advisories": [],
                    "direct_deps_count": 0,
                    "indirect_deps_count": 0,
                    "flags": list(dep.flags),
                    "sandbox_findings": [],
                }

                # 1. get-package
                pkg_versions: list[dict[str, Any]] = []
                try:
                    pkg_res = await self.b3iq.deps_get_package(dep.ecosystem, dep.name, limit=25)
                    successful_calls += 1
                    trace.append(
                        {
                            "step": "deps_dev_get_package",
                            "endpoint": pkg_res.endpoint,
                            "ref": pkg_res.resolved_ref,
                            "target": f"{dep.ecosystem}:{dep.name}",
                            "status": "ok",
                            "duration_ms": pkg_res.duration_ms,
                        }
                    )
                    out = pkg_res.output if isinstance(pkg_res.output, dict) else {}
                    entry["latest_version"] = out.get("default_version")
                    pkg_versions = out.get("versions") if isinstance(out.get("versions"), list) else []
                except B3IQError as exc:
                    trace.append(
                        {
                            "step": "deps_dev_get_package",
                            "endpoint": exc.endpoint,
                            "ref": "io.b3os/deps-dev/get-package@1",
                            "target": f"{dep.ecosystem}:{dep.name}",
                            "status": exc.code,
                            "detail": exc.detail[:160],
                        }
                    )
                    if _is_package_not_found(exc):
                        entry["flags"].append("not_found_on_deps_dev")
                        return entry
                    gateway_failures.append(exc)
                    entry["flags"].append(f"lookup_error:{exc.code}")
                    return entry

                chosen_version, _ = self._pick_version(
                    dep.requested_version,
                    entry["latest_version"],
                    pkg_versions,
                )
                entry["resolved_version"] = chosen_version
                if not chosen_version:
                    return entry

                # 2. get-version (fallback to default_version if requested exact version isn't indexed)
                ver_out: dict[str, Any] = {}
                try:
                    ver_res = await self.b3iq.deps_get_version(dep.ecosystem, dep.name, chosen_version)
                    successful_calls += 1
                    ver_out = ver_res.output if isinstance(ver_res.output, dict) else {}
                    trace.append(
                        {
                            "step": "deps_dev_get_version",
                            "endpoint": ver_res.endpoint,
                            "ref": ver_res.resolved_ref,
                            "target": f"{dep.ecosystem}:{dep.name}@{chosen_version}",
                            "status": "ok",
                            "duration_ms": ver_res.duration_ms,
                        }
                    )
                except B3IQError as exc:
                    if (
                        _is_package_not_found(exc)
                        and entry["latest_version"]
                        and entry["latest_version"] != chosen_version
                    ):
                        try:
                            fallback_ver = str(entry["latest_version"])
                            ver_res = await self.b3iq.deps_get_version(dep.ecosystem, dep.name, fallback_ver)
                            successful_calls += 1
                            ver_out = ver_res.output if isinstance(ver_res.output, dict) else {}
                            entry["resolved_version"] = fallback_ver
                            entry["flags"].append("resolved_to_default_version")
                        except B3IQError as exc2:
                            gateway_failures.append(exc2)
                            entry["flags"].append(f"version_lookup_error:{exc2.code}")
                            return entry
                    else:
                        if not _is_package_not_found(exc):
                            gateway_failures.append(exc)
                        entry["flags"].append(f"version_lookup_error:{exc.code}")
                        return entry

                entry["published_at"] = ver_out.get("published_at")
                entry["is_deprecated"] = bool(ver_out.get("is_deprecated"))
                entry["deprecated_reason"] = ver_out.get("deprecated_reason")
                entry["licenses"] = [str(x) for x in (ver_out.get("licenses") or []) if x]
                entry["advisory_ids"] = [
                    str(a) for a in (ver_out.get("advisories") or []) if isinstance(a, str) and ADVISORY_ID_RE.match(a)
                ]
                entry["homepage"] = ver_out.get("homepage")
                entry["source_repo"] = ver_out.get("source_repo")
                proj = ver_out.get("project")
                if isinstance(proj, str) and PROJECT_ID_RE.match(proj):
                    entry["project"] = proj

                # 3. get-dependencies
                if entry["resolved_version"]:
                    try:
                        dep_res = await self.b3iq.deps_get_dependencies(
                            dep.ecosystem, dep.name, str(entry["resolved_version"])
                        )
                        successful_calls += 1
                        dep_out = dep_res.output if isinstance(dep_res.output, dict) else {}
                        entry["direct_deps_count"] = int(dep_out.get("direct") or 0)
                        entry["indirect_deps_count"] = int(dep_out.get("indirect") or 0)
                        trace.append(
                            {
                                "step": "deps_dev_get_dependencies",
                                "endpoint": dep_res.endpoint,
                                "ref": dep_res.resolved_ref,
                                "target": f"{dep.ecosystem}:{dep.name}@{entry['resolved_version']}",
                                "status": "ok",
                                "direct": entry["direct_deps_count"],
                                "indirect": entry["indirect_deps_count"],
                                "duration_ms": dep_res.duration_ms,
                            }
                        )
                        for node in dep_out.get("dependencies") or []:
                            if not isinstance(node, dict):
                                continue
                            t_name = str(node.get("name") or "").strip()
                            t_ver = str(node.get("version") or "").strip()
                            if t_name and t_ver and t_name.lower() not in direct_names:
                                key = (t_name, t_ver)
                                transitive_candidates[key] = transitive_candidates.get(key, 0) + 1
                    except B3IQError as exc:
                        trace.append(
                            {
                                "step": "deps_dev_get_dependencies",
                                "endpoint": exc.endpoint,
                                "ref": "io.b3os/deps-dev/get-dependencies@1",
                                "target": f"{dep.ecosystem}:{dep.name}@{entry['resolved_version']}",
                                "status": exc.code,
                                "detail": exc.detail[:140],
                            }
                        )

                channel.publish(
                    "package_checked",
                    {
                        "name": entry["name"],
                        "version": entry["resolved_version"],
                        "latest": entry["latest_version"],
                        "advisories_count": len(entry["advisory_ids"]),
                        "relation": "DIRECT",
                    },
                )
                return entry

        direct_results = list(await asyncio.gather(*(inspect_direct(d) for d in direct_deps)))

        # Fail honestly if the B3IQ gateway itself was unreachable / unauthorized across all calls
        if successful_calls == 0 and gateway_failures:
            first_err = gateway_failures[0]
            raise B3IQError(
                first_err.status,
                first_err.code,
                f"Failed to query io.b3os/deps-dev via B3IQ gateway ({first_err.detail}). "
                "Verify B3IQ_API_URL / B3IQ_API_KEY or set DEMO_MODE=1 for offline preview.",
                first_err.endpoint,
            )

        # 4. Inspect top priority transitive dependencies for hidden CVEs
        top_transitive = sorted(
            transitive_candidates.items(),
            key=lambda kv: (-kv[1], kv[0][0]),
        )[: self.settings.max_transitive_checks]

        transitive_results: list[dict[str, Any]] = []
        if top_transitive:
            channel.publish(
                "stage",
                {
                    "stage": "deps_dev_transitive",
                    "message": f"Inspecting {len(top_transitive)} high-centrality transitive dependencies for hidden CVEs...",
                },
            )

            async def inspect_transitive(t_name: str, t_ver: str) -> dict[str, Any] | None:
                async with sem:
                    try:
                        ver_res = await self.b3iq.deps_get_version(manifest.ecosystem, t_name, t_ver)
                        ver_out = ver_res.output if isinstance(ver_res.output, dict) else {}
                        adv_ids = [
                            str(a)
                            for a in (ver_out.get("advisories") or [])
                            if isinstance(a, str) and ADVISORY_ID_RE.match(a)
                        ]
                        is_dep = bool(ver_out.get("is_deprecated"))
                        proj = ver_out.get("project")
                        return {
                            "name": t_name,
                            "ecosystem": manifest.ecosystem,
                            "spec": f"transitive@{t_ver}",
                            "resolved_version": t_ver,
                            "latest_version": None,
                            "relation": "INDIRECT",
                            "section": "transitive",
                            "pinned": True,
                            "is_deprecated": is_dep,
                            "deprecated_reason": ver_out.get("deprecated_reason"),
                            "published_at": ver_out.get("published_at"),
                            "licenses": [str(x) for x in (ver_out.get("licenses") or []) if x],
                            "project": proj if isinstance(proj, str) and PROJECT_ID_RE.match(proj) else None,
                            "source_repo": ver_out.get("source_repo"),
                            "homepage": ver_out.get("homepage"),
                            "scorecard_score": None,
                            "scorecard_date": None,
                            "scorecard_checks": [],
                            "advisory_ids": adv_ids,
                            "advisories": [],
                            "direct_deps_count": 0,
                            "indirect_deps_count": 0,
                            "flags": ["transitive_cve"] if adv_ids else [],
                            "sandbox_findings": [],
                        }
                    except B3IQError:
                        return None

            raw_trans = await asyncio.gather(*(inspect_transitive(n, v) for (n, v), _ in top_transitive))
            # Keep transitive deps that have advisories, deprecation, copyleft, or top 6 for visibility
            for item in raw_trans:
                if item is None:
                    continue
                if item["advisory_ids"] or item["is_deprecated"] or len(transitive_results) < 6:
                    transitive_results.append(item)

        all_packages = direct_results + transitive_results

        # 5. Fetch deduplicated advisories (CVSS v3 + CVE aliases)
        unique_advisories = sorted(
            {adv_id for p in all_packages for adv_id in p.get("advisory_ids") or []}
        )
        advisory_map: dict[str, dict[str, Any]] = {}
        if unique_advisories:
            channel.publish(
                "stage",
                {
                    "stage": "deps_dev_advisories",
                    "message": f"Resolving CVSS v3 scores and CVE aliases for {len(unique_advisories)} security advisories...",
                },
            )

            async def fetch_advisory(adv_id: str) -> None:
                async with sem:
                    try:
                        res = await self.b3iq.deps_get_advisory(adv_id)
                        out = res.output if isinstance(res.output, dict) else {}
                        advisory_map[adv_id] = {
                            "id": str(out.get("id") or adv_id),
                            "title": out.get("title") or adv_id,
                            "aliases": [str(x) for x in (out.get("aliases") or []) if x],
                            "cvss3_score": out.get("cvss3_score"),
                            "cvss3_vector": out.get("cvss3_vector"),
                            "url": out.get("url") or f"https://osv.dev/vulnerability/{adv_id}",
                        }
                        trace.append(
                            {
                                "step": "deps_dev_get_advisory",
                                "endpoint": res.endpoint,
                                "ref": res.resolved_ref,
                                "target": adv_id,
                                "status": "ok",
                                "cvss3_score": out.get("cvss3_score"),
                                "duration_ms": res.duration_ms,
                            }
                        )
                    except B3IQError as exc:
                        advisory_map[adv_id] = {
                            "id": adv_id,
                            "title": adv_id,
                            "aliases": [],
                            "cvss3_score": None,
                            "cvss3_vector": None,
                            "url": f"https://osv.dev/vulnerability/{adv_id}",
                        }
                        trace.append(
                            {
                                "step": "deps_dev_get_advisory",
                                "endpoint": exc.endpoint,
                                "ref": "io.b3os/deps-dev/get-advisory@1",
                                "target": adv_id,
                                "status": exc.code,
                            }
                        )

            await asyncio.gather(*(fetch_advisory(aid) for aid in unique_advisories))

        # 6. Fetch deduplicated OpenSSF Scorecards via get-project
        unique_projects = sorted(
            {str(p["project"]) for p in all_packages if isinstance(p.get("project"), str)}
        )
        project_map: dict[str, dict[str, Any]] = {}
        if unique_projects:
            channel.publish(
                "stage",
                {
                    "stage": "deps_dev_scorecards",
                    "message": f"Fetching OpenSSF Scorecards & maintainer signals for {len(unique_projects)} source repositories...",
                },
            )

            async def fetch_project(proj_id: str) -> None:
                async with sem:
                    try:
                        res = await self.b3iq.deps_get_project(proj_id)
                        out = res.output if isinstance(res.output, dict) else {}
                        project_map[proj_id] = out
                        trace.append(
                            {
                                "step": "deps_dev_get_project",
                                "endpoint": res.endpoint,
                                "ref": res.resolved_ref,
                                "target": proj_id,
                                "status": "ok",
                                "scorecard_score": out.get("scorecard_score"),
                                "duration_ms": res.duration_ms,
                            }
                        )
                    except B3IQError as exc:
                        trace.append(
                            {
                                "step": "deps_dev_get_project",
                                "endpoint": exc.endpoint,
                                "ref": "io.b3os/deps-dev/get-project@1",
                                "target": proj_id,
                                "status": exc.code,
                            }
                        )

            await asyncio.gather(*(fetch_project(pid) for pid in unique_projects))

        return all_packages, advisory_map, project_map

    async def _query_deps_dev_demo(
        self,
        manifest: ParsedManifest,
        direct_deps: list[ParsedDependency],
        trace: list[dict[str, Any]],
        channel: ScanChannel,
    ) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        """Explicit DEMO_MODE=1 offline fixture provider (never used in production)."""
        channel.publish(
            "stage",
            {
                "stage": "deps_dev_packages",
                "message": f"[DEMO MODE] Resolving {len(direct_deps)} dependencies from local offline fixtures...",
            },
        )
        packages: list[dict[str, Any]] = []
        advisory_map: dict[str, dict[str, Any]] = {}
        project_map: dict[str, dict[str, Any]] = {}
        seen_names = {d.name.lower() for d in direct_deps}

        for dep in direct_deps:
            fx = DEMO_PACKAGES.get((dep.ecosystem, dep.name.lower()), {})
            default_ver = fx.get("default_version") or dep.requested_version or "1.0.0"
            resolved = dep.requested_version or default_ver
            # Only attach demo advisories if version is older than default_version or deprecated
            attach_advs = (
                fx.get("advisories") or []
                if (resolved != default_ver or fx.get("is_deprecated"))
                else []
            )
            proj_id = fx.get("project")
            packages.append(
                {
                    "name": dep.name,
                    "ecosystem": dep.ecosystem,
                    "spec": dep.spec,
                    "resolved_version": resolved,
                    "latest_version": default_ver,
                    "relation": "DIRECT",
                    "section": dep.section,
                    "pinned": dep.pinned,
                    "is_deprecated": bool(fx.get("is_deprecated")),
                    "deprecated_reason": fx.get("deprecated_reason"),
                    "published_at": fx.get("default_published_at"),
                    "licenses": list(fx.get("licenses") or ["MIT"]),
                    "project": proj_id,
                    "source_repo": fx.get("source_repo"),
                    "homepage": fx.get("homepage"),
                    "scorecard_score": None,
                    "scorecard_date": None,
                    "scorecard_checks": [],
                    "advisory_ids": list(attach_advs),
                    "advisories": [],
                    "direct_deps_count": len(fx.get("deps") or []),
                    "indirect_deps_count": 0,
                    "flags": list(dep.flags),
                    "sandbox_findings": [],
                }
            )
            for aid in attach_advs:
                if aid in DEMO_ADVISORIES:
                    advisory_map[aid] = dict(DEMO_ADVISORIES[aid])
            if proj_id and proj_id in DEMO_PROJECTS:
                project_map[proj_id] = dict(DEMO_PROJECTS[proj_id])

            for tnode in fx.get("deps") or []:
                tname = tnode["name"]
                if tname.lower() in seen_names:
                    continue
                seen_names.add(tname.lower())
                tfx = DEMO_PACKAGES.get((dep.ecosystem, tname.lower()), {})
                t_advs = list(tfx.get("advisories") or [])
                packages.append(
                    {
                        "name": tname,
                        "ecosystem": dep.ecosystem,
                        "spec": f"transitive@{tnode['version']}",
                        "resolved_version": tnode["version"],
                        "latest_version": tfx.get("default_version") or tnode["version"],
                        "relation": "INDIRECT",
                        "section": "transitive",
                        "pinned": True,
                        "is_deprecated": bool(tfx.get("is_deprecated")),
                        "deprecated_reason": tfx.get("deprecated_reason"),
                        "published_at": tfx.get("default_published_at"),
                        "licenses": list(tfx.get("licenses") or ["MIT"]),
                        "project": tfx.get("project"),
                        "source_repo": tfx.get("source_repo"),
                        "homepage": tfx.get("homepage"),
                        "scorecard_score": None,
                        "scorecard_date": None,
                        "scorecard_checks": [],
                        "advisory_ids": t_advs,
                        "advisories": [],
                        "direct_deps_count": 0,
                        "indirect_deps_count": 0,
                        "flags": ["transitive_cve"] if t_advs else [],
                        "sandbox_findings": [],
                    }
                )
                for aid in t_advs:
                    if aid in DEMO_ADVISORIES:
                        advisory_map[aid] = dict(DEMO_ADVISORIES[aid])

        trace.append(
            {
                "step": "deps_dev_demo_fixtures",
                "endpoint": "/v1/actions/call",
                "ref": "io.b3os/deps-dev/*@1",
                "status": "demo_mode",
                "duration_ms": 2.0,
            }
        )
        return packages, advisory_map, project_map

    async def _run_isolated_sandbox_audit(
        self,
        *,
        scan_id: str,
        manifest: ParsedManifest,
        trace: list[dict[str, Any]],
        channel: ScanChannel,
    ) -> dict[str, Any]:
        """Spawn a zero-secret, egress:deny Firecracker base sandbox for static inspection; ALWAYS delete in finally."""
        audit_payload = {
            "ecosystem": manifest.ecosystem,
            "filename": manifest.filename,
            "scripts": manifest.scripts,
            "metadata": manifest.metadata,
            "extra_files": manifest.extra_files,
            "dependencies": [
                {
                    "name": d.name,
                    "spec": d.spec,
                    "pinned": d.pinned,
                    "flags": d.flags,
                    "section": d.section,
                }
                for d in manifest.dependencies
            ],
        }

        if self.settings.demo_mode:
            result = run_static_audit_payload(audit_payload)
            result.update(
                {
                    "sandbox_id": f"sbx_demo_{scan_id[-6:]}",
                    "template": "base",
                    "egress_mode": "deny",
                    "zero_secrets": True,
                    "zero_grant": True,
                    "deleted": True,
                    "status": "completed_demo",
                    "duration_ms": 14.0,
                }
            )
            return result

        channel.publish(
            "stage",
            {
                "stage": "sandbox_audit",
                "message": "Spawning isolated Firecracker microVM (template: base, egress: deny, 0 secrets, 0 grant) for static manifest audit...",
            },
        )

        started = time.perf_counter()
        sandbox_id: str | None = None
        deleted = False
        delete_error: str | None = None
        findings_count = 0
        sandbox_status = "error"

        try:
            sbx = await self.b3iq.create_inspector_sandbox(
                metadata={"sentinel.scan_id": scan_id, "sentinel.ecosystem": manifest.ecosystem}
            )
            sandbox_id = str(sbx.get("id") or sbx.get("sandbox_id") or "")
            if not sandbox_id:
                raise B3IQError(502, "missing_sandbox_id", "B3IQ did not return a sandbox id.", "/v1/sandboxes")

            trace.append(
                {
                    "step": "sandbox_create",
                    "endpoint": "/v1/sandboxes",
                    "sandbox_id": sandbox_id,
                    "template": "base",
                    "egress": "deny",
                    "status": "created",
                }
            )

            inspector_src = build_sandbox_inspector_script()
            await self.b3iq.write_sandbox_file(sandbox_id, "/workspace/inspector.py", inspector_src)
            await self.b3iq.write_sandbox_file(
                sandbox_id,
                "/workspace/payload.json",
                json.dumps(audit_payload, ensure_ascii=False),
            )

            exec_res = await self.b3iq.exec_sandbox(
                sandbox_id,
                ["python3", "/workspace/inspector.py", "/workspace/payload.json"],
                cwd="/workspace",
                timeout_ms=25_000,
            )
            dur = round((time.perf_counter() - started) * 1000.0, 2)
            trace.append(
                {
                    "step": "sandbox_exec",
                    "endpoint": f"/v1/sandboxes/{sandbox_id}/exec",
                    "sandbox_id": sandbox_id,
                    "exit_code": exec_res.exit_code,
                    "duration_ms": exec_res.duration_ms,
                    "status": "ok" if exec_res.exit_code == 0 else "nonzero_exit",
                }
            )

            if exec_res.exit_code != 0:
                raise B3IQError(
                    502,
                    "sandbox_exec_failed",
                    f"Inspector exited with code {exec_res.exit_code}: {exec_res.stderr[:240]}",
                    f"/v1/sandboxes/{sandbox_id}/exec",
                )

            parsed_out = json.loads(exec_res.stdout.strip() or "{}")
            raw_findings = parsed_out.get("findings")
            findings_count = (
                int(parsed_out["findings_count"])
                if isinstance(parsed_out.get("findings_count"), int)
                else len(raw_findings) if isinstance(raw_findings, list) else 0
            )
            sandbox_status = "completed"
            parsed_out.update(
                {
                    "sandbox_id": sandbox_id,
                    "template": "base",
                    "egress_mode": "deny",
                    "zero_secrets": True,
                    "zero_grant": True,
                    "status": "completed",
                    "findings_count": findings_count,
                    "duration_ms": dur,
                }
            )
            return parsed_out
        except (B3IQError, ValueError) as exc:
            dur = round((time.perf_counter() - started) * 1000.0, 2)
            trace.append(
                {
                    "step": "sandbox_audit_error",
                    "sandbox_id": sandbox_id,
                    "status": "error",
                    "detail": str(exc)[:220],
                    "duration_ms": dur,
                }
            )
            return {
                "engine": "sentinel-static-inspector-v1",
                "ecosystem": manifest.ecosystem,
                "sandbox_id": sandbox_id,
                "template": "base",
                "egress_mode": "deny",
                "zero_secrets": True,
                "zero_grant": True,
                "status": "error",
                "error": str(exc),
                "findings_count": 0,
                "findings": [],
                "duration_ms": dur,
            }
        finally:
            if sandbox_id:
                try:
                    await self.b3iq.delete_sandbox(sandbox_id)
                    deleted = True
                    trace.append(
                        {
                            "step": "sandbox_delete",
                            "endpoint": f"/v1/sandboxes/{sandbox_id}",
                            "sandbox_id": sandbox_id,
                            "status": "deleted",
                        }
                    )
                except B3IQError as exc:
                    delete_error = str(exc)
                    trace.append(
                        {
                            "step": "sandbox_delete",
                            "endpoint": f"/v1/sandboxes/{sandbox_id}",
                            "sandbox_id": sandbox_id,
                            "status": "delete_failed",
                            "detail": delete_error[:180],
                        }
                    )
            # Attach deletion guarantee status onto returned dict via channel event below
            channel.publish(
                "sandbox_complete",
                {
                    "sandbox_id": sandbox_id,
                    "egress_mode": "deny",
                    "deleted": deleted,
                    "delete_error": delete_error,
                    "findings_count": findings_count,
                    "status": sandbox_status,
                },
            )

    async def _synthesize_executive_report(
        self,
        *,
        manifest: ParsedManifest,
        summary: dict[str, Any],
        packages: list[dict[str, Any]],
        sandbox_audit: dict[str, Any] | None,
        upgrade_diff: str,
        diff: dict[str, Any] | None,
        trace: list[dict[str, Any]],
        channel: ScanChannel,
    ) -> tuple[str, str | None]:
        """Generate an executive SBOM risk report & prioritized remediation plan via b3os/default."""
        channel.publish(
            "stage",
            {
                "stage": "synthesize",
                "message": f"Synthesizing executive SBOM risk report & remediation plan with {self.settings.b3iq_model}...",
            },
        )

        top_risks = [
            {
                "name": p["name"],
                "relation": p["relation"],
                "version": p["resolved_version"] or p["spec"],
                "latest": p["latest_version"],
                "severity": p["severity"],
                "risk_score": p["risk_score"],
                "scorecard": p["scorecard_score"],
                "deprecated": p["is_deprecated"],
                "licenses": p["licenses"],
                "advisories": [
                    {
                        "id": a["id"],
                        "aliases": a.get("aliases", [])[:2],
                        "cvss3": a.get("cvss3_score"),
                        "title": a.get("title"),
                    }
                    for a in (p.get("advisories") or [])[:4]
                ],
                "flags": p.get("flags") or [],
            }
            for p in sorted(packages, key=lambda x: -float(x.get("risk_score") or 0))[:12]
        ]

        digest = {
            "target": manifest.target_name,
            "ecosystem": manifest.ecosystem,
            "filename": manifest.filename,
            "summary": summary,
            "top_risky_packages": top_risks,
            "sandbox_findings": (sandbox_audit or {}).get("findings", [])[:8],
            "sbom_diff_vs_previous": diff,
            "upgrade_diff_preview": upgrade_diff[:1600],
        }

        if self.settings.demo_mode:
            c = summary["counts"]
            report = (
                f"### Executive Risk Assessment ({manifest.target_name})\n\n"
                f"Overall risk is **{summary['risk_score']}/100 ({summary['severity'].upper()})** across "
                f"{summary['total_packages']} packages ({summary['direct_count']} direct, {summary['transitive_count']} transitive) "
                f"with **{summary['advisory_count']} known advisories** ({c['critical']} critical, {c['high']} high).\n\n"
                "### Priority Remediation Steps\n"
                "1. **Eliminate critical/high CVEs immediately**: Apply the generated manifest upgrade diff and regenerate the lockfile.\n"
                "2. **Remove risky install/build hooks**: Audit lifecycle hooks flagged by the egress-denied Firecracker inspector before running package installs in CI.\n"
                "3. **Replace deprecated packages & enforce exact pins**: Swap unmaintained libraries and enable frozen lockfile installs."
            )
            return report, None

        system_prompt = (
            "You are a principal application security engineer authoring a concise, concrete SBOM triage brief. "
            "Cite exact package names, versions, CVE/GHSA IDs, CVSS scores, OpenSSF Scorecard values, and Firecracker static findings from the supplied JSON. "
            "Never invent CVEs or versions not present in the data. "
            "Output clean Markdown with three short sections: "
            "'### Executive Risk Verdict', '### Prioritized Remediation Plan' (numbered 1..5, concrete actions), "
            "and '### Maintainer & Supply-Chain Hygiene'. Keep it under 320 words."
        )

        try:
            chat = await self.b3iq.chat_completion(
                [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": json.dumps(digest, ensure_ascii=False)},
                ],
                temperature=0.15,
                max_tokens=1100,
            )
            trace.append(
                {
                    "step": "infer_synthesis",
                    "endpoint": "/v1/infer/chat/completions",
                    "model": chat.model,
                    "duration_ms": chat.duration_ms,
                    "status": "ok",
                    "usage": chat.usage,
                }
            )
            if chat.content:
                return chat.content, None
            return "", "Model returned empty content."
        except B3IQError as exc:
            trace.append(
                {
                    "step": "infer_synthesis",
                    "endpoint": exc.endpoint,
                    "model": self.settings.b3iq_model,
                    "status": exc.code,
                    "detail": exc.detail[:200],
                }
            )
            fallback = (
                f"### Deterministic Summary (LLM Synthesis Unavailable)\n\n"
                f"Overall risk score: **{summary['risk_score']}/100 ({summary['severity'].upper()})** across "
                f"{summary['total_packages']} packages with {summary['advisory_count']} security advisories.\n\n"
                f"*Upstream inference error ({exc.code}): {exc.detail}*"
            )
            return fallback, f"{exc.code}: {exc.detail}"

    async def _run_scan(
        self,
        *,
        scan_id: str,
        ecosystem: str,
        manifest_filename: str | None,
        repo_url: str | None,
        parsed_manifest: ParsedManifest | None,
        deep_sandbox_audit: bool,
        channel: ScanChannel,
    ) -> None:
        trace: list[dict[str, Any]] = []
        try:
            self.db.update_scan_status(scan_id, status="running")

            if parsed_manifest is None and repo_url:
                manifest = await self._fetch_github_manifest(repo_url, ecosystem, trace, channel)
            elif parsed_manifest is not None:
                manifest = parsed_manifest
            else:
                raise ManifestParseError("No manifest available to scan.")

            self.db.update_scan_status(
                scan_id,
                status="running",
                ecosystem=manifest.ecosystem,
                target_name=manifest.target_name,
                manifest_filename=manifest.filename,
                manifest_text=manifest.raw_text,
                trace=trace,
            )

            channel.publish(
                "parsed",
                {
                    "ecosystem": manifest.ecosystem,
                    "filename": manifest.filename,
                    "target_name": manifest.target_name,
                    "direct_dependencies": len(manifest.dependencies),
                    "scripts_count": len(manifest.scripts),
                },
            )

            # Query deps.dev intelligence
            raw_packages, advisory_map, project_map = await self._query_deps_dev(manifest, trace, channel)

            # Isolated egress:deny Firecracker sandbox static inspection
            sandbox_audit: dict[str, Any] | None = None
            if deep_sandbox_audit:
                sandbox_audit = await self._run_isolated_sandbox_audit(
                    scan_id=scan_id,
                    manifest=manifest,
                    trace=trace,
                    channel=channel,
                )
                # Ensure deleted flag is recorded clearly on the audit object
                if "deleted" not in sandbox_audit:
                    sandbox_audit["deleted"] = any(
                        t.get("step") == "sandbox_delete" and t.get("status") == "deleted"
                        for t in trace
                    )

            # Index sandbox findings by package name
            findings_by_pkg: dict[str, list[dict[str, Any]]] = {}
            for finding in (sandbox_audit or {}).get("findings") or []:
                pname = finding.get("package")
                if isinstance(pname, str) and pname:
                    findings_by_pkg.setdefault(pname.lower(), []).append(finding)

            # Hydrate full package advisories, scorecards, sandbox findings, and deterministic scores
            final_packages: list[dict[str, Any]] = []
            for pkg in raw_packages:
                hydrated_advs = [
                    advisory_map[aid]
                    for aid in (pkg.get("advisory_ids") or [])
                    if aid in advisory_map
                ]
                proj_data = project_map.get(pkg.get("project") or "") or {}
                sc_score = proj_data.get("scorecard_score")
                sc_date = proj_data.get("scorecard_date")
                sc_checks = proj_data.get("checks") if isinstance(proj_data.get("checks"), list) else []
                pkg_findings = findings_by_pkg.get(pkg["name"].lower(), [])

                risk_score, severity, merged_flags = score_package(
                    advisories=hydrated_advs,
                    scorecard_score=float(sc_score) if isinstance(sc_score, (int, float)) else None,
                    is_deprecated=bool(pkg.get("is_deprecated")),
                    licenses=pkg.get("licenses") or [],
                    pinned=bool(pkg.get("pinned")),
                    flags=pkg.get("flags") or [],
                    sandbox_findings=pkg_findings,
                )
                pkg["advisories"] = hydrated_advs
                pkg["scorecard_score"] = float(sc_score) if isinstance(sc_score, (int, float)) else None
                pkg["scorecard_date"] = sc_date
                pkg["scorecard_checks"] = sc_checks
                pkg["sandbox_findings"] = pkg_findings
                pkg["risk_score"] = risk_score
                pkg["severity"] = severity
                pkg["flags"] = merged_flags
                pkg.pop("advisory_ids", None)
                final_packages.append(pkg)

            final_packages.sort(
                key=lambda p: (-float(p["risk_score"]), 0 if p["relation"] == "DIRECT" else 1, p["name"].lower())
            )

            summary = summarize_scan(final_packages, sandbox_audit)
            sbom = build_cyclonedx_sbom(
                scan_id=scan_id,
                target_name=manifest.target_name,
                ecosystem=manifest.ecosystem,
                packages=final_packages,
                repo_url=repo_url,
            )
            upgrade_diff = generate_upgrade_diff(manifest, final_packages)

            # Compute SBOM diff against previous completed scan of same target
            previous_scan = self.db.find_previous_scan(
                exclude_scan_id=scan_id,
                target_name=manifest.target_name,
                ecosystem=manifest.ecosystem,
                repo_url=repo_url,
            )
            sbom_diff: dict[str, Any] | None = None
            if previous_scan:
                sbom_diff = compute_sbom_diff(
                    previous_scan.get("packages") or [],
                    final_packages,
                    previous_scan_id=previous_scan["id"],
                    previous_risk_score=previous_scan.get("risk_score"),
                    current_risk_score=summary["risk_score"],
                )

            executive_report, synthesis_error = await self._synthesize_executive_report(
                manifest=manifest,
                summary=summary,
                packages=final_packages,
                sandbox_audit=sandbox_audit,
                upgrade_diff=upgrade_diff,
                diff=sbom_diff,
                trace=trace,
                channel=channel,
            )

            if scan_id in self._deleted_ids:
                return

            self.db.complete_scan(
                scan_id,
                ecosystem=manifest.ecosystem,
                target_name=manifest.target_name,
                manifest_filename=manifest.filename,
                manifest_text=manifest.raw_text,
                packages=final_packages,
                summary=summary,
                executive_report=executive_report,
                upgrade_diff=upgrade_diff,
                sbom=sbom,
                diff=sbom_diff,
                sandbox_audit=sandbox_audit,
                trace=trace,
                synthesis_error=synthesis_error,
            )

            completed_scan = self.db.get_scan(scan_id)
            if completed_scan is not None:
                channel.publish("completed", {"scan_id": scan_id, "scan": completed_scan})
        except asyncio.CancelledError:
            if scan_id not in self._deleted_ids:
                self.db.update_scan_status(
                    scan_id,
                    status="failed",
                    error_message="Scan cancelled during service shutdown.",
                    trace=trace,
                )
            raise
        except Exception as exc:
            if scan_id not in self._deleted_ids:
                err_msg = str(exc)
                self.db.update_scan_status(
                    scan_id,
                    status="failed",
                    error_message=err_msg,
                    trace=trace,
                )
                channel.publish("error", {"scan_id": scan_id, "message": err_msg})
        finally:
            self._deleted_ids.discard(scan_id)
            channel.finish()
            # Keep finished channel briefly for late SSE reconnects, then let DB serve snapshots
            asyncio.get_running_loop().call_later(60.0, self._channels.pop, scan_id, None)
