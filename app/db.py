from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _json_dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _json_loads(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except ValueError:
        return default


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT,
    status TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    source_type TEXT NOT NULL,
    target_name TEXT NOT NULL,
    repo_url TEXT,
    manifest_filename TEXT,
    manifest_text TEXT NOT NULL,
    deep_sandbox_audit INTEGER NOT NULL DEFAULT 1,
    risk_score REAL NOT NULL DEFAULT 0,
    severity TEXT NOT NULL DEFAULT 'pending',
    avg_scorecard REAL,
    total_packages INTEGER NOT NULL DEFAULT 0,
    direct_count INTEGER NOT NULL DEFAULT 0,
    transitive_count INTEGER NOT NULL DEFAULT 0,
    advisory_count INTEGER NOT NULL DEFAULT 0,
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count INTEGER NOT NULL DEFAULT 0,
    medium_count INTEGER NOT NULL DEFAULT 0,
    low_count INTEGER NOT NULL DEFAULT 0,
    clean_count INTEGER NOT NULL DEFAULT 0,
    summary_json TEXT,
    executive_report TEXT,
    upgrade_diff TEXT,
    sbom_json TEXT,
    diff_json TEXT,
    sandbox_audit_json TEXT,
    trace_json TEXT,
    error_message TEXT,
    synthesis_error TEXT,
    demo_mode INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target_name, ecosystem, created_at DESC);

CREATE TABLE IF NOT EXISTS scan_packages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    name TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    spec TEXT NOT NULL,
    resolved_version TEXT,
    latest_version TEXT,
    relation TEXT NOT NULL DEFAULT 'DIRECT',
    section TEXT NOT NULL DEFAULT 'dependencies',
    pinned INTEGER NOT NULL DEFAULT 0,
    is_deprecated INTEGER NOT NULL DEFAULT 0,
    deprecated_reason TEXT,
    published_at TEXT,
    licenses_json TEXT,
    project TEXT,
    source_repo TEXT,
    homepage TEXT,
    scorecard_score REAL,
    scorecard_date TEXT,
    scorecard_checks_json TEXT,
    advisories_json TEXT,
    direct_deps_count INTEGER NOT NULL DEFAULT 0,
    indirect_deps_count INTEGER NOT NULL DEFAULT 0,
    risk_score REAL NOT NULL DEFAULT 0,
    severity TEXT NOT NULL DEFAULT 'clean',
    flags_json TEXT,
    sandbox_findings_json TEXT,
    FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scan_packages_scan_id ON scan_packages(scan_id);

CREATE TABLE IF NOT EXISTS routine_runs (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    routine_name TEXT NOT NULL,
    input_json TEXT NOT NULL,
    status TEXT NOT NULL,
    output_json TEXT,
    error_message TEXT,
    duration_ms REAL NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_routine_runs_created_at ON routine_runs(created_at DESC);
"""


class SentinelDB:
    """Thread-safe SQLite store (WAL mode, synchronous=NORMAL) persisted on a B3IQ Volume."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.executescript(SCHEMA_SQL)

    def health_check(self) -> bool:
        with self._lock:
            row = self._conn.execute("SELECT 1 AS ok;").fetchone()
            return bool(row and row["ok"] == 1)

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except sqlite3.Error:
                pass
            self._conn.close()

    def create_scan(
        self,
        *,
        scan_id: str,
        ecosystem: str,
        source_type: str,
        target_name: str,
        repo_url: str | None,
        manifest_filename: str | None,
        manifest_text: str,
        deep_sandbox_audit: bool,
        demo_mode: bool = False,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO scans (
                    id, created_at, updated_at, status, ecosystem, source_type,
                    target_name, repo_url, manifest_filename, manifest_text,
                    deep_sandbox_audit, demo_mode, trace_json
                ) VALUES (?, ?, ?, 'queued', ?, ?, ?, ?, ?, ?, ?, ?, '[]')
                """,
                (
                    scan_id,
                    now,
                    now,
                    ecosystem,
                    source_type,
                    target_name,
                    repo_url,
                    manifest_filename,
                    manifest_text,
                    1 if deep_sandbox_audit else 0,
                    1 if demo_mode else 0,
                ),
            )
        return self.get_scan(scan_id) or {}

    def update_scan_status(
        self,
        scan_id: str,
        *,
        status: str,
        ecosystem: str | None = None,
        target_name: str | None = None,
        manifest_filename: str | None = None,
        manifest_text: str | None = None,
        error_message: str | None = None,
        trace: list[dict[str, Any]] | None = None,
    ) -> None:
        now = utc_now_iso()
        fields = ["status = ?", "updated_at = ?"]
        values: list[Any] = [status, now]
        if ecosystem is not None:
            fields.append("ecosystem = ?")
            values.append(ecosystem)
        if target_name is not None:
            fields.append("target_name = ?")
            values.append(target_name)
        if manifest_filename is not None:
            fields.append("manifest_filename = ?")
            values.append(manifest_filename)
        if manifest_text is not None:
            fields.append("manifest_text = ?")
            values.append(manifest_text)
        if error_message is not None:
            fields.append("error_message = ?")
            values.append(error_message)
        if trace is not None:
            fields.append("trace_json = ?")
            values.append(_json_dumps(trace))
        if status in {"completed", "failed"}:
            fields.append("completed_at = ?")
            values.append(now)
        values.append(scan_id)
        with self._lock:
            self._conn.execute(
                f"UPDATE scans SET {', '.join(fields)} WHERE id = ?",
                values,
            )

    def complete_scan(
        self,
        scan_id: str,
        *,
        ecosystem: str,
        target_name: str,
        manifest_filename: str | None,
        manifest_text: str,
        packages: list[dict[str, Any]],
        summary: dict[str, Any],
        executive_report: str,
        upgrade_diff: str,
        sbom: dict[str, Any],
        diff: dict[str, Any] | None,
        sandbox_audit: dict[str, Any] | None,
        trace: list[dict[str, Any]],
        synthesis_error: str | None = None,
    ) -> None:
        now = utc_now_iso()
        counts = summary.get("counts") or {}
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                exists = self._conn.execute("SELECT 1 FROM scans WHERE id = ?", (scan_id,)).fetchone()
                if not exists:
                    self._conn.execute("ROLLBACK")
                    return
                self._conn.execute("DELETE FROM scan_packages WHERE scan_id = ?", (scan_id,))
                for pkg in packages:
                    self._conn.execute(
                        """
                        INSERT INTO scan_packages (
                            scan_id, name, ecosystem, spec, resolved_version, latest_version,
                            relation, section, pinned, is_deprecated, deprecated_reason,
                            published_at, licenses_json, project, source_repo, homepage,
                            scorecard_score, scorecard_date, scorecard_checks_json,
                            advisories_json, direct_deps_count, indirect_deps_count,
                            risk_score, severity, flags_json, sandbox_findings_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            scan_id,
                            pkg["name"],
                            pkg["ecosystem"],
                            pkg.get("spec") or "",
                            pkg.get("resolved_version"),
                            pkg.get("latest_version"),
                            pkg.get("relation") or "DIRECT",
                            pkg.get("section") or "dependencies",
                            1 if pkg.get("pinned") else 0,
                            1 if pkg.get("is_deprecated") else 0,
                            pkg.get("deprecated_reason"),
                            pkg.get("published_at"),
                            _json_dumps(pkg.get("licenses") or []),
                            pkg.get("project"),
                            pkg.get("source_repo"),
                            pkg.get("homepage"),
                            pkg.get("scorecard_score"),
                            pkg.get("scorecard_date"),
                            _json_dumps(pkg.get("scorecard_checks") or []),
                            _json_dumps(pkg.get("advisories") or []),
                            int(pkg.get("direct_deps_count") or 0),
                            int(pkg.get("indirect_deps_count") or 0),
                            float(pkg.get("risk_score") or 0.0),
                            pkg.get("severity") or "clean",
                            _json_dumps(pkg.get("flags") or []),
                            _json_dumps(pkg.get("sandbox_findings") or []),
                        ),
                    )
                self._conn.execute(
                    """
                    UPDATE scans SET
                        updated_at = ?,
                        completed_at = ?,
                        status = 'completed',
                        ecosystem = ?,
                        target_name = ?,
                        manifest_filename = ?,
                        manifest_text = ?,
                        risk_score = ?,
                        severity = ?,
                        avg_scorecard = ?,
                        total_packages = ?,
                        direct_count = ?,
                        transitive_count = ?,
                        advisory_count = ?,
                        critical_count = ?,
                        high_count = ?,
                        medium_count = ?,
                        low_count = ?,
                        clean_count = ?,
                        summary_json = ?,
                        executive_report = ?,
                        upgrade_diff = ?,
                        sbom_json = ?,
                        diff_json = ?,
                        sandbox_audit_json = ?,
                        trace_json = ?,
                        synthesis_error = ?,
                        error_message = NULL
                    WHERE id = ?
                    """,
                    (
                        now,
                        now,
                        ecosystem,
                        target_name,
                        manifest_filename,
                        manifest_text,
                        float(summary.get("risk_score") or 0.0),
                        str(summary.get("severity") or "clean"),
                        summary.get("avg_scorecard"),
                        int(summary.get("total_packages") or len(packages)),
                        int(summary.get("direct_count") or 0),
                        int(summary.get("transitive_count") or 0),
                        int(summary.get("advisory_count") or 0),
                        int(counts.get("critical") or 0),
                        int(counts.get("high") or 0),
                        int(counts.get("medium") or 0),
                        int(counts.get("low") or 0),
                        int(counts.get("clean") or 0),
                        _json_dumps(summary),
                        executive_report,
                        upgrade_diff,
                        _json_dumps(sbom),
                        _json_dumps(diff) if diff is not None else None,
                        _json_dumps(sandbox_audit) if sandbox_audit is not None else None,
                        _json_dumps(trace),
                        synthesis_error,
                        scan_id,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def find_previous_scan(
        self,
        *,
        exclude_scan_id: str,
        target_name: str,
        ecosystem: str,
        repo_url: str | None = None,
    ) -> dict[str, Any] | None:
        with self._lock:
            if repo_url:
                row = self._conn.execute(
                    """
                    SELECT id FROM scans
                    WHERE id != ? AND status = 'completed'
                      AND (repo_url = ? OR (target_name = ? AND ecosystem = ?))
                    ORDER BY created_at DESC LIMIT 1
                    """,
                    (exclude_scan_id, repo_url, target_name, ecosystem),
                ).fetchone()
            else:
                row = self._conn.execute(
                    """
                    SELECT id FROM scans
                    WHERE id != ? AND status = 'completed'
                      AND target_name = ? AND ecosystem = ?
                    ORDER BY created_at DESC LIMIT 1
                    """,
                    (exclude_scan_id, target_name, ecosystem),
                ).fetchone()
        if not row:
            return None
        return self.get_scan(row["id"])

    def _hydrate_package(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "name": row["name"],
            "ecosystem": row["ecosystem"],
            "spec": row["spec"],
            "resolved_version": row["resolved_version"],
            "latest_version": row["latest_version"],
            "relation": row["relation"],
            "section": row["section"],
            "pinned": bool(row["pinned"]),
            "is_deprecated": bool(row["is_deprecated"]),
            "deprecated_reason": row["deprecated_reason"],
            "published_at": row["published_at"],
            "licenses": _json_loads(row["licenses_json"], []),
            "project": row["project"],
            "source_repo": row["source_repo"],
            "homepage": row["homepage"],
            "scorecard_score": row["scorecard_score"],
            "scorecard_date": row["scorecard_date"],
            "scorecard_checks": _json_loads(row["scorecard_checks_json"], []),
            "advisories": _json_loads(row["advisories_json"], []),
            "direct_deps_count": row["direct_deps_count"],
            "indirect_deps_count": row["indirect_deps_count"],
            "risk_score": row["risk_score"],
            "severity": row["severity"],
            "flags": _json_loads(row["flags_json"], []),
            "sandbox_findings": _json_loads(row["sandbox_findings_json"], []),
        }

    def _hydrate_scan_summary(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "completed_at": row["completed_at"],
            "status": row["status"],
            "ecosystem": row["ecosystem"],
            "source_type": row["source_type"],
            "target_name": row["target_name"],
            "repo_url": row["repo_url"],
            "manifest_filename": row["manifest_filename"],
            "deep_sandbox_audit": bool(row["deep_sandbox_audit"]),
            "risk_score": row["risk_score"],
            "severity": row["severity"],
            "avg_scorecard": row["avg_scorecard"],
            "total_packages": row["total_packages"],
            "direct_count": row["direct_count"],
            "transitive_count": row["transitive_count"],
            "advisory_count": row["advisory_count"],
            "counts": {
                "critical": row["critical_count"],
                "high": row["high_count"],
                "medium": row["medium_count"],
                "low": row["low_count"],
                "clean": row["clean_count"],
            },
            "demo_mode": bool(row["demo_mode"]),
            "error_message": row["error_message"],
            "has_diff": bool(row["diff_json"]),
        }

    def list_scans(self, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(200, limit))
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM scans ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._hydrate_scan_summary(r) for r in rows]

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if not row:
                return None
            pkg_rows = self._conn.execute(
                """
                SELECT * FROM scan_packages
                WHERE scan_id = ?
                ORDER BY risk_score DESC, CASE relation WHEN 'DIRECT' THEN 0 ELSE 1 END, name ASC
                """,
                (scan_id,),
            ).fetchall()
        result = self._hydrate_scan_summary(row)
        result.update(
            {
                "manifest_text": row["manifest_text"],
                "summary": _json_loads(row["summary_json"], {}),
                "executive_report": row["executive_report"] or "",
                "upgrade_diff": row["upgrade_diff"] or "",
                "sbom": _json_loads(row["sbom_json"], None),
                "diff": _json_loads(row["diff_json"], None),
                "sandbox_audit": _json_loads(row["sandbox_audit_json"], None),
                "trace": _json_loads(row["trace_json"], []),
                "synthesis_error": row["synthesis_error"],
                "packages": [self._hydrate_package(p) for p in pkg_rows],
            }
        )
        return result

    def delete_scan(self, scan_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            return cur.rowcount > 0

    def record_routine_run(
        self,
        *,
        run_id: str,
        routine_name: str,
        input_payload: dict[str, Any],
        status: str,
        output: Any = None,
        error_message: str | None = None,
        duration_ms: float = 0.0,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO routine_runs (
                    id, created_at, routine_name, input_json, status,
                    output_json, error_message, duration_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    now,
                    routine_name,
                    _json_dumps(input_payload),
                    status,
                    _json_dumps(output) if output is not None else None,
                    error_message,
                    float(duration_ms),
                ),
            )
        return {
            "id": run_id,
            "created_at": now,
            "routine_name": routine_name,
            "input": input_payload,
            "status": status,
            "output": output,
            "error_message": error_message,
            "duration_ms": duration_ms,
        }

    def list_routine_runs(self, routine_name: str = "watch-deps", limit: int = 20) -> list[dict[str, Any]]:
        limit = max(1, min(100, limit))
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM routine_runs
                WHERE routine_name = ?
                ORDER BY created_at DESC, rowid DESC LIMIT ?
                """,
                (routine_name, limit),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "created_at": r["created_at"],
                "routine_name": r["routine_name"],
                "input": _json_loads(r["input_json"], {}),
                "status": r["status"],
                "output": _json_loads(r["output_json"], None),
                "error_message": r["error_message"],
                "duration_ms": r["duration_ms"],
            }
            for r in rows
        ]
