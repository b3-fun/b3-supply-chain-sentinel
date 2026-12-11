from __future__ import annotations

import asyncio
import base64
import time
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import quote, urlencode

import httpx

from app.config import Settings

DEFAULT_ACTION_MAJOR = "1"
RETRYABLE_STATUSES = {429, 503}
MAX_RETRY_AFTER_S = 6.0
NON_ROUTE_404_CODES = {
    "action_not_found",
    "pack_not_found",
    "resource_not_found",
    "not_found",
}


def _parse_retry_after(header_value: str | None) -> float | None:
    if not header_value:
        return None
    raw = header_value.strip()
    if not raw:
        return None
    try:
        return max(0.0, min(float(raw), MAX_RETRY_AFTER_S))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (dt - datetime.now(timezone.utc)).total_seconds()
        return max(0.0, min(delta, MAX_RETRY_AFTER_S))
    except (TypeError, ValueError):
        return None


def _format_transient_error(status: int, code: str, detail: str) -> str:
    code_l = (code or "").lower()
    detail_l = (detail or "").lower()
    if status == 429 and (code_l == "concurrency_limited" or "concurrency" in detail_l):
        return (
            "Sandbox concurrency limit reached after retries — another run is currently active. "
            f"Please retry once active runs finish. ({detail})"
        )
    if status == 429:
        return f"B3IQ rate limit reached after retries. Please wait a moment and retry. ({detail})"
    if status == 503 and (code_l == "node_unavailable" or "node_unavailable" in detail_l):
        return (
            "B3IQ sandbox node temporarily unavailable after retries. "
            f"Please retry in a moment. ({detail})"
        )
    return detail


class B3IQError(Exception):
    """Structured error raised when an upstream B3IQ API call fails."""

    def __init__(self, status: int, code: str, detail: str, endpoint: str) -> None:
        super().__init__(f"{code} ({status}) on {endpoint}: {detail}")
        self.status = status
        self.code = code
        self.detail = detail
        self.endpoint = endpoint

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "code": self.code,
            "detail": self.detail,
            "endpoint": self.endpoint,
        }


@dataclass
class ActionCallResult:
    ref: str
    resolved_ref: str
    output: Any
    duration_ms: float
    upstream_status: int | None = None
    endpoint: str = "/v1/actions/call"


@dataclass
class SandboxExecResult:
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    duration_ms: float
    signal: str | None = None


@dataclass
class ChatResult:
    content: str
    model: str
    duration_ms: float
    usage: dict[str, Any] = field(default_factory=dict)


def normalize_action_ref(ref: str) -> str:
    cleaned = ref.strip()
    if "@" in cleaned:
        return cleaned
    return f"{cleaned}@{DEFAULT_ACTION_MAJOR}"


def _extract_error(response: httpx.Response) -> tuple[str, str]:
    try:
        payload = response.json()
    except ValueError:
        text = response.text.strip()
        return f"http_{response.status_code}", (text[:300] or response.reason_phrase)

    if isinstance(payload, dict):
        if isinstance(payload.get("error"), dict):
            err = payload["error"]
            pack_err = err.get("pack_error") if isinstance(err.get("pack_error"), dict) else None
            pack_code = str(pack_err.get("code") or "") if pack_err else ""
            raw_code = str(err.get("code") or err.get("type") or f"http_{response.status_code}")
            code = pack_code if pack_code in {"not_found", "rate_limited"} else raw_code
            detail = str(
                (pack_err.get("message") if pack_err else None)
                or err.get("message")
                or err.get("detail")
                or response.reason_phrase
            )
            return code, detail
        pack_err = payload.get("pack_error") if isinstance(payload.get("pack_error"), dict) else None
        pack_code = str(pack_err.get("code") or "") if pack_err else ""
        raw_code = str(payload.get("code") or f"http_{response.status_code}")
        code = pack_code if pack_code in {"not_found", "rate_limited"} else raw_code
        detail = str(
            (pack_err.get("message") if pack_err else None)
            or payload.get("detail")
            or payload.get("message")
            or payload.get("error")
            or response.reason_phrase
        )
        return code, detail
    return f"http_{response.status_code}", str(payload)[:300]


class B3IQClient:
    """Async client for B3IQ in-sandbox (http://127.0.0.1:7700) and remote gateways."""

    def __init__(self, settings: Settings, client: httpx.AsyncClient | None = None) -> None:
        self.settings = settings
        self.base_url = settings.b3iq_api_url.rstrip("/")
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            base_url=self.base_url,
            timeout=httpx.Timeout(settings.request_timeout_s, connect=10.0),
            limits=httpx.Limits(max_connections=32, max_keepalive_connections=16),
        )

    async def close(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    def _headers(
        self,
        *,
        content_type: str | None = "application/json",
        require_bearer_placeholder: bool = False,
        extra: dict[str, str] | None = None,
    ) -> dict[str, str]:
        headers: dict[str, str] = {"Accept": "application/json"}
        if content_type:
            headers["Content-Type"] = content_type
        if self.settings.has_explicit_api_key:
            headers["Authorization"] = f"Bearer {self.settings.b3iq_api_key}"
        elif require_bearer_placeholder:
            headers["Authorization"] = "Bearer in-sandbox"
        if extra:
            headers.update(extra)
        return headers

    async def _request_json(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        raw_body: bytes | None = None,
        content_type: str | None = "application/json",
        timeout_s: float | None = None,
        require_bearer_placeholder: bool = False,
        retry_on_503: bool = True,
    ) -> Any:
        headers = self._headers(
            content_type=content_type,
            require_bearer_placeholder=require_bearer_placeholder,
        )
        retry_delays = self.settings.retry_delays
        max_attempts = 1 + len(retry_delays)
        response: httpx.Response | None = None

        for attempt in range(max_attempts):
            try:
                response = await self._client.request(
                    method,
                    path,
                    json=json_body if raw_body is None else None,
                    content=raw_body,
                    headers=headers,
                    timeout=timeout_s or self.settings.request_timeout_s,
                )
            except httpx.TimeoutException as exc:
                raise B3IQError(504, "upstream_timeout", f"B3IQ request timed out: {exc}", path) from exc
            except httpx.HTTPError as exc:
                raise B3IQError(
                    502,
                    "upstream_unreachable",
                    f"Failed to reach B3IQ API at {self.base_url}: {exc}",
                    path,
                ) from exc

            retryable = RETRYABLE_STATUSES if retry_on_503 else {429}
            if response.status_code in retryable and attempt < len(retry_delays):
                base_delay = retry_delays[attempt]
                if base_delay > 0:
                    retry_after = _parse_retry_after(response.headers.get("Retry-After"))
                    await asyncio.sleep(retry_after if retry_after is not None else base_delay)
                continue

            if response.status_code >= 400:
                code, detail = _extract_error(response)
                detail = _format_transient_error(response.status_code, code, detail)
                raise B3IQError(response.status_code, code, detail, path)
            break

        assert response is not None
        if not response.content:
            return {}
        try:
            return response.json()
        except ValueError:
            return {"raw": response.text}

    # --- Actions (io.b3os/deps-dev) ---

    async def call_action(
        self,
        ref: str,
        input_payload: dict[str, Any] | None = None,
        *,
        timeout_s: float = 35.0,
    ) -> ActionCallResult:
        """Call a B3IQ Action Pack via POST /v1/actions/call (falling back to /v1/actions/invoke on route-404)."""
        started = time.perf_counter()
        versioned_ref = normalize_action_ref(ref)
        payload = {"ref": versioned_ref, "input": input_payload or {}}
        endpoint = "/v1/actions/call"
        try:
            data = await self._request_json(
                "POST",
                endpoint,
                json_body=payload,
                timeout_s=timeout_s,
            )
        except B3IQError as exc:
            if exc.status == 404 and exc.code not in NON_ROUTE_404_CODES:
                endpoint = "/v1/actions/invoke"
                data = await self._request_json(
                    "POST",
                    endpoint,
                    json_body={"ref": ref, "input": input_payload or {}},
                    timeout_s=timeout_s,
                )
            else:
                raise

        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        if isinstance(data, dict) and "output" in data:
            output = data["output"]
            resolved_ref = str(data.get("ref") or versioned_ref)
            upstream_status = data.get("upstream_status")
        else:
            output = data
            resolved_ref = versioned_ref
            upstream_status = None

        return ActionCallResult(
            ref=ref,
            resolved_ref=resolved_ref,
            output=output,
            duration_ms=duration_ms,
            upstream_status=upstream_status if isinstance(upstream_status, int) else None,
            endpoint=endpoint,
        )

    async def deps_get_package(self, system: str, name: str, limit: int = 20) -> ActionCallResult:
        return await self.call_action(
            "io.b3os/deps-dev/get-package@1",
            {"system": system, "name": name, "limit": limit},
        )

    async def deps_get_version(self, system: str, name: str, version: str) -> ActionCallResult:
        return await self.call_action(
            "io.b3os/deps-dev/get-version@1",
            {"system": system, "name": name, "version": version},
        )

    async def deps_get_dependencies(self, system: str, name: str, version: str) -> ActionCallResult:
        return await self.call_action(
            "io.b3os/deps-dev/get-dependencies@1",
            {"system": system, "name": name, "version": version},
        )

    async def deps_get_project(self, project: str) -> ActionCallResult:
        return await self.call_action(
            "io.b3os/deps-dev/get-project@1",
            {"project": project},
        )

    async def deps_get_advisory(self, advisory_id: str) -> ActionCallResult:
        return await self.call_action(
            "io.b3os/deps-dev/get-advisory@1",
            {"id": advisory_id},
        )

    # --- Vision Scrape (for fetching manifests from public GitHub repos under egress: deny) ---

    async def vision_scrape(
        self,
        url: str,
        *,
        formats: list[str] | None = None,
        only_main_content: bool = False,
        engine: str = "fetch",
        timeout_s: float = 30.0,
    ) -> dict[str, Any]:
        return await self._request_json(
            "POST",
            "/v1/vision/scrape",
            json_body={
                "url": url,
                "formats": formats or ["raw_html", "text"],
                "only_main_content": only_main_content,
                "engine": engine,
            },
            timeout_s=timeout_s,
        )

    # --- Isolated Firecracker Sandboxes (template: base, egress: deny, zero secrets, zero grant) ---

    async def get_sandbox(self, sandbox_id: str) -> dict[str, Any]:
        return await self._request_json(
            "GET",
            f"/v1/sandboxes/{quote(sandbox_id, safe='')}",
            timeout_s=10.0,
        )

    async def inspector_tags(self) -> dict[str, str]:
        tags: dict[str, str] = {
            "b3iq.item": "sandbox/inspector",
            "b3iq.app": self.settings.app_name,
        }
        if not self.settings.sandbox_id:
            return tags
        tags["head"] = self.settings.sandbox_id
        try:
            info = await self.get_sandbox(self.settings.sandbox_id)
            meta = info.get("metadata") if isinstance(info, dict) else None
            if isinstance(meta, dict):
                app_tag = meta.get("b3iq.app") or meta.get("b3os.app")
                if isinstance(app_tag, str) and app_tag.strip():
                    tags["b3iq.app"] = app_tag.strip()
        except B3IQError:
            pass
        return tags

    async def create_inspector_sandbox(
        self,
        *,
        metadata: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Create an ephemeral base microVM with egress: deny, zero secrets, and zero API grant."""
        tags = await self.inspector_tags()
        if metadata:
            tags.update(metadata)
        body = {
            "template": "base",
            "vcpu": 1,
            "memory_mib": 512,
            "timeout_s": self.settings.sandbox_timeout_s,
            "on_idle": "stop",
            "egress": {"mode": "deny"},
            "metadata": tags,
        }
        return await self._request_json("POST", "/v1/sandboxes", json_body=body, timeout_s=60.0)

    async def write_sandbox_file(self, sandbox_id: str, path: str, content: str | bytes) -> None:
        query = urlencode({"path": path, "mkdir": "1"})
        raw = content.encode("utf-8") if isinstance(content, str) else content
        try:
            await self._request_json(
                "PUT",
                f"/v1/sandboxes/{quote(sandbox_id, safe='')}/files?{query}",
                raw_body=raw,
                content_type="application/octet-stream",
                timeout_s=30.0,
                retry_on_503=False,
            )
            return
        except B3IQError as exc:
            if exc.status != 503:
                raise

        # Fallback for upstream PUT /files 503 proxy resets (e.g. >12 KiB payloads or keep-alive drops):
        # stream zlib+base64 chunks via POST /exec and write atomically inside the sandbox.
        b64_payload = base64.b64encode(zlib.compress(raw, level=9)).decode("ascii")
        chunk_size = 6000
        chunks = [b64_payload[i : i + chunk_size] for i in range(0, len(b64_payload), chunk_size)] or [""]
        tmp_b64 = f"{path}.b3z.b64"
        for idx, chunk in enumerate(chunks):
            mode = "wb" if idx == 0 else "ab"
            writer = (
                "import os, sys; "
                "p = sys.argv[1]; "
                "os.makedirs(os.path.dirname(p) or '.', exist_ok=True); "
                f"open(p, '{mode}').write(sys.argv[2].encode('ascii'))"
            )
            res = await self.exec_sandbox(
                sandbox_id,
                ["python3", "-c", writer, tmp_b64, chunk],
                cwd="/workspace",
                timeout_ms=15_000,
            )
            if res.exit_code != 0:
                raise B3IQError(
                    502,
                    "sandbox_file_write_failed",
                    f"Fallback write chunk {idx} failed for {path}: {res.stderr[:200]}",
                    f"/v1/sandboxes/{sandbox_id}/files",
                )

        unpack_py = (
            "import base64, os, sys, zlib; "
            "src, dst = sys.argv[1], sys.argv[2]; "
            "data = zlib.decompress(base64.b64decode(open(src, 'rb').read())); "
            "open(dst, 'wb').write(data); "
            "os.path.exists(src) and os.unlink(src)"
        )
        res = await self.exec_sandbox(
            sandbox_id,
            ["python3", "-c", unpack_py, tmp_b64, path],
            cwd="/workspace",
            timeout_ms=15_000,
        )
        if res.exit_code != 0:
            raise B3IQError(
                502,
                "sandbox_file_write_failed",
                f"Fallback unpack failed for {path}: {res.stderr[:200]}",
                f"/v1/sandboxes/{sandbox_id}/files",
            )

    async def exec_sandbox(
        self,
        sandbox_id: str,
        cmd: list[str] | str,
        *,
        cwd: str = "/workspace",
        timeout_ms: int = 25_000,
    ) -> SandboxExecResult:
        started = time.perf_counter()
        data = await self._request_json(
            "POST",
            f"/v1/sandboxes/{quote(sandbox_id, safe='')}/exec",
            json_body={
                "cmd": cmd,
                "cwd": cwd,
                "timeout_ms": timeout_ms,
            },
            timeout_s=(timeout_ms / 1000.0) + 15.0,
        )
        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        if not isinstance(data, dict):
            data = {}
        return SandboxExecResult(
            exit_code=data.get("exit_code"),
            stdout=str(data.get("stdout") or ""),
            stderr=str(data.get("stderr") or ""),
            timed_out=bool(data.get("timed_out")),
            duration_ms=float(data.get("duration_ms") or duration_ms),
            signal=data.get("signal"),
        )

    async def delete_sandbox(self, sandbox_id: str) -> None:
        await self._request_json(
            "DELETE",
            f"/v1/sandboxes/{quote(sandbox_id, safe='')}",
            timeout_s=15.0,
        )

    # --- Inference (b3os/default) ---

    async def chat_completion(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str | None = None,
        temperature: float = 0.2,
        max_tokens: int = 1800,
        timeout_s: float = 75.0,
    ) -> ChatResult:
        started = time.perf_counter()
        chosen_model = model or self.settings.b3iq_model
        data = await self._request_json(
            "POST",
            "/v1/infer/chat/completions",
            json_body={
                "model": chosen_model,
                "messages": messages,
                "temperature": temperature,
                "max_tokens": max_tokens,
                "stream": False,
            },
            timeout_s=timeout_s,
            require_bearer_placeholder=True,
        )
        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        content = ""
        usage: dict[str, Any] = {}
        returned_model = chosen_model
        if isinstance(data, dict):
            choices = data.get("choices") or []
            if choices and isinstance(choices[0], dict):
                msg = choices[0].get("message") or {}
                content = str(msg.get("content") or choices[0].get("text") or "")
            if isinstance(data.get("usage"), dict):
                usage = data["usage"]
            returned_model = str(data.get("model") or chosen_model)
        return ChatResult(
            content=content.strip(),
            model=returned_model,
            duration_ms=duration_ms,
            usage=usage,
        )

    # --- Routines ---

    async def run_routine(
        self,
        name: str,
        input_payload: dict[str, Any] | None = None,
        *,
        wait_s: int = 30,
    ) -> dict[str, Any]:
        return await self._request_json(
            "POST",
            f"/v1/routines/{quote(name, safe='')}/runs?wait={max(1, min(60, wait_s))}",
            json_body={"input": input_payload or {}},
            timeout_s=float(wait_s + 15),
        )
