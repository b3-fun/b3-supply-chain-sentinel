from __future__ import annotations

import base64
import time
import zlib
from dataclasses import dataclass, field
from typing import Any, Awaitable, TypeVar

import b3iq
from b3iq import AsyncB3IQ

from app.config import Settings

DEFAULT_ACTION_MAJOR = "1"
DEFAULT_MAX_RETRIES = 3

T = TypeVar("T")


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


class B3IQClient:
    """What the sentinel needs from B3IQ, called through the `b3iq` SDK."""

    def __init__(self, settings: Settings, *, sdk: AsyncB3IQ | None = None) -> None:
        self.settings = settings
        # With no options the SDK finds its own way: inside the deployed service it calls the API with no key
        # (the service's `uses:` grant in b3iq.yaml decides what it may call), and on a developer's machine it
        # uses B3IQ_API_KEY.
        self._b3iq = sdk or AsyncB3IQ(timeout=settings.request_timeout_s, max_retries=DEFAULT_MAX_RETRIES)

    async def close(self) -> None:
        await self._b3iq.aclose()

    async def _call(self, endpoint: str, request: Awaitable[T]) -> T:
        """Await one SDK call, reporting a failure as the app's own `B3IQError`."""
        try:
            return await request
        except b3iq.B3IQTimeoutError as exc:
            raise B3IQError(504, "upstream_timeout", exc.detail, endpoint) from exc
        except b3iq.B3IQConnectionError as exc:
            raise B3IQError(502, "upstream_unreachable", exc.detail, endpoint) from exc
        except b3iq.B3IQError as exc:
            status, code, detail = exc.status or 502, exc.code, exc.detail
            pack_error = (exc.problem or {}).get("pack_error")
            if isinstance(pack_error, dict):
                # A pack reads the third party's error for its caller, and the scanner tells a missing package
                # from an outage by that reading: its message is the detail, `rate_limited` is the code, and
                # `not_found` is the code with a 404.
                detail = str(pack_error.get("message") or detail)
                if pack_error.get("code") == "not_found":
                    status, code = 404, "not_found"
                elif pack_error.get("code") == "rate_limited":
                    code = "rate_limited"
            raise B3IQError(status, code, _format_transient_error(status, code, detail), endpoint) from exc

    # --- Actions (io.b3os/deps-dev) ---

    async def call_action(
        self,
        ref: str,
        input_payload: dict[str, Any] | None = None,
        *,
        timeout_s: float = 35.0,
    ) -> ActionCallResult:
        """Call an action of a B3IQ pack, such as `io.b3os/deps-dev/get-package`."""
        started = time.perf_counter()
        versioned_ref = normalize_action_ref(ref)
        data = await self._call(
            "/v1/actions/call",
            self._b3iq.actions.call({"ref": versioned_ref, "input": input_payload or {}}, timeout=timeout_s),
        )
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
        return await self._call(
            "/v1/vision/scrape",
            self._b3iq.vision.scrape(
                {
                    "url": url,
                    "formats": formats or ["raw_html", "text"],
                    "only_main_content": only_main_content,
                    "engine": engine,
                },
                timeout=timeout_s,
            ),
        )

    # --- Isolated Firecracker Sandboxes (template: base, egress: deny, zero secrets, zero grant) ---

    async def get_sandbox(self, sandbox_id: str) -> dict[str, Any]:
        return await self._call(
            f"/v1/sandboxes/{sandbox_id}",
            self._b3iq.sandboxes.get_sandbox(sandbox_id, timeout=10.0),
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
        return await self._call(
            "/v1/sandboxes",
            self._b3iq.sandboxes.create_sandbox(
                {
                    "template": "base",
                    "vcpu": 1,
                    "memory_mib": 512,
                    "timeout_s": self.settings.sandbox_timeout_s,
                    "on_idle": "stop",
                    "egress": {"mode": "deny"},
                    "metadata": tags,
                },
                timeout=60.0,
            ),
        )

    async def write_sandbox_file(self, sandbox_id: str, path: str, content: str | bytes) -> None:
        raw = content.encode("utf-8") if isinstance(content, str) else content
        endpoint = f"/v1/sandboxes/{sandbox_id}/files"
        try:
            await self._call(
                endpoint,
                self._b3iq.sandboxes.write_file(sandbox_id, raw, path=path, mkdir=True, timeout=30.0),
            )
            return
        except B3IQError as exc:
            if exc.status != 503:
                raise

        # When the file route answers 503, the file goes in through exec instead: the compressed bytes are sent
        # as base64 chunks and unpacked inside the sandbox.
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
                    endpoint,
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
                endpoint,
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
        data = await self._call(
            f"/v1/sandboxes/{sandbox_id}/exec",
            self._b3iq.sandboxes.exec(
                sandbox_id,
                {"cmd": cmd, "cwd": cwd, "timeout_ms": timeout_ms},
                timeout=(timeout_ms / 1000.0) + 15.0,
            ),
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
        await self._call(
            f"/v1/sandboxes/{sandbox_id}",
            self._b3iq.sandboxes.delete_sandbox(sandbox_id, timeout=15.0),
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
        data = await self._call(
            "/v1/infer/chat/completions",
            self._b3iq.infer.create_chat_completion(
                {
                    "model": chosen_model,
                    "messages": messages,
                    "temperature": temperature,
                    "max_tokens": max_tokens,
                },
                timeout=timeout_s,
            ),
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
        # One request that waits up to `wait_s` seconds for the run. A run that failed is returned as it is.
        return await self._call(
            f"/v1/routines/{name}/runs",
            self._b3iq.routines.create_run(
                name,
                {"input": input_payload or {}},
                wait=float(max(1, min(60, wait_s))),
                raise_on_failure=False,
                timeout=float(wait_s + 15),
            ),
        )
