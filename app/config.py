from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    app_name: str = "b3-supply-chain-sentinel"
    app_version: str = "1.0.0"
    b3iq_api_url: str = "http://127.0.0.1:7700"
    b3iq_api_key: str = ""
    b3iq_model: str = "b3os/default"
    data_dir: Path = Path("./data")
    demo_mode: bool = False
    sandbox_id: str = ""
    request_timeout_s: float = 45.0
    sandbox_timeout_s: int = 120
    max_direct_packages: int = 40
    max_transitive_checks: int = 12
    max_concurrency: int = 6
    retry_delays: tuple[float, ...] = (1.5, 3.0, 5.0)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "sentinel.db"

    @property
    def has_explicit_api_key(self) -> bool:
        key = self.b3iq_api_key.strip()
        return bool(key) and key.lower() != "in-sandbox"

    @classmethod
    def from_env(cls) -> Settings:
        data_dir = Path(os.getenv("DATA_DIR", "./data")).expanduser()
        sandbox_id = (
            os.getenv("B3IQ_SANDBOX_ID")
            or os.getenv("B3OS_SANDBOX_ID")
            or os.getenv("SANDBOX_ID")
            or ""
        ).strip()
        return cls(
            b3iq_api_url=(
                os.getenv("B3IQ_API_URL")
                or os.getenv("B3OS_API_URL")
                or "http://127.0.0.1:7700"
            ).strip().rstrip("/"),
            b3iq_api_key=(
                os.getenv("B3IQ_API_KEY")
                or os.getenv("B3OS_API_KEY")
                or ""
            ).strip(),
            b3iq_model=(
                os.getenv("B3IQ_MODEL")
                or os.getenv("B3OS_MODEL")
                or "b3os/default"
            ).strip()
            or "b3os/default",
            data_dir=data_dir,
            demo_mode=_env_bool("DEMO_MODE", False),
            sandbox_id=sandbox_id,
            request_timeout_s=_env_float("B3IQ_TIMEOUT_S", 45.0),
            sandbox_timeout_s=_env_int("B3IQ_SANDBOX_TIMEOUT_S", 120),
            max_direct_packages=_env_int("SENTINEL_MAX_DIRECT_PACKAGES", 40),
            max_transitive_checks=_env_int("SENTINEL_MAX_TRANSITIVE_CHECKS", 12),
            max_concurrency=max(1, min(12, _env_int("SENTINEL_MAX_CONCURRENCY", 6))),
        )
