"""Settings loaded from environment variables and validated at startup."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlparse

from .clientip import parse_trusted
from .errors import ConfigError

MODES = ("learning", "detect", "prevent")


def _positive_int(env: Mapping[str, str], name: str, default: int) -> int:
    raw = env.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got {raw!r}") from exc
    if value <= 0:
        raise ConfigError(f"{name} must be greater than zero, got {value}")
    return value


def _bool(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = env.get(name, "").strip().lower()
    if raw == "":
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    raise ConfigError(f"{name} must be one of 1/0, true/false, yes/no, on/off, got {raw!r}")


def _positive_float(env: Mapping[str, str], name: str, default: float) -> float:
    raw = env.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be a number, got {raw!r}") from exc
    if value <= 0:
        raise ConfigError(f"{name} must be greater than zero, got {value}")
    return value


@dataclass(frozen=True)
class Settings:
    upstream_url: str
    mode: str = "learning"
    events_db_path: str = "data/events.sqlite3"
    trusted_proxies: tuple[str, ...] = ()
    max_body_bytes: int = 1_048_576
    inspect_bytes: int = 8192
    upstream_timeout_s: float = 30.0
    queue_size: int = 10_000
    host: str = "127.0.0.1"
    port: int = 8080
    detection_enabled: bool = True

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        env = os.environ if env is None else env

        upstream = env.get("UPSTREAM_URL", "").strip()
        if not upstream:
            raise ConfigError("UPSTREAM_URL is required (for example http://127.0.0.1:8001)")
        parsed = urlparse(upstream)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ConfigError(f"UPSTREAM_URL must be an http(s) URL, got {upstream!r}")
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ConfigError("UPSTREAM_URL must not contain a path, query, or fragment")

        mode = env.get("MODE", "learning").strip().lower()
        if mode not in MODES:
            raise ConfigError(f"MODE must be one of {MODES}, got {mode!r}")

        trusted = tuple(p.strip() for p in env.get("TRUSTED_PROXIES", "").split(",") if p.strip())
        try:
            parse_trusted(trusted)
        except ValueError as exc:
            raise ConfigError(f"TRUSTED_PROXIES contains an invalid address: {exc}") from exc

        port = _positive_int(env, "PORT", 8080)
        if port > 65535:
            raise ConfigError(f"PORT must be 65535 or lower, got {port}")

        return cls(
            upstream_url=upstream.rstrip("/"),
            mode=mode,
            events_db_path=env.get("EVENTS_DB_PATH", "data/events.sqlite3"),
            trusted_proxies=trusted,
            max_body_bytes=_positive_int(env, "MAX_BODY_BYTES", 1_048_576),
            inspect_bytes=_positive_int(env, "INSPECT_BYTES", 8192),
            upstream_timeout_s=_positive_float(env, "UPSTREAM_TIMEOUT_S", 30.0),
            queue_size=_positive_int(env, "QUEUE_SIZE", 10_000),
            host=env.get("HOST", "127.0.0.1"),
            port=port,
            detection_enabled=_bool(env, "DETECTION_ENABLED", True),
        )
