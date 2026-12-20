"""Settings loaded from environment variables and validated at startup."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlparse

from response.policy import Policy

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
    flag_score: int = 31
    block_score: int = 81
    long_ban_score: int = 96
    ban_seconds: int = 900
    long_ban_seconds: int = 86_400
    repeat_strikes: int = 3
    strike_window_s: int = 3600
    allowlist_ips: tuple[str, ...] = ()
    allowlist_paths: tuple[str, ...] = ()
    breaker_max_blocks_per_min: int = 50
    breaker_cooldown_s: int = 300
    block_sync_s: int = 5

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

        allow_ips = tuple(p.strip() for p in env.get("ALLOWLIST_IPS", "").split(",") if p.strip())
        try:
            parse_trusted(allow_ips)
        except ValueError as exc:
            raise ConfigError(f"ALLOWLIST_IPS contains an invalid address: {exc}") from exc
        allow_paths = tuple(
            p.strip() for p in env.get("ALLOWLIST_PATHS", "").split(",") if p.strip()
        )
        if any(not p.startswith("/") for p in allow_paths):
            raise ConfigError("ALLOWLIST_PATHS entries must start with /")

        port = _positive_int(env, "PORT", 8080)
        if port > 65535:
            raise ConfigError(f"PORT must be 65535 or lower, got {port}")

        cfg = cls(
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
            flag_score=_positive_int(env, "FLAG_SCORE", 31),
            block_score=_positive_int(env, "BLOCK_SCORE", 81),
            long_ban_score=_positive_int(env, "LONG_BAN_SCORE", 96),
            ban_seconds=_positive_int(env, "BAN_SECONDS", 900),
            long_ban_seconds=_positive_int(env, "LONG_BAN_SECONDS", 86_400),
            repeat_strikes=_positive_int(env, "REPEAT_STRIKES", 3),
            strike_window_s=_positive_int(env, "STRIKE_WINDOW_S", 3600),
            allowlist_ips=allow_ips,
            allowlist_paths=allow_paths,
            breaker_max_blocks_per_min=_positive_int(env, "BREAKER_MAX_BLOCKS_PER_MIN", 50),
            breaker_cooldown_s=_positive_int(env, "BREAKER_COOLDOWN_S", 300),
            block_sync_s=_positive_int(env, "BLOCK_SYNC_S", 5),
        )
        try:
            cfg.policy()
        except ValueError as exc:
            raise ConfigError(f"invalid response policy: {exc}") from exc
        return cfg

    def policy(self) -> Policy:
        return Policy(
            flag_score=self.flag_score,
            block_score=self.block_score,
            long_ban_score=self.long_ban_score,
            ban_seconds=self.ban_seconds,
            long_ban_seconds=self.long_ban_seconds,
            repeat_strikes=self.repeat_strikes,
            strike_window_s=self.strike_window_s,
            breaker_max_blocks_per_min=self.breaker_max_blocks_per_min,
            breaker_cooldown_s=self.breaker_cooldown_s,
        )
