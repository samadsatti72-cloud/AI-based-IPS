"""Thresholds and durations for the response ladder (docs/06-response-engine.md)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Policy:
    flag_score: int = 31  # 31 to block_score-1: allow and flag
    block_score: int = 81  # at or above: block the request and ban the client (Prevent mode)
    long_ban_score: int = 96  # at or above: long ban straight away
    ban_seconds: int = 900  # first ban: 15 minutes
    long_ban_seconds: int = 86_400  # repeat offenders and certain attacks: 24 hours
    repeat_strikes: int = 3  # this many bans within strike_window_s earns a long ban
    strike_window_s: int = 3600
    breaker_max_blocks_per_min: int = 50  # more than this trips the circuit breaker
    breaker_cooldown_s: int = 300

    def __post_init__(self) -> None:
        if not 1 <= self.flag_score < self.block_score <= self.long_ban_score <= 100:
            raise ValueError("need 1 <= flag_score < block_score <= long_ban_score <= 100")
        for name in (
            "ban_seconds",
            "long_ban_seconds",
            "repeat_strikes",
            "strike_window_s",
            "breaker_max_blocks_per_min",
            "breaker_cooldown_s",
        ):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be greater than zero")
        if self.long_ban_seconds < self.ban_seconds:
            raise ValueError("long_ban_seconds must not be shorter than ban_seconds")
