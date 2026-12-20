"""Decision engine: turns a detection result into an action (docs/06-response-engine.md)."""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass

from .allowlist import Allowlist
from .blocklist import Block, BlockList
from .breaker import CircuitBreaker
from .policy import Policy

MAX_TRACKED_CLIENTS = 10_000


@dataclass(frozen=True)
class Decision:
    # allow | flag | would-block | block | banned | allowlisted
    action: str
    status: int | None = None  # 403 when the request must be rejected
    reason: str | None = None
    new_block: Block | None = None  # a ban created by this decision, still to be persisted

    @property
    def rejects(self) -> bool:
        return self.status is not None


class ResponseEngine:
    def __init__(
        self,
        policy: Policy,
        allowlist: Allowlist,
        blocklist: BlockList,
        clock: Callable[[], float] = time.time,
    ):
        self.policy = policy
        self.allowlist = allowlist
        self.blocklist = blocklist
        self._clock = clock
        self.breaker = CircuitBreaker(
            policy.breaker_max_blocks_per_min, policy.breaker_cooldown_s, clock
        )
        self._strikes: dict[str, deque[float]] = {}

    def enforcing(self, mode: str) -> bool:
        return mode == "prevent" and not self.breaker.is_open()

    def pre_check(self, ip: str, raw_path: str, mode: str) -> Decision | None:
        """Cheap check before any inspection: is this client currently banned?"""
        if not self.enforcing(mode) or self.allowlist.allows(ip, raw_path):
            return None
        block = self.blocklist.get(ip)
        if block is None:
            return None
        return Decision("banned", 403, reason=block.reason)

    def decide(
        self,
        ip: str,
        raw_path: str,
        mode: str,
        score: int,
        label: str,
        rule_ids: list[str],
        request_id: str,
    ) -> Decision:
        p = self.policy
        if score < p.flag_score:
            return Decision("allow")
        if score < p.block_score:
            return Decision("flag")
        if self.allowlist.allows(ip, raw_path):
            return Decision("allowlisted")
        if mode != "prevent":
            return Decision("would-block")  # dry run: what Prevent mode would have done

        reason = f"{label} score={score} rules={','.join(rule_ids)}"
        if self.blocklist.get(ip) is not None:  # banned moments ago by a parallel request
            return Decision("block", 403, reason=reason)
        self.breaker.record()
        if self.breaker.is_open():
            return Decision("would-block", reason="circuit breaker open")

        now = self._clock()
        strikes = self._add_strike(ip, now)
        long_ban = score >= p.long_ban_score or strikes >= p.repeat_strikes
        block = Block(
            target=ip,
            reason=reason,
            score=score,
            request_id=request_id,
            created_at=now,
            expires_at=now + (p.long_ban_seconds if long_ban else p.ban_seconds),
        )
        self.blocklist.add_memory(block)  # effective immediately; persisted by the caller
        return Decision("block", 403, reason=reason, new_block=block)

    def _add_strike(self, ip: str, now: float) -> int:
        window = self.policy.strike_window_s
        times = self._strikes.setdefault(ip, deque())
        while times and times[0] <= now - window:
            times.popleft()
        times.append(now)
        if len(self._strikes) > MAX_TRACKED_CLIENTS:
            for key in [k for k, v in self._strikes.items() if not v or v[-1] <= now - window]:
                del self._strikes[key]
        return len(times)
