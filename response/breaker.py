"""Circuit breaker for automatic blocking (docs/06 safety rules).

If blocks suddenly spike (a bad model, a bad rule, a misconfigured proxy that makes every user
look like one client) the system stops enforcing and only records "would-block" until a
cooldown passes. Traffic is never hurt by a runaway security layer.
"""

from __future__ import annotations

import logging
import time
from collections import deque
from collections.abc import Callable

log = logging.getLogger("aiips.breaker")


class CircuitBreaker:
    def __init__(
        self,
        max_blocks_per_min: int,
        cooldown_s: int,
        clock: Callable[[], float] = time.time,
    ):
        self._max = max_blocks_per_min
        self._cooldown = cooldown_s
        self._clock = clock
        self._events: deque[float] = deque()
        self._opened_at: float | None = None

    def record(self) -> None:
        now = self._clock()
        self._events.append(now)
        while self._events and self._events[0] <= now - 60:
            self._events.popleft()
        if self._opened_at is None and len(self._events) > self._max:
            self._opened_at = now
            log.error(
                "CIRCUIT BREAKER OPEN: %d blocks in 60 s (limit %d). Enforcement paused for %d s.",
                len(self._events),
                self._max,
                self._cooldown,
            )

    def is_open(self) -> bool:
        if self._opened_at is None:
            return False
        if self._clock() - self._opened_at >= self._cooldown:
            self._opened_at = None
            self._events.clear()
            log.warning("circuit breaker closed again after cooldown")
            return False
        return True
