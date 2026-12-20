"""Active bans. Lookups are in memory; bans are persisted so they survive a restart and can
be lifted from outside the process (CLI now, dashboard in slice 6)."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol


@dataclass
class Block:
    target: str  # client IP
    reason: str  # for example "sqli score=90 rules=SQLI-001"
    score: int
    request_id: str
    created_at: float
    expires_at: float
    created_by: str = "system"  # "system" or "admin"
    persisted_at: float | None = None  # None until the repository confirmed the write


class BlockRepo(Protocol):
    def save_block(self, block: Block) -> None: ...
    def lift_block(self, target: str) -> None: ...
    def load_active_blocks(self, now: float) -> list[Block]: ...


class BlockList:
    def __init__(self, repo: BlockRepo | None = None, clock: Callable[[], float] = time.time):
        self._repo = repo
        self._clock = clock
        self._lock = threading.Lock()
        self._blocks: dict[str, Block] = {}

    def get(self, target: str) -> Block | None:
        """Return the active ban for this client, or None. Expired bans disappear here."""
        with self._lock:
            block = self._blocks.get(target)
            if block is None:
                return None
            if block.expires_at <= self._clock():
                del self._blocks[target]
                return None
            return block

    def add_memory(self, block: Block) -> None:
        """Make the ban effective immediately (no I/O). Persist it afterwards."""
        with self._lock:
            self._blocks[block.target] = block

    def persist(self, block: Block) -> None:
        """Write to the repository (call from a worker thread). Raises if the write fails."""
        if self._repo is None:
            return
        self._repo.save_block(block)
        block.persisted_at = self._clock()

    def lift(self, target: str) -> bool:
        with self._lock:
            existed = self._blocks.pop(target, None) is not None
        if self._repo is not None:
            self._repo.lift_block(target)
        return existed

    def refresh(self) -> None:
        """Re-read persisted bans (picks up bans lifted or added from outside the process).

        Bans that could not be persisted stay in memory, and a bit of grace is kept for a ban
        that was written while this refresh was running.
        """
        if self._repo is None:
            return
        started = self._clock()
        loaded = {b.target: b for b in self._repo.load_active_blocks(started)}
        with self._lock:
            now = self._clock()
            for target, block in self._blocks.items():
                if block.expires_at <= now or target in loaded:
                    continue
                if block.persisted_at is None or block.persisted_at >= started:
                    loaded[target] = block
            self._blocks = loaded

    def active(self) -> list[Block]:
        with self._lock:
            now = self._clock()
            return [b for b in self._blocks.values() if b.expires_at > now]
