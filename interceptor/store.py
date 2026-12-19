"""SQLite event store and an async batching writer that never blocks requests."""

from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import StoreError

log = logging.getLogger("aiips.store")

SCHEMA_VERSION = 2

_SCHEMA = """
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL,
    ts REAL NOT NULL,
    client_ip TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    query TEXT NOT NULL,
    headers TEXT NOT NULL,
    body TEXT NOT NULL,
    body_truncated INTEGER NOT NULL,
    status INTEGER NOT NULL,
    latency_ms REAL NOT NULL,
    upstream_ms REAL,
    mode TEXT NOT NULL,
    error TEXT,
    score INTEGER,
    label TEXT,
    signals TEXT,
    features TEXT,
    detect_ms REAL
);
CREATE INDEX idx_events_ts ON events (ts);
CREATE INDEX idx_events_client_ip ON events (client_ip);
CREATE INDEX idx_events_label ON events (label);
"""

# Migrations are additive so that the previous version keeps working during a rolling upgrade.
_MIGRATION_1_TO_2 = """
ALTER TABLE events ADD COLUMN score INTEGER;
ALTER TABLE events ADD COLUMN label TEXT;
ALTER TABLE events ADD COLUMN signals TEXT;
ALTER TABLE events ADD COLUMN features TEXT;
ALTER TABLE events ADD COLUMN detect_ms REAL;
CREATE INDEX idx_events_label ON events (label);
"""


@dataclass
class Event:
    request_id: str
    ts: float
    client_ip: str
    method: str
    path: str
    query: str
    headers: dict[str, str]
    body: str
    body_truncated: bool
    status: int
    latency_ms: float
    mode: str
    upstream_ms: float | None = None
    error: str | None = None
    score: int | None = None
    label: str | None = None
    signals: list[dict[str, Any]] | None = None
    features: dict[str, float] | None = None
    detect_ms: float | None = None

    def to_row(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "ts": self.ts,
            "client_ip": self.client_ip,
            "method": self.method,
            "path": self.path,
            "query": self.query,
            "headers": json.dumps(self.headers, ensure_ascii=False),
            "body": self.body,
            "body_truncated": int(self.body_truncated),
            "status": self.status,
            "latency_ms": self.latency_ms,
            "upstream_ms": self.upstream_ms,
            "mode": self.mode,
            "error": self.error,
            "score": self.score,
            "label": self.label,
            "signals": None if self.signals is None else json.dumps(self.signals),
            "features": None if self.features is None else json.dumps(self.features),
            "detect_ms": self.detect_ms,
        }


class EventStore:
    def __init__(self, path: str) -> None:
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        if path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
        self._migrate()

    def _migrate(self) -> None:
        with self._lock:
            version = self._conn.execute("PRAGMA user_version").fetchone()[0]
            if version > SCHEMA_VERSION:
                raise StoreError(
                    f"database schema version {version} is newer than supported {SCHEMA_VERSION}"
                )
            if version == 0:
                self._conn.executescript(_SCHEMA)
            elif version == 1:
                self._conn.executescript(_MIGRATION_1_TO_2)
            else:
                return
            self._conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            self._conn.commit()

    def insert_many(self, events: list[Event]) -> None:
        sql = """INSERT INTO events (request_id, ts, client_ip, method, path, query, headers,
            body, body_truncated, status, latency_ms, upstream_ms, mode, error,
            score, label, signals, features, detect_ms) VALUES
            (:request_id, :ts, :client_ip, :method, :path, :query, :headers, :body,
             :body_truncated, :status, :latency_ms, :upstream_ms, :mode, :error,
             :score, :label, :signals, :features, :detect_ms)"""
        with self._lock, self._conn:
            self._conn.executemany(sql, [e.to_row() for e in events])

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def count(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])

    def ping(self) -> bool:
        try:
            with self._lock:
                self._conn.execute("SELECT 1").fetchone()
            return True
        except sqlite3.Error:
            return False

    def close(self) -> None:
        with self._lock:
            self._conn.close()


@dataclass
class WriterStats:
    written: int = 0
    dropped: int = 0
    errors: int = 0
    record_errors: int = field(default=0)
    detect_errors: int = field(default=0)


class EventWriter:
    """Queues events and writes them in batches off the request path.

    submit() never blocks and never raises: if the queue is full the event is
    dropped and counted (verdicts and traffic always win over logging).
    """

    def __init__(
        self,
        store: EventStore,
        queue_size: int,
        batch_size: int = 100,
        flush_interval: float = 0.25,
    ) -> None:
        self._store = store
        self._queue: asyncio.Queue[Event] = asyncio.Queue(maxsize=queue_size)
        self._batch_size = batch_size
        self._flush_interval = flush_interval
        self._stopping = False
        self._task: asyncio.Task[None] | None = None
        self.stats = WriterStats()

    def submit(self, event: Event) -> bool:
        try:
            self._queue.put_nowait(event)
            return True
        except asyncio.QueueFull:
            self.stats.dropped += 1
            return False

    async def start(self) -> None:
        self._task = asyncio.create_task(self._run())

    async def drain(self) -> None:
        """Wait until everything queued so far has been written (used by tests and shutdown)."""
        await self._queue.join()

    async def stop(self) -> None:
        self._stopping = True
        if self._task is not None:
            await self._task

    async def _run(self) -> None:
        while not (self._stopping and self._queue.empty()):
            batch: list[Event] = []
            try:
                batch.append(await asyncio.wait_for(self._queue.get(), self._flush_interval))
                while len(batch) < self._batch_size and not self._queue.empty():
                    batch.append(self._queue.get_nowait())
            except TimeoutError:
                continue
            await self._flush(batch)

    async def _flush(self, batch: list[Event]) -> None:
        try:
            await asyncio.to_thread(self._store.insert_many, batch)
            self.stats.written += len(batch)
        except Exception:  # noqa: BLE001 - logging must never take the proxy down
            self.stats.errors += 1
            self.stats.dropped += len(batch)
            log.exception("failed to write %d events", len(batch))
        finally:
            for _ in batch:
                self._queue.task_done()
