import sqlite3

import pytest

from interceptor.errors import StoreError
from interceptor.store import SCHEMA_VERSION, Event, EventStore, EventWriter


def make_event(n=0, **kw):
    base = dict(
        request_id=f"req-{n:08d}",
        ts=1000.0 + n,
        client_ip="203.0.113.9",
        method="GET",
        path="/",
        query="",
        headers={"host": "x"},
        body="",
        body_truncated=False,
        status=200,
        latency_ms=1.5,
        mode="learning",
    )
    base.update(kw)
    return Event(**base)


def test_insert_recent_count():
    store = EventStore(":memory:")
    store.insert_many([make_event(1), make_event(2, status=404)])
    assert store.count() == 2
    rows = store.recent(10)
    assert rows[0]["request_id"] == "req-00000002" and rows[0]["status"] == 404
    assert store.ping()


def test_newer_schema_refused(tmp_path):
    path = tmp_path / "e.sqlite3"
    EventStore(str(path)).close()
    conn = sqlite3.connect(path)
    conn.execute(f"PRAGMA user_version={SCHEMA_VERSION + 1}")
    conn.commit()
    conn.close()
    with pytest.raises(StoreError):
        EventStore(str(path))


def test_file_store_persists(tmp_path):
    path = str(tmp_path / "sub" / "e.sqlite3")
    s = EventStore(path)
    s.insert_many([make_event(1)])
    s.close()
    assert EventStore(path).count() == 1


async def test_writer_batches_and_drains():
    store = EventStore(":memory:")
    writer = EventWriter(store, queue_size=100)
    await writer.start()
    for i in range(25):
        assert writer.submit(make_event(i))
    await writer.drain()
    assert store.count() == 25 and writer.stats.written == 25
    await writer.stop()


async def test_full_queue_drops_instead_of_blocking():
    writer = EventWriter(EventStore(":memory:"), queue_size=2)  # not started: queue fills
    assert writer.submit(make_event(1)) and writer.submit(make_event(2))
    assert writer.submit(make_event(3)) is False
    assert writer.stats.dropped == 1


async def test_write_failure_is_counted_not_raised():
    class Broken(EventStore):
        def insert_many(self, events):
            raise sqlite3.OperationalError("disk full")

    writer = EventWriter(Broken(":memory:"), queue_size=10)
    await writer.start()
    writer.submit(make_event(1))
    await writer.drain()
    assert writer.stats.errors == 1 and writer.stats.dropped == 1
    await writer.stop()


def test_migration_from_v1_keeps_old_rows_and_adds_columns(tmp_path):
    path = str(tmp_path / "old.sqlite3")
    conn = sqlite3.connect(path)
    conn.executescript(
        """CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT NOT NULL,
        ts REAL NOT NULL, client_ip TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL,
        query TEXT NOT NULL, headers TEXT NOT NULL, body TEXT NOT NULL,
        body_truncated INTEGER NOT NULL, status INTEGER NOT NULL, latency_ms REAL NOT NULL,
        upstream_ms REAL, mode TEXT NOT NULL, error TEXT);
        INSERT INTO events (request_id, ts, client_ip, method, path, query, headers, body,
          body_truncated, status, latency_ms, mode)
          VALUES ('old-request-1', 1.0, '1.1.1.1', 'GET', '/', '', '{}', '', 0, 200, 1.0, 'learning');
        PRAGMA user_version=1;"""
    )
    conn.commit()
    conn.close()

    store = EventStore(path)
    old = store.recent(1)[0]
    assert old["request_id"] == "old-request-1" and old["label"] is None and old["score"] is None
    store.insert_many(
        [
            make_event(
                2,
                score=90,
                label="sqli",
                signals=[{"rule": "SQLI-001"}],
                features={"entropy": 1.0},
                detect_ms=0.4,
            )
        ]
    )
    new = store.recent(1)[0]
    assert new["label"] == "sqli" and new["score"] == 90 and new["detect_ms"] == 0.4
    assert store._conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
