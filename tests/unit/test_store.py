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
