import sqlite3
import time

from interceptor import blocks_cli, events_cli
from interceptor.store import SCHEMA_VERSION, Event, EventStore
from response.blocklist import Block


def run(cli, db, *args):
    return cli.main(["--path", str(db), *args])


def test_blocks_cli_roundtrip(tmp_path, capsys):
    db = tmp_path / "e.sqlite3"
    assert run(blocks_cli, db, "list") == 0
    assert "no bans" in capsys.readouterr().out

    assert run(blocks_cli, db, "ban", "203.0.113.5", "--minutes", "30", "--reason", "test") == 0
    assert run(blocks_cli, db, "list") == 0
    out = capsys.readouterr().out
    assert "203.0.113.5" in out and "admin" in out and "test" in out

    store = EventStore(str(db))
    active = store.load_active_blocks(time.time())
    assert [b.target for b in active] == ["203.0.113.5"]
    assert 29 * 60 < active[0].expires_at - time.time() <= 30 * 60
    store.close()

    assert run(blocks_cli, db, "unban", "203.0.113.5") == 0
    store = EventStore(str(db))
    assert store.load_active_blocks(time.time()) == []
    store.close()


def test_blocks_cli_unban_all_and_validation(tmp_path, capsys):
    db = tmp_path / "e.sqlite3"
    run(blocks_cli, db, "ban", "1.1.1.1")
    run(blocks_cli, db, "ban", "2001:db8::1")
    capsys.readouterr()
    assert run(blocks_cli, db, "unban", "--all") == 0
    assert "lifted 2" in capsys.readouterr().out
    assert run(blocks_cli, db, "ban", "not-an-ip") == 2
    assert run(blocks_cli, db, "ban", "1.1.1.1", "--minutes", "0") == 2
    assert run(blocks_cli, db, "unban") == 2


def test_block_repository_roundtrip_and_newest_wins():
    store = EventStore(":memory:")
    now = time.time()
    store.save_block(Block("9.9.9.9", "old", 90, "r1", now - 100, now + 50, "system"))
    store.save_block(Block("9.9.9.9", "new", 95, "r2", now - 10, now + 500, "system"))
    store.save_block(Block("8.8.8.8", "expired", 90, "r3", now - 1000, now - 10, "system"))
    active = {b.target: b for b in store.load_active_blocks(now)}
    assert set(active) == {"9.9.9.9"} and active["9.9.9.9"].reason == "new"
    assert len(store.list_blocks(only_active=False)) == 3
    assert len(store.list_blocks(only_active=True, now=now)) == 2


def test_migration_from_v2_adds_action_and_blocks(tmp_path):
    path = str(tmp_path / "v2.sqlite3")
    store = EventStore(path)
    store._conn.executescript("DROP TABLE blocks; ALTER TABLE events DROP COLUMN action;")
    store._conn.execute("PRAGMA user_version=2")
    store._conn.commit()
    store.close()

    migrated = EventStore(path)
    assert migrated._conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    migrated.insert_many(
        [
            Event(
                "req-00000001",
                1.0,
                "1.1.1.1",
                "GET",
                "/",
                "",
                {},
                "",
                False,
                403,
                1.0,
                "prevent",
                action="block",
            )
        ]
    )
    assert migrated.recent(1)[0]["action"] == "block"
    migrated.save_block(Block("1.1.1.1", "r", 90, "x", 1.0, 2.0, "system"))
    migrated.close()


def test_events_cli_shows_actions(tmp_path, capsys):
    db = tmp_path / "e.sqlite3"
    store = EventStore(str(db))
    store.insert_many(
        [
            Event(
                "req-00000001",
                1.0,
                "1.1.1.1",
                "GET",
                "/search",
                "q=x",
                {},
                "",
                False,
                403,
                1.0,
                "prevent",
                score=90,
                label="sqli",
                action="block",
            ),
            Event(
                "req-00000002",
                2.0,
                "1.1.1.1",
                "GET",
                "/",
                "",
                {},
                "",
                False,
                403,
                1.0,
                "prevent",
                action="banned",
            ),
        ]
    )
    store.close()
    sqlite3.connect(db).close()
    assert events_cli.main(["--path", str(db)]) == 0
    out = capsys.readouterr().out
    assert "[sqli score=90 block]" in out and "[banned client]" in out
