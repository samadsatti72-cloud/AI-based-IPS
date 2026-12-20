import asyncio
import json
import time

import httpx
import pytest

from interceptor.store import EventStore
from response.allowlist import Allowlist
from response.blocklist import BlockList
from response.engine import ResponseEngine
from response.policy import Policy
from tests.data.payloads import BENIGN

ATTACK = "/search?q=%27%20OR%20%271%27%3D%271"
OTHER = "198.51.100.4"


class CountingUpstream:
    """Upstream stand-in that counts how many requests actually reached the protected app."""

    def __init__(self):
        self.calls = 0
        self.client = httpx.AsyncClient(
            transport=httpx.MockTransport(self._handle), base_url="http://demo"
        )

    def _handle(self, request):
        self.calls += 1
        return httpx.Response(200, text="from the app")


@pytest.fixture
async def upstream():
    u = CountingUpstream()
    yield u
    await u.client.aclose()


async def events(app, n=100):
    await app.state.writer.drain()
    return app.state.store.recent(n)


class Clock:
    def __init__(self):
        self.now = time.time()

    def __call__(self):
        return self.now


def engine_with(clock, store=None, allow=(), **policy):
    return ResponseEngine(Policy(**policy), Allowlist(allow), BlockList(store, clock), clock)


# ---- the core promise ----


async def test_prevent_blocks_the_attack_and_bans_the_client(make_proxy, make_client, upstream):
    client, app = await make_proxy(upstream=upstream.client, mode="prevent")

    r = await client.get(ATTACK)
    assert r.status_code == 403 and r.text == "Forbidden"
    assert r.headers["x-request-id"] and r.headers["cache-control"] == "no-store"
    assert "sqli" not in r.text.lower() and "score" not in r.text.lower()  # nothing leaks
    assert upstream.calls == 0  # the app never saw the attack

    first = (await events(app))[0]
    assert first["status"] == 403 and first["action"] == "block" and first["label"] == "sqli"

    # the ban applies to everything from that client, even harmless requests
    r = await client.get("/api/health")
    assert r.status_code == 403 and upstream.calls == 0
    banned = (await events(app))[0]
    assert banned["action"] == "banned" and banned["label"] is None and banned["detect_ms"] is None

    # other clients are unaffected
    other = make_client(app, OTHER)
    assert (await other.get("/api/health")).status_code == 200 and upstream.calls == 1

    rows = app.state.store.list_blocks(now=time.time())
    assert (
        len(rows) == 1 and rows[0]["target"] == "203.0.113.9" and rows[0]["created_by"] == "system"
    )
    assert 890 < rows[0]["expires_at"] - rows[0]["created_at"] <= 900


@pytest.mark.parametrize("mode", ["learning", "detect"])
async def test_other_modes_only_record_would_block(make_proxy, upstream, mode):
    client, app = await make_proxy(upstream=upstream.client, mode=mode)
    assert (await client.get(ATTACK)).status_code == 200 and upstream.calls == 1
    assert (await events(app))[0]["action"] == "would-block"
    assert app.state.store.list_blocks(now=time.time()) == []


async def test_xss_and_password_injection_are_blocked_too(make_proxy, make_client, upstream):
    client, app = await make_proxy(upstream=upstream.client, mode="prevent")
    r = await client.post("/login", data={"username": "<script>alert(1)</script>", "password": "x"})
    assert r.status_code == 403

    other = make_client(app, OTHER)
    r = await other.post("/login", data={"username": "bob", "password": "' OR '1'='1"})
    assert r.status_code == 403 and upstream.calls == 0
    ev = (await events(app))[0]
    assert (
        ev["action"] == "block" and "OR" not in ev["body"]
    )  # blocked, yet the password is not stored


async def test_weak_signals_are_flagged_but_never_blocked(make_proxy, upstream):
    client, app = await make_proxy(upstream=upstream.client, mode="prevent")
    for q in ("select+one+from+the+list", "alert%281%29", "1+order+by+3--"):
        assert (await client.get(f"/search?q={q}")).status_code == 200
    assert {e["action"] for e in await events(app)} == {"flag"}
    assert app.state.store.list_blocks(now=time.time()) == []


async def test_benign_traffic_is_never_blocked(make_proxy, upstream):
    client, app = await make_proxy(upstream=upstream.client, mode="prevent")
    for value in BENIGN:
        r = await client.get(f"/search?q={value}")
        assert r.status_code == 200, value
    assert upstream.calls == len(BENIGN)
    assert {e["action"] for e in await events(app, 500)} == {"allow"}


async def test_health_endpoints_work_for_banned_clients(make_proxy, upstream):
    client, _ = await make_proxy(upstream=upstream.client, mode="prevent")
    await client.get(ATTACK)
    assert (await client.get("/__ips/healthz")).status_code == 200  # load balancers keep working


# ---- allowlist ----


async def test_allowlisted_ip_is_inspected_but_never_blocked(make_proxy, upstream):
    client, app = await make_proxy(
        upstream=upstream.client, mode="prevent", allowlist_ips=("203.0.113.0/24",)
    )
    assert (await client.get(ATTACK)).status_code == 200 and upstream.calls == 1
    ev = (await events(app))[0]
    assert ev["label"] == "sqli" and ev["action"] == "allowlisted"
    assert app.state.store.list_blocks(now=time.time()) == []


async def test_allowlisted_path_cannot_be_abused_with_traversal(make_proxy, upstream):
    client, app = await make_proxy(
        upstream=upstream.client, mode="prevent", allowlist_paths=("/api/echo",)
    )
    ok = await client.get("/api/echo?q=%27%20OR%20%271%27%3D%271")
    assert ok.status_code == 200  # the webhook path itself is exempt

    for path in ("/api/echo/%2e%2e/search", "/api/echo//x"):
        client2 = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=("192.0.2.77", 1)), base_url="http://x"
        )
        r = await client2.get(path + "?q=%27%20OR%20%271%27%3D%271")
        await client2.aclose()
        assert r.status_code == 403, path


# ---- ban lifecycle ----


async def test_ban_expires(make_proxy, upstream):
    clock = Clock()
    client, app = await make_proxy(
        upstream=upstream.client,
        mode="prevent",
        engine=engine_with(clock, ban_seconds=60, long_ban_seconds=3600),
    )
    assert (await client.get(ATTACK)).status_code == 403
    assert (await client.get("/api/health")).status_code == 403
    clock.now += 61
    assert (await client.get("/api/health")).status_code == 200


async def test_repeat_offender_and_certain_attacks_get_long_bans(make_proxy, make_client, upstream):
    clock = Clock()
    store = EventStore(":memory:")
    client, app = await make_proxy(
        upstream=upstream.client,
        mode="prevent",
        store=store,
        engine=engine_with(clock, store, ban_seconds=60, long_ban_seconds=3600, repeat_strikes=3),
    )
    lengths = []
    for _ in range(3):
        assert (await client.get(ATTACK)).status_code == 403
        clock.now += 61
    rows = sorted(app.state.store.list_blocks(only_active=False), key=lambda r: r["id"])
    lengths = [round(r["expires_at"] - r["created_at"]) for r in rows]
    assert lengths == [60, 60, 3600]

    other = make_client(app, OTHER)  # a script tag scores 100: straight to the long ban
    assert (await other.get("/search?q=%3Cscript%3Ealert(1)%3C/script%3E")).status_code == 403
    last = app.state.store.list_blocks(limit=1, only_active=False)[0]
    assert round(last["expires_at"] - last["created_at"]) == 3600


async def test_bans_survive_a_restart(make_proxy, upstream):
    store = EventStore(":memory:")
    client, _ = await make_proxy(upstream=upstream.client, mode="prevent", store=store)
    assert (await client.get(ATTACK)).status_code == 403

    # same database, brand-new process state
    client2, _ = await make_proxy(upstream=upstream.client, mode="prevent", store=store)
    assert (await client2.get("/api/health")).status_code == 403


async def test_ban_lifted_from_outside_takes_effect_after_sync(make_proxy, upstream):
    store = EventStore(":memory:")
    client, app = await make_proxy(upstream=upstream.client, mode="prevent", store=store)
    await client.get(ATTACK)
    assert (await client.get("/api/health")).status_code == 403

    store.lift_block("203.0.113.9")  # what `blocks_cli unban` does
    await asyncio.to_thread(app.state.engine.blocklist.refresh)  # the background sync, run now
    assert (await client.get("/api/health")).status_code == 200


async def test_ban_stays_active_when_the_database_write_fails(make_proxy, upstream):
    store = EventStore(":memory:")

    def broken(_block):
        raise OSError("disk full")

    store.save_block = broken
    client, app = await make_proxy(upstream=upstream.client, mode="prevent", store=store)
    assert (await client.get(ATTACK)).status_code == 403
    assert (await client.get("/api/health")).status_code == 403  # still enforced from memory
    assert app.state.writer.stats.persist_errors == 1


async def test_burst_of_attacks_creates_one_ban(make_proxy, upstream):
    client, app = await make_proxy(upstream=upstream.client, mode="prevent")
    results = await asyncio.gather(*(client.get(ATTACK) for _ in range(40)))
    assert all(r.status_code == 403 for r in results) and upstream.calls == 0
    assert len(app.state.store.list_blocks(now=time.time())) == 1
    assert app.state.writer.stats.blocks == 1


# ---- safety ----


async def test_circuit_breaker_stops_enforcement_during_a_block_spike(
    make_proxy, make_client, upstream
):
    clock = Clock()
    client, app = await make_proxy(
        upstream=upstream.client,
        mode="prevent",
        engine=engine_with(clock, breaker_max_blocks_per_min=2, breaker_cooldown_s=300),
    )
    codes = []
    for i in range(4):
        c = make_client(app, f"192.0.2.{10 + i}")
        codes.append((await c.get(ATTACK)).status_code)
    assert codes == [403, 403, 200, 200]  # from the third block on, nothing is enforced
    actions = [e["action"] for e in await events(app)]
    assert actions[:2] == ["would-block", "would-block"]

    clock.now += 301  # cooldown over
    c = make_client(app, "192.0.2.99")
    assert (await c.get(ATTACK)).status_code == 403


async def test_without_detection_nothing_can_be_blocked(make_proxy, upstream):
    client, app = await make_proxy(
        upstream=upstream.client, mode="prevent", detection_enabled=False
    )
    assert (await client.get(ATTACK)).status_code == 200
    assert (await events(app))[0]["action"] is None


async def test_upstream_error_events_keep_the_detection_result(make_proxy):
    def boom(request):
        raise httpx.ConnectError("refused")

    down = httpx.AsyncClient(transport=httpx.MockTransport(boom), base_url="http://demo")
    client, app = await make_proxy(upstream=down)
    assert (await client.get(ATTACK)).status_code == 502
    ev = (await events(app))[0]
    assert ev["status"] == 502 and ev["label"] == "sqli" and ev["action"] == "would-block"
    assert json.loads(ev["signals"])[0]["rule"] == "SQLI-001"
    await down.aclose()
