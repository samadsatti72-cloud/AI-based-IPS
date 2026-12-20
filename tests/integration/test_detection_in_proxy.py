import json

from common.masking import MASK
from detection.engine import Detector


async def last_event(app):
    await app.state.writer.drain()
    return app.state.store.recent(1)[0]


async def test_sqli_is_labeled_and_still_forwarded(make_proxy):
    client, app = await make_proxy()
    r = await client.get("/search?q=%27%20OR%20%271%27%3D%271")
    assert r.status_code == 200 and "Monitor" in r.text  # not blocked: the app was really attacked
    ev = await last_event(app)
    assert ev["label"] == "sqli" and ev["score"] >= 90
    signals = json.loads(ev["signals"])
    assert signals[0]["rule"] == "SQLI-001" and signals[0]["location"] == "query:q"
    assert ev["detect_ms"] is not None and ev["detect_ms"] < 50


async def test_xss_in_form_body(make_proxy):
    client, app = await make_proxy()
    r = await client.post("/login", data={"username": "<script>alert(1)</script>", "password": "x"})
    assert r.status_code == 401
    ev = await last_event(app)
    assert ev["label"] == "xss" and json.loads(ev["signals"])[0]["location"] == "body:username"


async def test_attack_in_password_is_detected_but_never_stored(make_proxy):
    client, app = await make_proxy()
    await client.post("/login", data={"username": "bob", "password": "' OR '1'='1"})
    ev = await last_event(app)
    assert ev["label"] == "sqli"  # detection saw the real value
    assert "OR" not in ev["body"] and f"password={MASK}" in ev["body"]  # storage did not
    assert json.loads(ev["signals"])[0]["evidence"] == MASK


async def test_json_body_attack(make_proxy):
    client, app = await make_proxy()
    await client.post("/api/echo", json={"profile": {"bio": "<img src=x onerror=alert(1)>"}})
    ev = await last_event(app)
    assert ev["label"] == "xss" and json.loads(ev["signals"])[0]["location"] == "body:profile.bio"


async def test_benign_request_is_normal_and_features_are_stored(make_proxy):
    client, app = await make_proxy()
    await client.get("/search?q=wireless+headphones")
    ev = await last_event(app)
    assert ev["label"] == "normal" and ev["score"] == 0 and json.loads(ev["signals"]) == []
    features = json.loads(ev["features"])
    assert features["n_params"] == 1 and features["url_length"] > 0


async def test_detection_can_be_switched_off(make_proxy):
    client, app = await make_proxy(detection_enabled=False)
    r = await client.get("/search?q=%27%20OR%20%271%27%3D%271")
    assert r.status_code == 200
    ev = await last_event(app)
    assert ev["label"] is None and ev["score"] is None and ev["features"] is None


async def test_detector_crash_does_not_break_traffic(make_proxy):
    class Exploding(Detector):
        def inspect(self, req):
            raise RuntimeError("boom")

    import httpx
    from httpx import ASGITransport

    from demo_app.main import app as demo
    from interceptor.config import Settings
    from interceptor.proxy import create_app
    from interceptor.store import EventStore

    upstream = httpx.AsyncClient(transport=ASGITransport(app=demo), base_url="http://demo")
    proxy = create_app(
        Settings(upstream_url="http://demo"),
        upstream=upstream,
        store=EventStore(":memory:"),
        detector=Exploding(),
    )
    async with proxy.router.lifespan_context(proxy):
        async with httpx.AsyncClient(
            transport=ASGITransport(app=proxy, client=("203.0.113.9", 1)),
            base_url="http://shop.test",
        ) as client:
            r = await client.get("/api/health")
            assert r.status_code == 200
            assert proxy.state.writer.stats.detect_errors == 1
            await proxy.state.writer.drain()
            assert proxy.state.store.recent(1)[0]["label"] is None
    await upstream.aclose()


async def test_detect_mode_records_but_does_not_block(make_proxy):
    client, app = await make_proxy(mode="detect")
    r = await client.get("/search?q=%27%20OR%20%271%27%3D%271")
    assert r.status_code == 200  # only Prevent mode blocks
    ev = await last_event(app)
    assert ev["label"] == "sqli" and ev["action"] == "would-block"


async def test_oversized_body_is_not_inspected_but_recorded(make_proxy):
    client, app = await make_proxy(max_body_bytes=50)
    r = await client.post("/api/echo", content=b"' or 1=1--" + b"x" * 200)
    assert r.status_code == 413
    assert (await last_event(app))["label"] is None
