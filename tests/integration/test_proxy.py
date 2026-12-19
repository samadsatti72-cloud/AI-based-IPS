import httpx

from interceptor.masking import MASK


async def events(app):
    await app.state.writer.drain()
    return app.state.store.recent(100)


async def test_get_passthrough_preserves_raw_query(make_proxy):
    client, app = await make_proxy()
    r = await client.get("/search?q=%27%20OR%20%271%27%3D%271")
    assert r.status_code == 200 and "Monitor" in r.text
    assert r.headers["x-request-id"]
    ev = (await events(app))[0]
    assert ev["path"] == "/search" and ev["query"] == "q=%27%20OR%20%271%27%3D%271"
    assert ev["status"] == 200 and ev["client_ip"] == "203.0.113.9" and ev["mode"] == "learning"


async def test_post_body_forwarded_and_headers_rewritten(make_proxy):
    client, app = await make_proxy()
    r = await client.post(
        "/api/echo",
        content=b'{"a": 1}',
        headers={
            "content-type": "application/json",
            "x-forwarded-for": "6.6.6.6",
            "accept-encoding": "gzip",
        },
    )
    echoed = r.json()
    assert echoed["body"] == '{"a": 1}'
    assert echoed["headers"]["x-forwarded-for"] == "203.0.113.9"  # client-supplied value dropped
    assert echoed["headers"]["accept-encoding"] == "identity"
    assert echoed["headers"]["x-request-id"] == r.headers["x-request-id"]


async def test_request_id_accepted_only_when_well_formed(make_proxy):
    client, _ = await make_proxy()
    r = await client.get("/api/health", headers={"x-request-id": "abc-12345678"})
    assert r.headers["x-request-id"] == "abc-12345678"
    r = await client.get("/api/health", headers={"x-request-id": "bad id\t"})
    assert len(r.headers["x-request-id"]) == 32


async def test_secrets_are_masked_in_stored_events(make_proxy):
    client, app = await make_proxy()
    await client.post(
        "/login",
        data={"username": "admin", "password": "hunter2-secret"},
        headers={"cookie": "sid=topsecret", "authorization": "Bearer abc"},
    )
    ev = (await events(app))[0]
    stored = str(ev)
    assert (
        "hunter2-secret" not in stored and "topsecret" not in stored and "Bearer abc" not in stored
    )
    assert f"password={MASK}" in ev["body"] and "username=admin" in ev["body"]
    assert '"cookie": "[MASKED]"' in ev["headers"]


async def test_trusted_proxy_chain_sets_client_ip(make_proxy):
    client, app = await make_proxy(client_addr=("10.0.0.2", 1), trusted_proxies=("10.0.0.0/8",))
    r = await client.get("/api/echo", headers={"x-forwarded-for": "198.51.100.7"})
    assert r.json()["headers"]["x-forwarded-for"] == "198.51.100.7, 10.0.0.2"
    assert (await events(app))[0]["client_ip"] == "198.51.100.7"


async def test_reserved_paths(make_proxy):
    client, app = await make_proxy()
    assert (await client.get("/__ips/healthz")).json() == {"status": "ok"}
    assert (await client.get("/__ips/secret")).status_code == 404
    assert (await client.get("/__ips")).status_code == 404
    assert await events(app) == []  # health and reserved paths are not app traffic


async def test_double_slash_path_cannot_redirect_upstream(make_proxy):
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.host, request.url.raw_path))
        return httpx.Response(200, text="ok")

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://demo")
    client, _ = await make_proxy(upstream=upstream)
    r = await client.get("//evil.example/steal")
    assert r.status_code == 200
    assert seen and seen[0][0] == "demo"
    await upstream.aclose()


async def test_multiple_set_cookie_headers_preserved(make_proxy):
    def handler(request):
        return httpx.Response(200, headers=[("set-cookie", "a=1"), ("set-cookie", "b=2")])

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://demo")
    client, _ = await make_proxy(upstream=upstream)
    r = await client.get("/")
    assert r.headers.get_list("set-cookie") == ["a=1", "b=2"]
    await upstream.aclose()


async def test_upstream_down_returns_502_and_is_recorded(make_proxy):
    def handler(request):
        raise httpx.ConnectError("refused")

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://demo")
    client, app = await make_proxy(upstream=upstream)
    r = await client.get("/anything")
    assert r.status_code == 502 and "x-request-id" in r.headers
    ev = (await events(app))[0]
    assert ev["status"] == 502 and "ConnectError" in ev["error"]
    ready = await client.get("/__ips/readyz")
    assert ready.status_code == 503 and ready.json()["upstream"] is False
    await upstream.aclose()


async def test_upstream_timeout_returns_504(make_proxy):
    def handler(request):
        raise httpx.ReadTimeout("slow")

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://demo")
    client, _ = await make_proxy(upstream=upstream)
    assert (await client.get("/")).status_code == 504
    await upstream.aclose()


async def test_oversized_body_rejected_with_413(make_proxy):
    client, app = await make_proxy(max_body_bytes=100)
    r = await client.post("/api/echo", content=b"x" * 500)
    assert r.status_code == 413
    assert (await events(app))[0]["status"] == 413


async def test_ready_when_everything_is_up(make_proxy):
    client, _ = await make_proxy()
    r = await client.get("/__ips/readyz")
    assert r.status_code == 200 and r.json() == {"ready": True, "upstream": True, "store": True}


async def test_capture_failure_does_not_break_traffic(make_proxy):
    client, app = await make_proxy()

    def boom(_event):
        raise RuntimeError("capture exploded")

    app.state.writer.submit = boom
    r = await client.get("/api/health")
    assert r.status_code == 200 and r.json() == {"status": "ok"}
    assert app.state.writer.stats.record_errors == 1


async def test_failing_store_does_not_break_traffic(make_proxy):
    client, app = await make_proxy()

    def broken_insert(_events):
        raise OSError("disk full")

    app.state.store.insert_many = broken_insert
    assert (await client.get("/api/health")).status_code == 200
    await app.state.writer.drain()
    assert app.state.writer.stats.errors == 1


async def test_binary_body_not_stored(make_proxy):
    client, app = await make_proxy()
    await client.post(
        "/api/echo", content=b"\x89PNG\r\n\x00\x01", headers={"content-type": "image/png"}
    )
    assert "not stored" in (await events(app))[0]["body"]
