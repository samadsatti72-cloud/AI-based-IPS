import pytest

from demo_app.__main__ import check_bind, is_loopback


async def test_normal_search_and_login(demo_client):
    r = await demo_client.get("/search", params={"q": "lap"})
    assert r.status_code == 200 and "Laptop" in r.text and "Phone" not in r.text
    r = await demo_client.post("/login", data={"username": "admin", "password": "wrong"})
    assert r.status_code == 401


async def test_sqli_in_search_dumps_all_products(demo_client):
    r = await demo_client.get("/search", params={"q": "' OR '1'='1"})
    assert r.status_code == 200 and "Phone" in r.text and "Monitor" in r.text


async def test_sqli_login_bypass(demo_client):
    r = await demo_client.post("/login", data={"username": "admin'--", "password": "x"})
    assert r.status_code == 200 and r.json() == {"ok": True, "user": "admin", "role": "admin"}


async def test_reflected_xss(demo_client):
    payload = "<script>alert(1)</script>"
    r = await demo_client.get("/search", params={"q": payload})
    assert payload in r.text


async def test_health_and_echo(demo_client):
    assert (await demo_client.get("/api/health")).json() == {"status": "ok"}
    r = await demo_client.post("/api/echo?a=1", content=b"hello")
    assert r.json()["body"] == "hello" and r.json()["query"] == "a=1"


def test_refuses_non_loopback_bind_without_opt_in():
    assert is_loopback("127.0.0.1") and is_loopback("::1") and is_loopback("localhost")
    assert not is_loopback("0.0.0.0")
    check_bind("127.0.0.1", False)
    check_bind("0.0.0.0", True)
    with pytest.raises(SystemExit):
        check_bind("0.0.0.0", False)
