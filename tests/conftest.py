from __future__ import annotations

import httpx
import pytest_asyncio
from httpx import ASGITransport

from demo_app.main import app as demo_app
from interceptor.config import Settings
from interceptor.proxy import create_app
from interceptor.store import EventStore

CLIENT = ("203.0.113.9", 5555)


@pytest_asyncio.fixture
async def demo_client():
    """HTTP client that talks to the demo app in-process (acts as the upstream)."""
    async with httpx.AsyncClient(
        transport=ASGITransport(app=demo_app), base_url="http://demo"
    ) as client:
        yield client


@pytest_asyncio.fixture
async def make_proxy(demo_client):
    """Factory: start a proxy app (in-process) in front of the demo app."""
    stack = []

    async def _make(upstream=None, client_addr=CLIENT, engine=None, store=None, **overrides):
        values = {
            "upstream_url": "http://demo",
            "events_db_path": ":memory:",
            "block_sync_s": 3600,
            **overrides,
        }
        app = create_app(
            Settings(**values),
            upstream=upstream or demo_client,
            store=store or EventStore(":memory:"),
            engine=engine,
        )
        ctx = app.router.lifespan_context(app)
        await ctx.__aenter__()
        client = httpx.AsyncClient(
            transport=ASGITransport(app=app, client=client_addr), base_url="http://shop.test"
        )
        stack.append((ctx, client))
        return client, app

    yield _make
    for ctx, client in reversed(stack):
        await client.aclose()
        await ctx.__aexit__(None, None, None)


@pytest_asyncio.fixture
async def make_client():
    """Factory: another client (different source IP) talking to an existing proxy app."""
    clients = []

    def _make(app, ip):
        client = httpx.AsyncClient(
            transport=ASGITransport(app=app, client=(ip, 4000)), base_url="http://shop.test"
        )
        clients.append(client)
        return client

    yield _make
    for client in clients:
        await client.aclose()
