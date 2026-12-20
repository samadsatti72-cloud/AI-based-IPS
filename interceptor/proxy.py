"""Reverse proxy that forwards traffic to the protected app, records each request, and (in
Prevent mode) rejects attacks.

Learning and Detect modes forward everything and only record what Prevent mode would have
done ("would-block"). Events are masked and written asynchronously; a logging or detection
failure can never break a request.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse

from common.masking import mask_body, mask_cards, mask_headers, mask_query_string
from detection.engine import Detection, Detector
from detection.inputs import RequestView
from response.allowlist import Allowlist
from response.blocklist import Block, BlockList
from response.engine import Decision, ResponseEngine

from .clientip import is_trusted_peer, parse_trusted, resolve_client_ip
from .config import Settings
from .store import Event, EventStore, EventWriter

log = logging.getLogger("aiips.proxy")

RESERVED = "/__ips"
HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
}
_DROP_REQUEST = HOP_BY_HOP | {"content-length", "accept-encoding", "x-request-id"}
_DROP_RESPONSE = HOP_BY_HOP | {"content-length", "content-encoding"}
_REQ_ID_RE = re.compile(r"^[A-Za-z0-9._-]{8,64}$")
_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]


async def _read_body(request: Request, limit: int) -> bytes | None:
    """Read the request body; return None if it exceeds the limit."""
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        return None
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def create_app(
    settings: Settings,
    upstream: httpx.AsyncClient | None = None,
    store: EventStore | None = None,
    detector: Detector | None = None,
    engine: ResponseEngine | None = None,
) -> FastAPI:
    trusted = parse_trusted(settings.trusted_proxies)
    detector = detector or Detector()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        client = upstream or httpx.AsyncClient(
            base_url=settings.upstream_url,
            timeout=settings.upstream_timeout_s,
            follow_redirects=False,
            limits=httpx.Limits(max_connections=200, max_keepalive_connections=50),
        )
        event_store = store or EventStore(settings.events_db_path)
        writer = EventWriter(event_store, settings.queue_size)
        await writer.start()
        app.state.client = client
        app.state.store = event_store
        app.state.writer = writer
        response_engine = engine or ResponseEngine(
            settings.policy(),
            Allowlist(parse_trusted(settings.allowlist_ips), settings.allowlist_paths),
            BlockList(repo=event_store),
        )
        app.state.engine = response_engine
        try:
            await asyncio.to_thread(response_engine.blocklist.refresh)
        except Exception:  # noqa: BLE001 - start without persisted bans rather than not at all
            log.exception("could not load persisted bans")
        sync_task = asyncio.create_task(_sync_bans(response_engine.blocklist))
        log.info("started mode=%s upstream=%s", settings.mode, settings.upstream_url)
        if settings.mode == "prevent":
            log.warning("PREVENT mode: attacks get 403 and the client IP is banned for a while")
            if not settings.trusted_proxies:
                log.warning(
                    "TRUSTED_PROXIES is empty. If this proxy sits behind a load balancer or CDN, "
                    "every visitor shares one address and one attack would ban them all. "
                    "Set TRUSTED_PROXIES and put admin and monitoring IPs in ALLOWLIST_IPS."
                )
        try:
            yield
        finally:
            sync_task.cancel()
            await asyncio.gather(sync_task, return_exceptions=True)
            await writer.stop()
            if upstream is None:
                await client.aclose()
            if store is None:
                event_store.close()

    async def _sync_bans(blocklist: BlockList) -> None:
        """Pick up bans lifted or added from outside this process (CLI, later the dashboard)."""
        while True:
            await asyncio.sleep(settings.block_sync_s)
            try:
                await asyncio.to_thread(blocklist.refresh)
            except Exception:  # noqa: BLE001
                log.exception("ban sync failed")

    app = FastAPI(
        title="AI-IPS interceptor",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    @app.get(f"{RESERVED}/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get(f"{RESERVED}/readyz")
    async def readyz(request: Request) -> JSONResponse:
        upstream_ok = False
        try:
            await request.app.state.client.head("/", timeout=2.0)  # any response = reachable
            upstream_ok = True
        except httpx.HTTPError:
            pass
        store_ok = request.app.state.store.ping()
        ready = upstream_ok and store_ok
        return JSONResponse(
            {"ready": ready, "upstream": upstream_ok, "store": store_ok},
            status_code=200 if ready else 503,
        )

    def _forbidden(req_id: str) -> Response:
        # Deliberately generic: no score, rule, or ban details for the client.
        return PlainTextResponse(
            "Forbidden",
            status_code=403,
            headers={"x-request-id": req_id, "cache-control": "no-store"},
        )

    async def _persist_ban(request: Request, block: Block) -> None:
        stats = request.app.state.writer.stats
        stats.blocks += 1
        log.warning(
            "BLOCK client=%s request_id=%s reason=%s banned_for=%ds",
            block.target,
            block.request_id,
            block.reason,
            int(block.expires_at - block.created_at),
        )
        try:
            await asyncio.to_thread(request.app.state.engine.blocklist.persist, block)
        except Exception:  # noqa: BLE001 - the ban stays active in memory
            stats.persist_errors += 1
            log.exception("could not persist ban for %s", block.target)

    def record(
        request: Request,
        req_id: str,
        client_ip: str,
        body: bytes,
        status: int,
        started: float,
        upstream_ms: float | None,
        error: str | None,
        detection: Detection | None = None,
        action: str | None = None,
    ) -> None:
        """Build a masked event and queue it. Never raises."""
        try:
            text, truncated = mask_body(
                body, request.headers.get("content-type"), settings.inspect_bytes
            )
            raw_headers = [
                (k.decode("latin-1"), v.decode("latin-1")) for k, v in request.headers.raw
            ]
            request.app.state.writer.submit(
                Event(
                    request_id=req_id,
                    ts=time.time(),
                    client_ip=client_ip,
                    method=request.method,
                    path=mask_cards(request.url.path[:2048]),
                    query=mask_query_string(request.url.query[:4096]),
                    headers=mask_headers(raw_headers),
                    body=text,
                    body_truncated=truncated,
                    status=status,
                    latency_ms=(time.perf_counter() - started) * 1000,
                    upstream_ms=upstream_ms,
                    mode=settings.mode,
                    error=error,
                    score=detection.score if detection else None,
                    label=detection.label if detection else None,
                    signals=[sig.as_dict() for sig in detection.signals] if detection else None,
                    features=detection.features if detection else None,
                    detect_ms=detection.detect_ms if detection else None,
                    action=action,
                )
            )
        except Exception:  # noqa: BLE001 - fail-open: capture problems must not affect traffic
            request.app.state.writer.stats.record_errors += 1
            log.exception("failed to record event request_id=%s", req_id)

    @app.api_route("/{full_path:path}", methods=_METHODS)
    async def forward(request: Request) -> Response:
        started = time.perf_counter()
        path = request.url.path
        if path == RESERVED or path.startswith(RESERVED + "/"):
            return PlainTextResponse("Not Found", status_code=404)

        incoming_id = request.headers.get("x-request-id", "")
        req_id = incoming_id if _REQ_ID_RE.match(incoming_id) else uuid.uuid4().hex
        peer = request.client.host if request.client else ""
        peer_trusted = is_trusted_peer(peer, trusted)
        xff_in = request.headers.get("x-forwarded-for")
        client_ip = resolve_client_ip(peer, xff_in, trusted)
        raw_bytes = request.scope.get("raw_path")
        raw_only = raw_bytes.decode("latin-1") if raw_bytes else path
        eng: ResponseEngine = request.app.state.engine

        banned = eng.pre_check(client_ip, raw_only, settings.mode)
        if banned is not None:  # known bad client: no body read, no inspection
            record(request, req_id, client_ip, b"", 403, started, None, None, None, "banned")
            return _forbidden(req_id)

        body = await _read_body(request, settings.max_body_bytes)
        if body is None:
            record(request, req_id, client_ip, b"", 413, started, None, "body too large")
            return PlainTextResponse(
                "Request body too large", status_code=413, headers={"x-request-id": req_id}
            )

        headers = [
            (k.decode("latin-1"), v.decode("latin-1"))
            for k, v in request.headers.raw
            if k.decode("latin-1").lower()
            not in _DROP_REQUEST | {"x-forwarded-for", "x-forwarded-proto", "x-forwarded-host"}
        ]
        xfp_in = request.headers.get("x-forwarded-proto", "")
        headers += [
            ("accept-encoding", "identity"),
            ("x-request-id", req_id),
            ("x-forwarded-for", f"{xff_in}, {peer}" if peer_trusted and xff_in else peer),
            (
                "x-forwarded-proto",
                xfp_in if peer_trusted and xfp_in in ("http", "https") else request.url.scheme,
            ),
            (
                "x-forwarded-host",
                request.headers.get("x-forwarded-host", "")
                if peer_trusted and request.headers.get("x-forwarded-host")
                else request.headers.get("host", ""),
            ),
        ]

        raw_path = request.scope.get("raw_path")
        target = raw_path.decode("latin-1") if raw_path else path
        # raw_path may start with "//"; keep the path from being read as an authority.
        if target.startswith("//"):
            target = "/%2F" + target[2:]
        qs = request.scope.get("query_string", b"").decode("latin-1")
        if qs:
            target = f"{target}?{qs}"

        detection: Detection | None = None
        if settings.detection_enabled:
            try:
                detection = detector.inspect(
                    RequestView(
                        method=request.method,
                        raw_path=target.split("?", 1)[0],
                        raw_query=qs,
                        headers=tuple(
                            (k.decode("latin-1"), v.decode("latin-1"))
                            for k, v in request.headers.raw
                        ),
                        body=body,
                        content_type=request.headers.get("content-type"),
                    )
                )
            except Exception:  # noqa: BLE001 - fail-open: detection problems never block traffic
                request.app.state.writer.stats.detect_errors += 1
                log.exception("detection failed request_id=%s", req_id)
            else:
                if detection.signals:
                    log.warning(
                        "detection request_id=%s client=%s label=%s score=%d rules=%s",
                        req_id,
                        client_ip,
                        detection.label,
                        detection.score,
                        sorted({sig.rule_id for sig in detection.signals}),
                    )

        decision = Decision("allow")
        if detection is not None:
            decision = eng.decide(
                client_ip,
                raw_only,
                settings.mode,
                detection.score,
                detection.label,
                sorted({sig.rule_id for sig in detection.signals}),
                req_id,
            )
            if decision.new_block is not None:
                await _persist_ban(request, decision.new_block)
        action = decision.action if detection is not None else None
        if decision.rejects:
            record(request, req_id, client_ip, body, 403, started, None, None, detection, action)
            return _forbidden(req_id)

        client: httpx.AsyncClient = request.app.state.client
        upstream_started = time.perf_counter()
        try:
            resp = await client.send(
                client.build_request(request.method, target, headers=headers, content=body or None)
            )
        except httpx.TimeoutException:
            record(
                request,
                req_id,
                client_ip,
                body,
                504,
                started,
                None,
                "upstream timeout",
                detection,
                action,
            )
            return PlainTextResponse(
                "Gateway Timeout", status_code=504, headers={"x-request-id": req_id}
            )
        except httpx.HTTPError as exc:
            record(
                request,
                req_id,
                client_ip,
                body,
                502,
                started,
                None,
                f"upstream error: {type(exc).__name__}",
                detection,
                action,
            )
            return PlainTextResponse(
                "Bad Gateway", status_code=502, headers={"x-request-id": req_id}
            )
        upstream_ms = (time.perf_counter() - upstream_started) * 1000

        response = Response(content=resp.content, status_code=resp.status_code)
        for name, value in resp.headers.multi_items():
            if name.lower() not in _DROP_RESPONSE:
                response.headers.append(name, value)
        response.headers["x-request-id"] = req_id

        record(
            request,
            req_id,
            client_ip,
            body,
            resp.status_code,
            started,
            upstream_ms,
            None,
            detection,
            action,
        )
        return response

    return app
