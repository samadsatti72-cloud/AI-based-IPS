"""Turn an HTTP request into the list of places an attack could hide."""

from __future__ import annotations

import json
from dataclasses import dataclass
from urllib.parse import unquote_plus

MAX_FIELDS = 200
MAX_VALUE_CHARS = 8192
INSPECTED_HEADERS = ("user-agent", "referer", "origin", "x-forwarded-for")
_SKIP_BODY_PREFIXES = ("image/", "audio/", "video/")
_SKIP_BODY_TYPES = {"application/octet-stream", "application/pdf", "application/zip"}


@dataclass(frozen=True)
class Field:
    location: str  # "path", "query:q", "body:username", "header:user-agent", "cookie:sid"
    value: str  # still encoded: normalization decodes it and counts the layers


@dataclass(frozen=True)
class RequestView:
    method: str
    raw_path: str
    raw_query: str
    headers: tuple[tuple[str, str], ...]
    body: bytes
    content_type: str | None


@dataclass(frozen=True)
class Extracted:
    fields: list[Field]
    truncated: bool  # some value or the field list was cut to stay within limits


class _Collector:
    def __init__(self) -> None:
        self.fields: list[Field] = []
        self.truncated = False

    def add(self, location: str, value: str) -> None:
        if len(self.fields) >= MAX_FIELDS:
            self.truncated = True
            return
        if len(value) > MAX_VALUE_CHARS:
            value = value[:MAX_VALUE_CHARS]
            self.truncated = True
        if value:
            self.fields.append(Field(location, value))


def _pairs(raw: str, prefix: str, out: _Collector) -> None:
    for part in raw.split("&"):
        if not part:
            continue
        key, _sep, value = part.partition("=")
        name = unquote_plus(key)[:60] or "?"
        out.add(f"{prefix}:{name}", value)
        if key and any(c in key for c in "%<'\"(;"):  # names can carry payloads too
            out.add(f"{prefix}-name", key)


def _walk_json(node: object, path: str, out: _Collector) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            out.add(f"body-key:{path}", str(key))
            _walk_json(value, f"{path}.{key}"[:60], out)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            _walk_json(item, f"{path}[{i}]"[:60], out)
    elif isinstance(node, str):
        out.add(f"body:{path.lstrip('.') or '$'}", node)


def extract_fields(req: RequestView) -> Extracted:
    out = _Collector()
    out.add("path", req.raw_path)
    if req.raw_query:
        _pairs(req.raw_query, "query", out)

    header_map = {k.lower(): v for k, v in req.headers}
    for name in INSPECTED_HEADERS:
        if name in header_map:
            out.add(f"header:{name}", header_map[name])
    if "cookie" in header_map:
        for part in header_map["cookie"].split(";"):
            key, _sep, value = part.strip().partition("=")
            out.add(f"cookie:{key[:40] or '?'}", value)

    ctype = (req.content_type or "").split(";")[0].strip().lower()
    if req.body and ctype not in _SKIP_BODY_TYPES and not ctype.startswith(_SKIP_BODY_PREFIXES):
        text = req.body[: MAX_VALUE_CHARS * 4].decode("utf-8", errors="replace")
        if len(req.body) > MAX_VALUE_CHARS * 4:
            out.truncated = True
        if ctype == "application/x-www-form-urlencoded":
            _pairs(text, "body", out)
        elif ctype == "application/json" or ctype.endswith("+json") or text.lstrip()[:1] in "{[":
            try:
                _walk_json(json.loads(text), "", out)
            except ValueError:
                out.add("body", text)
        else:
            # multipart, XML, plain text, anything else: inspect it as raw text
            out.add("body", text)
    return Extracted(out.fields, out.truncated)
