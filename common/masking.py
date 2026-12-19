"""Masking of sensitive data before anything is stored (NFR-7).

Rules: secrets in passwords, tokens, cookies, API keys, and card-like numbers
(Luhn-valid) are replaced. Payload text that is *not* sensitive is kept exactly
as sent (including URL-encoding) so later detection stages see the real attack.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import unquote_plus

MASK = "[MASKED]"
MASK_CARD = "[MASKED-CARD]"

_SENSITIVE_SUBSTRINGS = (
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "secret",
    "token",
    "apikey",
    "authorization",
    "cookie",
    "session",
    "csrf",
    "credential",
    "privatekey",
)
_SENSITIVE_EXACT = {"otp", "pin", "cvv", "cvc", "auth", "ssn"}

_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_KV_RE = re.compile(
    r"""(?ix)
    (["']?[\w.-]*(?:password|passwd|passphrase|pwd|secret|token|api[-_]?key|
        authorization|cookie|csrf|credential)[\w.-]*["']?\s*[:=]\s*)
    ("[^"]*"|'[^']*'|[^\s&,;}\]]+)
    """
)
_BINARY_TYPES = {"application/octet-stream", "application/pdf", "application/zip"}


def is_sensitive_key(key: str) -> bool:
    norm = re.sub(r"[^a-z0-9]", "", key.lower())
    if not norm:
        return False
    if norm in _SENSITIVE_EXACT:
        return True
    return any(s in norm for s in _SENSITIVE_SUBSTRINGS)


def _luhn_ok(digits: str) -> bool:
    total, flip = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if flip:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        flip = not flip
    return total % 10 == 0


def mask_cards(text: str) -> str:
    def repl(match: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", match.group())
        return MASK_CARD if 13 <= len(digits) <= 19 and _luhn_ok(digits) else match.group()

    return _CARD_RE.sub(repl, text)


def mask_query_string(qs: str) -> str:
    """Mask values of sensitive keys in a raw query string, leaving the rest byte-for-byte."""
    parts = []
    for part in qs.split("&"):
        key, sep, _value = part.partition("=")
        if sep and is_sensitive_key(unquote_plus(key)):
            parts.append(f"{key}={MASK}")
        else:
            parts.append(part)
    return mask_cards("&".join(parts))


def _mask_json(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: (MASK if is_sensitive_key(str(k)) else _mask_json(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_mask_json(v) for v in obj]
    if isinstance(obj, str):
        return mask_cards(obj)
    return obj


def _mask_text(text: str) -> str:
    return mask_cards(_KV_RE.sub(lambda m: m.group(1) + MASK, text))


def mask_headers(items: Iterable[tuple[str, str]]) -> dict[str, str]:
    """Lower-case header names, join duplicates, mask sensitive values, cap length."""
    out: dict[str, str] = {}
    for name, value in items:
        key = name.lower()
        shown = MASK if is_sensitive_key(key) else value[:512]
        out[key] = f"{out[key]}, {shown}" if key in out else shown
    return out


def mask_body(body: bytes, content_type: str | None, limit: int) -> tuple[str, bool]:
    """Return (masked text, truncated). Binary and multipart bodies are not stored."""
    if not body:
        return "", False
    ctype = (content_type or "").split(";")[0].strip().lower()
    if (
        ctype.startswith("multipart/")
        or ctype in _BINARY_TYPES
        or ctype.startswith(("image/", "audio/", "video/"))
    ):
        return f"[{ctype or 'binary'} body, {len(body)} bytes not stored]", False

    text = body.decode("utf-8", errors="replace")
    if "\x00" in text[:1024]:
        return f"[binary body, {len(body)} bytes not stored]", False

    stripped = text.lstrip()
    if ctype == "application/json" or ctype.endswith("+json") or stripped[:1] in ("{", "["):
        try:
            text = json.dumps(_mask_json(json.loads(text)), ensure_ascii=False)
        except ValueError:
            text = _mask_text(text)
    elif ctype == "application/x-www-form-urlencoded":
        text = mask_query_string(text)
    else:
        text = _mask_text(text)

    if len(text) > limit:
        return f"{text[:limit]}...[truncated {len(text) - limit} chars]", True
    return text, False
