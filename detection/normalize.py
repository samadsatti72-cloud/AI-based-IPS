"""Normalization applied before signature matching.

Attackers hide payloads with percent-encoding (often several layers), HTML entities,
full-width Unicode, inline SQL comments, and control characters. Normalizing first
means the signatures can stay simple.
"""

from __future__ import annotations

import html
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote_plus

MAX_ROUNDS = 3

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_VERSION_COMMENT_RE = re.compile(r"/\*!\d*")
_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_SPACE_RE = re.compile(r"\s+")
_ALL_SPACE_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class Normalized:
    text: str  # lower-case, comments removed, whitespace collapsed to single spaces
    squashed: str  # same, with all whitespace removed (catches "java\tscript:")
    depth: int  # number of decoding layers that changed the value
    had_null: bool  # a NUL byte was present before or after decoding


def normalize(value: str) -> Normalized:
    text = value
    depth = 0
    had_null = "\x00" in text
    for _ in range(MAX_ROUNDS):
        changed = False
        if "%" in text:
            decoded = unquote_plus(text, errors="replace")
            if decoded != text:
                text, changed = decoded, True
        elif "+" in text:
            text = text.replace("+", " ")  # form-style space; not counted as a layer
        if "&" in text and ";" in text:
            unescaped = html.unescape(text)
            if unescaped != text:
                text, changed = unescaped, True
        if not changed:
            break
        depth += 1
        had_null = had_null or "\x00" in text

    text = unicodedata.normalize("NFKC", text).lower()
    text = _CONTROL_RE.sub("", text)
    text = _VERSION_COMMENT_RE.sub(" ", text)
    text = _COMMENT_RE.sub(" ", text).replace("*/", " ")
    squashed = _ALL_SPACE_RE.sub("", text)
    text = _SPACE_RE.sub(" ", text).strip()
    return Normalized(text=text, squashed=squashed, depth=depth, had_null=had_null)
