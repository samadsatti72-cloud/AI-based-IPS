"""Numeric features per request. They are stored with every event and become the
training input for the ML model in slice 3, so names and order are a stable contract."""

from __future__ import annotations

import math
import re
from collections import Counter

from .inputs import Extracted, RequestView
from .normalize import Normalized

_SQL_WORDS = frozenset(
    "select union insert update delete drop alter exec execute sleep benchmark waitfor "
    "having concat schema truncate declare cast convert".split()
)
_JS_WORDS = frozenset(
    "script alert onerror onload onclick javascript eval document cookie iframe svg img prompt "
    "confirm fromcharcode innerhtml location".split()
)
_WORD_RE = re.compile(r"[a-z_]+")

FEATURE_NAMES: tuple[str, ...] = (
    "url_length",
    "path_depth",
    "n_params",
    "body_length",
    "n_headers",
    "n_fields",
    "max_value_len",
    "total_value_len",
    "special_char_ratio",
    "digit_ratio",
    "entropy",
    "sql_keyword_count",
    "js_keyword_count",
    "quote_count",
    "angle_count",
    "semicolon_count",
    "comment_marker_count",
    "raw_percent_count",
    "non_ascii_ratio",
    "max_decode_depth",
    "has_null_byte",
    "inspect_truncated",
)


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def extract_features(
    req: RequestView, extracted: Extracted, norms: list[Normalized]
) -> dict[str, float]:
    joined = " ".join(n.text for n in norms)
    raw_joined = " ".join(f.value for f in extracted.fields)
    n = max(len(joined), 1)
    words = _WORD_RE.findall(joined)
    lengths = [len(f.value) for f in extracted.fields]

    values = {
        "url_length": len(req.raw_path) + len(req.raw_query),
        "path_depth": req.raw_path.count("/"),
        "n_params": sum(1 for f in extracted.fields if f.location.startswith(("query:", "body:"))),
        "body_length": len(req.body),
        "n_headers": len(req.headers),
        "n_fields": len(extracted.fields),
        "max_value_len": max(lengths, default=0),
        "total_value_len": sum(lengths),
        "special_char_ratio": sum(1 for c in joined if not c.isalnum() and c != " ") / n,
        "digit_ratio": sum(1 for c in joined if c.isdigit()) / n,
        "entropy": _entropy(joined),
        "sql_keyword_count": sum(1 for w in words if w in _SQL_WORDS),
        "js_keyword_count": sum(1 for w in words if w in _JS_WORDS),
        "quote_count": joined.count("'") + joined.count('"'),
        "angle_count": joined.count("<") + joined.count(">"),
        "semicolon_count": joined.count(";"),
        "comment_marker_count": joined.count("--") + joined.count("/*") + joined.count("#"),
        "raw_percent_count": raw_joined.count("%"),
        "non_ascii_ratio": sum(1 for c in raw_joined if ord(c) > 127) / max(len(raw_joined), 1),
        "max_decode_depth": max((x.depth for x in norms), default=0),
        "has_null_byte": int(any(x.had_null for x in norms)),
        "inspect_truncated": int(extracted.truncated),
    }
    return {k: round(float(values[k]), 4) for k in FEATURE_NAMES}
