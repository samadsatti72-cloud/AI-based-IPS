import math
import time

import pytest

from common.masking import MASK
from detection.engine import Detector
from detection.features import FEATURE_NAMES
from detection.inputs import MAX_VALUE_CHARS, RequestView, extract_fields
from detection.signatures import RULES, RULES_BY_ID
from tests.data.payloads import (
    BENIGN,
    FLAGGED_ONLY,
    KNOWN_EVASIONS,
    SQLI_ATTACKS,
    XSS_ATTACKS,
)

detector = Detector()


def req(query="", path="/search", body=b"", ctype=None, headers=(), method="GET"):
    return RequestView(method, path, query, tuple(headers), body, ctype)


def by_query(value):
    return detector.inspect(req(query=f"q={value}"))


@pytest.mark.parametrize("payload", SQLI_ATTACKS)
def test_sqli_payloads_are_labeled_sqli(payload):
    d = by_query(payload)
    assert d.label == "sqli" and d.score >= 61, (d.score, [s.rule_id for s in d.signals])


@pytest.mark.parametrize("payload", XSS_ATTACKS)
def test_xss_payloads_are_labeled_xss(payload):
    d = by_query(payload)
    assert d.label == "xss" and d.score >= 61, (d.score, [s.rule_id for s in d.signals])


@pytest.mark.parametrize("value", BENIGN)
def test_benign_values_are_normal(value):
    d = by_query(value)
    assert d.label == "normal" and d.score == 0, [s.rule_id for s in d.signals]


@pytest.mark.parametrize(("value", "rule"), FLAGGED_ONLY)
def test_weak_signals_are_flagged_but_not_attacks(value, rule):
    d = by_query(value)
    assert d.label == "suspicious" and 31 <= d.score <= 60
    assert rule in {s.rule_id for s in d.signals}


@pytest.mark.parametrize(("value", "why"), KNOWN_EVASIONS)
@pytest.mark.xfail(reason="signature gap, to be covered by the ML layers (slice 3)", strict=True)
def test_known_evasions_are_detected(value, why):
    assert by_query(value).label in ("sqli", "xss")


def test_every_rule_is_reachable_by_the_corpus():
    hit = set()
    for payload in SQLI_ATTACKS + XSS_ATTACKS + [v for v, _ in FLAGGED_ONLY]:
        hit.update(s.rule_id for s in by_query(payload).signals)
    assert hit == set(RULES_BY_ID), f"rules with no test payload: {set(RULES_BY_ID) - hit}"


def test_rule_ids_are_unique_and_weights_valid():
    assert len({r.id for r in RULES}) == len(RULES)
    assert all(30 <= r.weight <= 100 for r in RULES)


def test_score_grows_with_distinct_rules_and_is_capped():
    one = by_query("%3Cimg%20src%3Dx%20onerror%3Dx%3E")
    many = by_query("%27%20UNION%20SELECT%201%20FROM%20information_schema.tables--%3Bsleep%285%29")
    assert many.score > one.score or many.score == 100
    assert many.score <= 100


# ---- where attacks can hide ----


def test_attack_in_each_location():
    cases = {
        "path": req(path="/files/%3Cscript%3Ealert(1)%3C/script%3E"),
        "header": req(headers=[("User-Agent", "' OR 1=1--")]),
        "cookie": req(headers=[("Cookie", "sid=abc; theme=' UNION SELECT 1--")]),
        "form body": req(
            body=b"username=admin%27--&password=x",
            ctype="application/x-www-form-urlencoded",
            method="POST",
        ),
        "json body": req(
            body=b'{"user":{"tags":["ok","<script>alert(1)</script>"]}}',
            ctype="application/json",
            method="POST",
        ),
        "json key": req(
            body=b'{"<script>alert(1)</script>": 1}', ctype="application/json", method="POST"
        ),
        "plain body": req(body=b"hello ' or '1'='1", ctype="text/plain", method="POST"),
        "multipart text part": req(
            body=b'--b\r\nContent-Disposition: form-data; name="q"\r\n\r\n\' or 1=1--\r\n--b--',
            ctype="multipart/form-data; boundary=b",
            method="POST",
        ),
        "query parameter name": req(query="%27%20or%201%3D1--=x"),
    }
    for name, r in cases.items():
        d = detector.inspect(r)
        assert d.label in ("sqli", "xss"), f"{name}: {d.label} {d.score}"


def test_signal_records_where_it_was_found():
    d = detector.inspect(
        req(
            body=b"username=admin%27--&password=x",
            ctype="application/x-www-form-urlencoded",
            method="POST",
        )
    )
    assert d.signals[0].location == "body:username" and d.signals[0].rule_id == "SQLI-004"


def test_evidence_is_masked_for_password_like_fields():
    d = detector.inspect(
        req(
            body=b"username=bob&password=%27+OR+%271%27%3D%271",
            ctype="application/x-www-form-urlencoded",
            method="POST",
        )
    )
    assert d.label == "sqli"
    assert d.signals[0].location == "body:password" and d.signals[0].evidence == MASK


def test_binary_bodies_are_skipped():
    d = detector.inspect(req(body=b"' or 1=1--", ctype="image/png", method="POST"))
    assert d.label == "normal"


def test_field_and_value_caps():
    big = "a" * (MAX_VALUE_CHARS * 3)
    ex = extract_fields(req(query=f"q={big}"))
    assert ex.truncated and all(len(f.value) <= MAX_VALUE_CHARS for f in ex.fields)
    many = "&".join(f"p{i}=v" for i in range(500))
    ex = extract_fields(req(query=many))
    assert len(ex.fields) <= 200 and ex.truncated


# ---- features ----


def test_features_have_stable_names_and_finite_values():
    d = by_query("%2527%2520OR%25201%253D1--")
    assert tuple(d.features) == FEATURE_NAMES
    assert all(math.isfinite(v) for v in d.features.values())
    assert d.features["max_decode_depth"] == 2 and d.features["sql_keyword_count"] == 0
    assert d.features["comment_marker_count"] >= 1


def test_features_separate_attack_from_normal():
    attack = by_query("%27%20UNION%20SELECT%20password%20FROM%20users--").features
    normal = by_query("wireless+headphones").features
    assert attack["sql_keyword_count"] > normal["sql_keyword_count"]
    assert attack["special_char_ratio"] > normal["special_char_ratio"]


def test_empty_request_has_clean_features():
    d = detector.inspect(req(path="/"))
    assert d.label == "normal" and d.features["n_params"] == 0 and d.features["entropy"] >= 0


# ---- performance and ReDoS safety ----

ADVERSARIAL = {
    "long a": "a" * 20000,
    "quotes": "'" * 20000,
    "or spam": "or " * 7000,
    "union spam": "union " * 3500,
    "select spam": "select " * 3000,
    "angle spam": "<" * 20000,
    "angle then text": "<" + "a " * 10000,
    "on spam": "<a " + "on" * 8000,
    "paren spam": "or (" * 5000,
    "percent spam": "%25" * 7000,
    "comment spam": "/*" * 10000,
    "entity spam": "&#1;" * 5000,
    "spaces": " " * 20000,
    "digits": "1" * 20000,
    "ampersands": "&" * 20000,
}


@pytest.mark.parametrize("name", list(ADVERSARIAL))
def test_adversarial_input_is_fast(name):
    start = time.perf_counter()
    detector.inspect(req(query=f"q={ADVERSARIAL[name]}"))
    elapsed_ms = (time.perf_counter() - start) * 1000
    assert elapsed_ms < 100, f"{name} took {elapsed_ms:.1f} ms"


def test_typical_request_is_well_inside_the_latency_budget():
    r = req(
        query="q=wireless+headphones&page=2&sort=price",
        headers=[("User-Agent", "Mozilla/5.0"), ("Cookie", "sid=abc")],
    )
    detector.inspect(r)  # warm up
    times = []
    for _ in range(200):
        times.append(detector.inspect(r).detect_ms)
    times.sort()
    assert times[int(len(times) * 0.95)] < 5.0  # budget in docs/17 is 5 to 8 ms for detection
