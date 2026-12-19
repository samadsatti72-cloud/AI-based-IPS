"""Signature rules for SQL injection and cross-site scripting.

Rules run on normalized, lower-case text (see normalize.py). Patterns avoid nested
quantifiers and every input is capped (inputs.MAX_VALUE_CHARS), so matching time stays
bounded; tests time every rule against adversarial strings.

Weights follow the response ladder in docs/06-response-engine.md:
  90+ strong signal, 70-89 likely attack, 40-69 suspicious (flag only).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .normalize import Normalized


@dataclass(frozen=True)
class Rule:
    id: str
    attack: str  # "sqli" or "xss"
    name: str
    pattern: re.Pattern[str]
    weight: int
    squashed: bool = False  # match against the whitespace-free form


@dataclass(frozen=True)
class Match:
    rule_id: str
    attack: str
    name: str
    weight: int
    evidence: str


def _r(id_: str, attack: str, name: str, weight: int, pattern: str, squashed: bool = False) -> Rule:
    return Rule(id_, attack, name, re.compile(pattern), weight, squashed)


RULES: tuple[Rule, ...] = (
    # ---- SQL injection ----
    _r(
        "SQLI-001",
        "sqli",
        "boolean tautology (or 1=1, ' or 'a'='a)",
        90,
        r"""\b(?:or|and)(?:\s+|(?=['"(]))['"(]*(\w+)['")]*\s*(?:=|like|<>|!=)\s*['"(]*\1\b""",
    ),
    _r(
        "SQLI-002",
        "sqli",
        'empty-string tautology (or ""=")',
        90,
        r"""\b(?:or|and)\s*(['"])\1\s*=\s*\1""",
    ),
    _r("SQLI-003", "sqli", "union select", 95, r"\bunion\b(?:\s+(?:all|distinct))?\s+select\b"),
    _r(
        "SQLI-004",
        "sqli",
        "quote followed by comment terminator",
        85,
        r"""['"]\s*(?:--(?:\s|$)|#\s*$|/\*)""",
    ),
    _r(
        "SQLI-005",
        "sqli",
        "stacked query",
        95,
        r";\s*(?:drop\s+(?:table|database|view)|delete\s+from|insert\s+into|update\s+\w+\s+set"
        r"|alter\s+table|create\s+(?:table|user|database)|truncate\s+table"
        r"|exec(?:ute)?\s*[\w(]|shutdown\b)",
    ),
    _r(
        "SQLI-006",
        "sqli",
        "time-based probe",
        90,
        r"""\b(?:pg_sleep|sleep|benchmark)\s*\(\s*\d|\bwaitfor\s+delay\s+['"]""",
    ),
    _r(
        "SQLI-007",
        "sqli",
        "database metadata or file access",
        90,
        r"\b(?:information_schema|sqlite_master|sqlite_schema|pg_catalog|pg_shadow|mysql\.user"
        r"|sysobjects|syscolumns|xp_cmdshell|sp_executesql)\b|\bload_file\s*\("
        r"|\binto\s+(?:out|dump)file\b",
    ),
    _r(
        "SQLI-008",
        "sqli",
        "select ... from (can appear in prose, so low weight)",
        40,
        r"""\bselect\s+(?:\*|[\w.]+(?:\s*,\s*[\w.]+)*|\w+\s*\([^)]{0,40}\))\s+from\s+[\w.]+""",
    ),
    _r(
        "SQLI-009",
        "sqli",
        "error/extraction function",
        80,
        r"\b(?:extractvalue|updatexml|group_concat)\s*\(|\bchar\s*\(\s*\d+(?:\s*,\s*\d+)+\s*\)",
    ),
    _r(
        "SQLI-010",
        "sqli",
        "numeric comparison after or/and",
        70,
        r"\b(?:or|and)\s+\d+\s*(?:<=|>=|<|>)\s*\d+",
    ),
    _r("SQLI-011", "sqli", "order by column probe", 60, r"\border\s+by\s+\d+\s*(?:--|#|$)"),
    _r("SQLI-012", "sqli", "boolean subquery", 90, r"\b(?:or|and)\s+\d+\s*=\s*\(\s*select\b"),
    _r(
        "SQLI-013",
        "sqli",
        "subquery inside a SQL function",
        85,
        r"\b(?:ascii|substring|substr|mid|ord|length|hex|unhex|ifnull|cast|concat|count|exists)"
        r"\s*\(\s*\(?\s*select\b",
    ),
    _r("SQLI-014", "sqli", "subquery after or/and", 85, r"\b(?:or|and)\s*\(+\s*select\b"),
    # ---- Cross-site scripting ----
    _r("XSS-001", "xss", "script tag", 95, r"<\s*/?\s*script\b"),
    _r("XSS-002", "xss", "event handler inside a tag", 90, r"<[^>]{0,200}?\bon[a-z]{3,20}\s*="),
    _r(
        "XSS-003",
        "xss",
        "event handler attribute injection",
        85,
        r"""["'\s/]on(?:error|load|click|dblclick|mouse\w+|focus\w*|blur|key\w+|submit|change"""
        r"""|toggle|animation\w+|pointer\w+|begin|start|input)\s*=""",
    ),
    _r(
        "XSS-004",
        "xss",
        "javascript: or vbscript: URL",
        90,
        r"(?:java|vb)script:(?:alert|eval|document|window|location|fetch|confirm|prompt|void|top"
        r"|self|parent|this|\w{1,30}\()",
        squashed=True,
    ),
    _r(
        "XSS-005",
        "xss",
        "embedding tag (iframe/object/embed/applet)",
        75,
        r"<\s*(?:iframe|object|embed|applet)\b",
    ),
    _r("XSS-006", "xss", "data: HTML URL", 80, r"data:text/html", squashed=True),
    _r(
        "XSS-007",
        "xss",
        "script sink or cookie access",
        80,
        r"\bdocument\s*\.\s*(?:cookie|write|domain|location)\b|\b(?:window|self|top)\s*\.\s*location\b"
        r"|\beval\s*\(|\bsettimeout\s*\(\s*['\"]|\bfromcharcode\b|\binnerhtml\s*=",
    ),
    _r(
        "XSS-008",
        "xss",
        "alert/prompt/confirm proof-of-concept",
        60,
        r"""\b(?:alert|prompt|confirm)\s*\(\s*(?:\d|['"`]|document\b|window\b|xss\b|\))""",
    ),
    _r("XSS-009", "xss", "svg/math element", 70, r"<\s*(?:svg|math)\b"),
)

RULES_BY_ID = {r.id: r for r in RULES}


def scan(norm: Normalized) -> list[Match]:
    """Run every rule on one normalized value and return the matches."""
    matches: list[Match] = []
    for rule in RULES:
        subject = norm.squashed if rule.squashed else norm.text
        found = rule.pattern.search(subject)
        if found:
            matches.append(Match(rule.id, rule.attack, rule.name, rule.weight, found.group(0)[:80]))
    return matches
