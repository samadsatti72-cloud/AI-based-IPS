"""Detector: ties input extraction, normalization, signatures, and features together."""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from common.masking import MASK, is_sensitive_key, mask_cards

from .features import extract_features
from .inputs import RequestView, extract_fields
from .normalize import normalize
from .signatures import scan

ATTACK_THRESHOLD = 61  # score at or above this gets an attack label


@dataclass(frozen=True)
class Signal:
    rule_id: str
    attack: str
    name: str
    weight: int
    location: str
    evidence: str

    def as_dict(self) -> dict[str, object]:
        return {
            "rule": self.rule_id,
            "attack": self.attack,
            "name": self.name,
            "weight": self.weight,
            "location": self.location,
            "evidence": self.evidence,
        }


@dataclass
class Detection:
    score: int = 0
    label: str = "normal"  # normal | suspicious | sqli | xss
    signals: list[Signal] = field(default_factory=list)
    features: dict[str, float] = field(default_factory=dict)
    detect_ms: float = 0.0


def _combine(signals: list[Signal]) -> tuple[int, str]:
    """Score = strongest rule, plus up to 10 for additional distinct rules."""
    if not signals:
        return 0, "normal"
    top = max(signals, key=lambda s: s.weight)
    distinct = len({s.rule_id for s in signals})
    score = min(100, top.weight + min(10, 5 * (distinct - 1)))
    return score, (top.attack if score >= ATTACK_THRESHOLD else "suspicious")


class Detector:
    def inspect(self, req: RequestView) -> Detection:
        started = time.perf_counter()
        extracted = extract_fields(req)
        norms = [normalize(f.value) for f in extracted.fields]

        signals: list[Signal] = []
        seen: set[tuple[str, str]] = set()
        for fld, norm in zip(extracted.fields, norms, strict=True):
            sensitive = is_sensitive_key(fld.location.split(":", 1)[-1])
            for m in scan(norm):
                key = (m.rule_id, fld.location)
                if key in seen:
                    continue
                seen.add(key)
                # Data minimization: never keep text from password/token-like fields.
                evidence = MASK if sensitive else mask_cards(m.evidence)
                signals.append(
                    Signal(m.rule_id, m.attack, m.name, m.weight, fld.location, evidence)
                )

        score, label = _combine(signals)
        features = extract_features(req, extracted, norms)
        return Detection(
            score=score,
            label=label,
            signals=signals,
            features=features,
            detect_ms=(time.perf_counter() - started) * 1000,
        )
