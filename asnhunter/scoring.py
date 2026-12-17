"""Phase 3 - classification and confidence scoring.

score       (0-100)  = how bad.     noisy-OR over sources of  severity * reliability
confidence  (0-100)  = how sure.    noisy-OR over sources of  reliability * freshness

One vote per source (the strongest evidence of that source), so a feed that lists
an IP five times does not inflate the score. Independent agreeing sources do.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from .models import Evidence

THRESHOLDS = (("malicious", 70), ("suspicious", 40), ("low-risk", 15))


def parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    s = str(value).strip().replace(" UTC", "").replace("Z", "+00:00")
    for candidate in (s, s.replace(" ", "T", 1)):
        try:
            dt = datetime.fromisoformat(candidate)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def freshness(observed_at: str | None, now: datetime) -> float:
    dt = parse_ts(observed_at)
    if dt is None:
        return 0.9            # live blocklists without timestamps are "current" by nature
    age = (now - dt).days
    if age <= 7:
        return 1.0
    if age <= 30:
        return 0.9
    if age <= 90:
        return 0.7
    return 0.5


@dataclass
class Scored:
    score: int
    confidence: int
    verdict: str
    categories: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    benign: bool = False
    last_observed: str | None = None


def confidence_label(c: int) -> str:
    return "high" if c >= 75 else "medium" if c >= 45 else "low"


def score_ip(evidence: list[Evidence], benign: bool = False, now: datetime | None = None) -> Scored:
    now = now or datetime.now(timezone.utc)
    best_p: dict[str, float] = {}
    best_c: dict[str, float] = {}
    last: datetime | None = None
    for ev in evidence:
        dt = parse_ts(ev.observed_at)
        if dt and (last is None or dt > last):
            last = dt
        if ev.severity <= 0:
            continue
        p = max(0.0, min(1.0, ev.severity * ev.reliability))
        c = max(0.0, min(1.0, ev.reliability * freshness(ev.observed_at, now)))
        best_p[ev.source] = max(best_p.get(ev.source, 0.0), p)
        best_c[ev.source] = max(best_c.get(ev.source, 0.0), c)

    def noisy_or(values):
        out = 1.0
        for v in values:
            out *= 1.0 - v
        return 1.0 - out

    score = round(100 * noisy_or(best_p.values()))
    confidence = round(100 * noisy_or(best_c.values()))

    verdict = "informational"
    for name, limit in THRESHOLDS:
        if score >= limit:
            verdict = name
            break
    if benign and score < 70:
        verdict = "benign"

    cats = []
    for ev in sorted(evidence, key=lambda e: -e.severity):
        if ev.severity > 0 and ev.category not in cats:
            cats.append(ev.category)
    return Scored(score, confidence, verdict, cats, sorted(best_p), benign,
                  last.strftime("%Y-%m-%dT%H:%M:%SZ") if last else None)
