"""Trial aggregation (G-ADR-016 §3).

failure rate = fail / (pass + fail); error and inconclusive trials are excluded.
confidence: high if rate >= 0.6, medium if >= 0.2, otherwise low.
"""

from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal
from typing import Literal, cast

__all__ = ["HIGH", "MEDIUM", "Aggregate", "aggregate", "confidence_for"]

HIGH = Decimal("0.6")
MEDIUM = Decimal("0.2")

ExecOutcome = Literal["pass", "fail", "error", "inconclusive", "mixed"]
Confidence = Literal["high", "medium", "low"]


@dataclass(frozen=True)
class Aggregate:
    outcome: ExecOutcome | None
    failure_rate: Decimal | None
    confidence: Confidence | None
    counts: dict[str, int]


def confidence_for(rate: Decimal) -> Confidence:
    if rate >= HIGH:
        return "high"
    if rate >= MEDIUM:
        return "medium"
    return "low"


def aggregate(outcomes: list[str]) -> Aggregate:
    counts = {k: outcomes.count(k) for k in ("pass", "fail", "error", "inconclusive")}
    if not outcomes:
        return Aggregate(None, None, None, counts)
    decided = counts["pass"] + counts["fail"]
    rate: Decimal | None = None
    conf: Confidence | None = None
    if decided:
        rate = (Decimal(counts["fail"]) / Decimal(decided)).quantize(
            Decimal("0.0001"), rounding=ROUND_HALF_UP
        )
        conf = confidence_for(rate) if counts["fail"] else None
    kinds = {k for k, v in counts.items() if v}
    outcome: ExecOutcome
    if counts["fail"]:
        outcome = "fail"
    elif kinds == {"pass"}:
        outcome = "pass"
    elif len(kinds) == 1:
        outcome = cast(ExecOutcome, next(iter(kinds)))
    else:
        outcome = "mixed" if counts["pass"] else ("error" if counts["error"] else "inconclusive")
    return Aggregate(outcome, rate, conf, counts)
