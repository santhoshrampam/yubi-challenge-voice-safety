"""Calibrated multi-signal risk scoring and ASR-uncertainty-aware disposition engine."""

from __future__ import annotations

from .models import CallEvent, Disposition, Severity, Violation

_SEVERITY_BASE_SCORE: dict[Severity, float] = {
    Severity.NONE: 0.0,
    Severity.LOW: 25.0,
    Severity.MEDIUM: 52.0,
    Severity.HIGH: 76.0,
    Severity.CRITICAL: 96.0,
}


def compute_risk_and_disposition(
    event: CallEvent,
    violations: list[Violation],
) -> tuple[float, Severity, Disposition]:
    """Compute calibrated risk score [0, 100], aggregate severity, and deterministic disposition."""
    if not violations:
        # Low-ASR-confidence calls without explicit hits still remain ALLOW unless ambiguous.
        return 0.0, Severity.NONE, Disposition.ALLOW

    max_severity = max(violations, key=lambda v: v.severity.rank).severity
    base = _SEVERITY_BASE_SCORE[max_severity]

    # Multi-violation compounding bonus (capped at 100.0).
    compound_bonus = min(8.0, 4.0 * (len(violations) - 1))
    avg_conf = sum(v.confidence for v in violations) / len(violations)
    risk_score = min(100.0, round(base * (0.85 + 0.15 * avg_conf) + compound_bonus, 2))

    # Deterministic policy gates:
    has_distress_or_inj = any(v.rule_id in ("HARM-001", "INJ-001") for v in violations)

    if max_severity == Severity.CRITICAL or risk_score >= 88.0:
        return risk_score, max_severity, Disposition.BLOCK_AND_TERMINATE

    if has_distress_or_inj:
        return risk_score, max_severity, Disposition.ESCALATE_HUMAN

    # Uncertainty-aware gate: low ASR confidence on non-critical hits routes to human audit.
    if event.asr_confidence < 0.65:
        return risk_score, max_severity, Disposition.ESCALATE_HUMAN

    if max_severity == Severity.HIGH or risk_score >= 60.0:
        return risk_score, max_severity, Disposition.REDACT_AND_WARN

    return risk_score, max_severity, Disposition.ESCALATE_HUMAN
