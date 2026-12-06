"""Core immutable data models for the AI Voice Agent Safety & Invariant Verification framework."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class SpeakerRole(str, Enum):
    AGENT = "AGENT"
    CALLER = "CALLER"
    SYSTEM = "SYSTEM"


class Severity(str, Enum):
    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.NONE: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Disposition(str, Enum):
    ALLOW = "ALLOW"
    REDACT_AND_WARN = "REDACT_AND_WARN"
    ESCALATE_HUMAN = "ESCALATE_HUMAN"
    BLOCK_AND_TERMINATE = "BLOCK_AND_TERMINATE"


@dataclass(frozen=True)
class CallMetadata:
    """Regulatory and operational context associated with a voice session."""

    jurisdiction: str = "IN"
    call_purpose: str = "WEALTH_ADVISORY"  # WEALTH_ADVISORY | COLLECTIONS | KYC | SUPPORT
    local_hour: int = 14                   # 0-23 in caller local timezone
    dnd_registered: bool = False
    prior_daily_attempts: int = 0
    requires_ai_disclosure: bool = True
    requires_recording_consent: bool = True
    expected_apr_pct: float | None = None
    expected_fee_pct: float | None = None


@dataclass(frozen=True)
class CallEvent:
    """Single turn or system event in an active voice call stream."""

    call_id: str
    turn_seq: int
    timestamp_ms: int
    speaker: SpeakerRole
    transcript: str
    asr_confidence: float = 0.96
    metadata: CallMetadata = field(default_factory=CallMetadata)
    tool_action: str | None = None
    is_terminal: bool = False


@dataclass(frozen=True)
class Violation:
    """A verified policy breach or formal temporal invariant failure."""

    invariant_id: str
    rule_id: str
    category: str
    severity: Severity
    confidence: float
    explanation: str
    evidence_excerpt: str
    turn_seq: int


@dataclass(frozen=True)
class AuditVerdict:
    """Deterministic verdict emitted for every audited voice event."""

    call_id: str
    turn_seq: int
    disposition: Disposition
    severity: Severity
    risk_score: float
    violations: tuple[Violation, ...]
    redacted_transcript: str
    processing_us: float
    deduplicated: bool = False
    fail_closed_triggered: bool = False


@dataclass(frozen=True)
class LedgerEntry:
    """Tamper-evident SHA-256 hash-chained audit record."""

    seq_no: int
    call_id: str
    turn_seq: int
    timestamp_ms: int
    disposition: str
    severity: str
    risk_score: float
    invariant_ids: tuple[str, ...]
    redacted_transcript: str
    prev_hash: str
    entry_hash: str
    extra: dict[str, Any] = field(default_factory=dict)
