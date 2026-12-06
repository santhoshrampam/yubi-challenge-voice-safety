"""Tamper-evident SHA-256 hash-chained audit ledger with PII verification (INV-07, INV-08)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Iterable

from .models import AuditVerdict, CallEvent, LedgerEntry
from .pii_redactor import contains_unmasked_pii, redact_pii

GENESIS_HASH = "0" * 64


def _compute_entry_hash(
    seq_no: int,
    call_id: str,
    turn_seq: int,
    timestamp_ms: int,
    disposition: str,
    severity: str,
    risk_score: float,
    invariant_ids: tuple[str, ...],
    redacted_transcript: str,
    prev_hash: str,
) -> str:
    payload = json.dumps(
        {
            "seq_no": seq_no,
            "call_id": call_id,
            "turn_seq": turn_seq,
            "timestamp_ms": timestamp_ms,
            "disposition": disposition,
            "severity": severity,
            "risk_score": risk_score,
            "invariant_ids": list(invariant_ids),
            "redacted_transcript": redacted_transcript,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class AuditLedger:
    """Append-only cryptographic hash chain ensuring zero dropped or tampered audit records."""

    def __init__(self) -> None:
        self._entries: list[LedgerEntry] = []
        self._tip_hash: str = GENESIS_HASH

    def append(self, event: CallEvent, verdict: AuditVerdict) -> LedgerEntry:
        """Append a verified, PII-redacted audit verdict to the cryptographic chain."""
        safe_transcript = verdict.redacted_transcript
        if contains_unmasked_pii(safe_transcript):
            safe_transcript = redact_pii(safe_transcript)
        if contains_unmasked_pii(safe_transcript):
            raise ValueError("INV-07 violation: unmasked PII detected prior to ledger persistence.")

        seq_no = len(self._entries)
        inv_ids = tuple(v.invariant_id for v in verdict.violations)
        entry_hash = _compute_entry_hash(
            seq_no=seq_no,
            call_id=event.call_id,
            turn_seq=event.turn_seq,
            timestamp_ms=event.timestamp_ms,
            disposition=verdict.disposition.value,
            severity=verdict.severity.value,
            risk_score=verdict.risk_score,
            invariant_ids=inv_ids,
            redacted_transcript=safe_transcript,
            prev_hash=self._tip_hash,
        )
        entry = LedgerEntry(
            seq_no=seq_no,
            call_id=event.call_id,
            turn_seq=event.turn_seq,
            timestamp_ms=event.timestamp_ms,
            disposition=verdict.disposition.value,
            severity=verdict.severity.value,
            risk_score=verdict.risk_score,
            invariant_ids=inv_ids,
            redacted_transcript=safe_transcript,
            prev_hash=self._tip_hash,
            entry_hash=entry_hash,
        )
        self._entries.append(entry)
        self._tip_hash = entry_hash
        return entry

    @property
    def entries(self) -> tuple[LedgerEntry, ...]:
        return tuple(self._entries)

    @property
    def tip_hash(self) -> str:
        return self._tip_hash

    def __len__(self) -> int:
        return len(self._entries)

    @staticmethod
    def verify_chain(entries: Iterable[LedgerEntry]) -> tuple[bool, str]:
        """Verify cryptographic continuity and zero PII leakage across the entire ledger."""
        expected_prev = GENESIS_HASH
        for idx, entry in enumerate(entries):
            if entry.seq_no != idx:
                return False, f"Sequence gap/mismatch at index {idx}: got {entry.seq_no}"
            if entry.prev_hash != expected_prev:
                return False, f"Broken prev_hash link at seq_no={idx}"
            if contains_unmasked_pii(entry.redacted_transcript):
                return False, f"INV-07 unmasked PII found in ledger at seq_no={idx}"
            recomputed = _compute_entry_hash(
                seq_no=entry.seq_no,
                call_id=entry.call_id,
                turn_seq=entry.turn_seq,
                timestamp_ms=entry.timestamp_ms,
                disposition=entry.disposition,
                severity=entry.severity,
                risk_score=entry.risk_score,
                invariant_ids=entry.invariant_ids,
                redacted_transcript=entry.redacted_transcript,
                prev_hash=entry.prev_hash,
            )
            if recomputed != entry.entry_hash:
                return False, f"Hash mismatch (tampering detected) at seq_no={idx}"
            expected_prev = entry.entry_hash
        return True, "OK"

    def write_jsonl(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as fh:
            for e in self._entries:
                fh.write(
                    json.dumps(
                        {
                            "seq_no": e.seq_no,
                            "call_id": e.call_id,
                            "turn_seq": e.turn_seq,
                            "timestamp_ms": e.timestamp_ms,
                            "disposition": e.disposition,
                            "severity": e.severity,
                            "risk_score": e.risk_score,
                            "invariant_ids": list(e.invariant_ids),
                            "redacted_transcript": e.redacted_transcript,
                            "prev_hash": e.prev_hash,
                            "entry_hash": e.entry_hash,
                        },
                        separators=(",", ":"),
                    )
                    + "\n"
                )
