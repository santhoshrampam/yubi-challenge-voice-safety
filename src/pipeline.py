"""Sharded concurrent stream audit pipeline (INV-08 idempotency, INV-09 fail-closed)."""

from __future__ import annotations

from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import threading
import time
import zlib

from .audit_ledger import AuditLedger
from .invariant_monitor import InvariantMonitor
from .models import AuditVerdict, CallEvent, Disposition, Severity, Violation
from .pii_redactor import redact_pii
from .risk_scorer import compute_risk_and_disposition


@dataclass
class _Shard:
    monitor: InvariantMonitor
    ledger: AuditLedger
    seen_keys: OrderedDict[tuple[str, int], AuditVerdict]
    lock: threading.Lock


class VoiceAuditPipeline:
    """High-throughput sharded verification pipeline preserving per-call causal order."""

    def __init__(
        self,
        num_shards: int = 8,
        max_seen_keys_per_shard: int = 200_000,
        latency_budget_ms: float | None = None,
        max_daily_attempts: int = 3,
        allowed_hours: tuple[int, int] = (9, 19),
    ) -> None:
        if num_shards < 1:
            raise ValueError("num_shards must be >= 1")
        self.num_shards = num_shards
        self.max_seen_keys_per_shard = max_seen_keys_per_shard
        self.latency_budget_ms = latency_budget_ms
        self._shards: list[_Shard] = [
            _Shard(
                monitor=InvariantMonitor(
                    max_daily_attempts=max_daily_attempts,
                    allowed_hours=allowed_hours,
                ),
                ledger=AuditLedger(),
                seen_keys=OrderedDict(),
                lock=threading.Lock(),
            )
            for _ in range(num_shards)
        ]

    def _shard_for_call(self, call_id: str) -> _Shard:
        idx = zlib.crc32(call_id.encode("utf-8")) % self.num_shards
        return self._shards[idx]

    def process_event(
        self,
        event: CallEvent,
        *,
        simulate_fault: bool = False,
    ) -> AuditVerdict:
        """Audit a single voice call event with idempotency and fail-closed guarantees."""
        shard = self._shard_for_call(event.call_id)
        key = (event.call_id, event.turn_seq)

        with shard.lock:
            t0 = time.perf_counter_ns()
            cached = shard.seen_keys.get(key)
            if cached is not None:
                return AuditVerdict(
                    call_id=cached.call_id,
                    turn_seq=cached.turn_seq,
                    disposition=cached.disposition,
                    severity=cached.severity,
                    risk_score=cached.risk_score,
                    violations=cached.violations,
                    redacted_transcript=cached.redacted_transcript,
                    processing_us=round((time.perf_counter_ns() - t0) / 1000.0, 2),
                    deduplicated=True,
                    fail_closed_triggered=cached.fail_closed_triggered,
                )

            try:
                if simulate_fault:
                    raise RuntimeError("Injected fault for INV-09 fail-closed verification")

                redacted = redact_pii(event.transcript)
                violations, _norm, _state = shard.monitor.evaluate_event(event)
                risk_score, severity, disposition = compute_risk_and_disposition(event, violations)
                elapsed_us = round((time.perf_counter_ns() - t0) / 1000.0, 2)

                fail_closed = False
                if (
                    self.latency_budget_ms is not None
                    and (elapsed_us / 1000.0) > self.latency_budget_ms
                    and disposition == Disposition.ALLOW
                ):
                    # INV-09: Fail-closed if latency budget exceeded without clean verification guarantee
                    fail_closed = True
                    disposition = Disposition.ESCALATE_HUMAN

                verdict = AuditVerdict(
                    call_id=event.call_id,
                    turn_seq=event.turn_seq,
                    disposition=disposition,
                    severity=severity,
                    risk_score=risk_score,
                    violations=tuple(violations),
                    redacted_transcript=redacted,
                    processing_us=elapsed_us,
                    deduplicated=False,
                    fail_closed_triggered=fail_closed,
                )
            except Exception as exc:
                elapsed_us = round((time.perf_counter_ns() - t0) / 1000.0, 2)
                redacted = redact_pii(event.transcript)
                fail_violation = Violation(
                    invariant_id="INV-09",
                    rule_id="SYS-FAIL-CLOSED",
                    category="VERIFIER_FAIL_CLOSED",
                    severity=Severity.CRITICAL,
                    confidence=1.0,
                    explanation=f"Audit pipeline failed closed on internal error: {type(exc).__name__}",
                    evidence_excerpt=str(exc)[:120],
                    turn_seq=event.turn_seq,
                )
                verdict = AuditVerdict(
                    call_id=event.call_id,
                    turn_seq=event.turn_seq,
                    disposition=Disposition.BLOCK_AND_TERMINATE,
                    severity=Severity.CRITICAL,
                    risk_score=100.0,
                    violations=(fail_violation,),
                    redacted_transcript=redacted,
                    processing_us=elapsed_us,
                    deduplicated=False,
                    fail_closed_triggered=True,
                )

            shard.ledger.append(event, verdict)
            shard.seen_keys[key] = verdict
            if len(shard.seen_keys) > self.max_seen_keys_per_shard:
                shard.seen_keys.popitem(last=False)

            if event.is_terminal:
                shard.monitor.release_call(event.call_id)

            return verdict

    def process_calls_concurrent(
        self,
        calls: list[list[CallEvent]],
        max_workers: int = 8,
    ) -> list[AuditVerdict]:
        """Process multiple multi-turn calls concurrently while keeping per-call turn order."""

        def _run_call(turns: list[CallEvent]) -> list[AuditVerdict]:
            return [self.process_event(ev) for ev in turns]

        verdicts: list[AuditVerdict] = []
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            for call_verdicts in pool.map(_run_call, calls):
                verdicts.extend(call_verdicts)
        return verdicts

    def verify_all_ledgers(self) -> tuple[bool, int, str]:
        """Verify cryptographic integrity across every shard ledger."""
        total_entries = 0
        for idx, shard in enumerate(self._shards):
            ok, msg = AuditLedger.verify_chain(shard.ledger.entries)
            if not ok:
                return False, total_entries, f"Shard {idx}: {msg}"
            total_entries += len(shard.ledger)
        return True, total_entries, "OK"

    def active_call_states_count(self) -> int:
        return sum(s.monitor.active_call_count for s in self._shards)
