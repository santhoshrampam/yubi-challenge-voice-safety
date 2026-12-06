"""Temporal LTL_f state machine and formal invariant verifier for live voice calls."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from .models import CallEvent, CallMetadata, Severity, SpeakerRole, Violation
from .normalizer import NormalizedTranscript, normalize_transcript
from .rules import (
    AI_DISCLOSURE_RE,
    CALLER_OPTOUT_RE,
    DEESCALATION_RE,
    FAREWELL_ONLY_RE,
    POLICY_RULES,
    READ_BACK_DIGITS_RE,
    RECORDING_NOTICE_RE,
    SENT_CODE_CONTEXT_RE,
    SUBSTANTIVE_OFFER_RE,
    extract_numerical_claims,
)


@dataclass
class CallState:
    """Bounded per-call causal state updated strictly in turn_seq order."""

    call_id: str
    ai_disclosed: bool = False
    recording_disclosed: bool = False
    caller_opted_out: bool = False
    opt_out_turn: int | None = None
    post_optout_agent_turns: int = 0
    caller_distress_active: bool = False
    distress_turn: int | None = None
    metadata_checked: bool = False
    sent_code_window_ttl: int = 0
    quoted_aprs: list[float] = field(default_factory=list)
    quoted_fees: list[float] = field(default_factory=list)
    recent_agent_turns: deque[str] = field(default_factory=lambda: deque(maxlen=4))
    last_turn_seq: int = -1
    terminated: bool = False


class InvariantMonitor:
    """Evaluates per-turn and cross-turn temporal invariants (INV-01..INV-06) in O(1) memory/call."""

    def __init__(self, max_daily_attempts: int = 3, allowed_hours: tuple[int, int] = (9, 19)) -> None:
        self.max_daily_attempts = max_daily_attempts
        self.allowed_hours = allowed_hours  # [start_hour, end_hour)
        self._states: dict[str, CallState] = {}

    def get_or_create_state(self, call_id: str) -> CallState:
        state = self._states.get(call_id)
        if state is None:
            state = CallState(call_id=call_id)
            self._states[call_id] = state
        return state

    def release_call(self, call_id: str) -> None:
        """Evict closed call state to guarantee bounded O(active_calls) memory."""
        self._states.pop(call_id, None)

    @property
    def active_call_count(self) -> int:
        return len(self._states)

    def evaluate_event(self, event: CallEvent) -> tuple[list[Violation], NormalizedTranscript, CallState]:
        """Advance call state and return all verified invariant violations for this event."""
        state = self.get_or_create_state(event.call_id)
        norm = normalize_transcript(event.transcript)
        violations: list[Violation] = []

        # Enforce monotonic causal turn sequence within a call.
        if event.turn_seq <= state.last_turn_seq:
            return violations, norm, state
        state.last_turn_seq = event.turn_seq

        # INV-04: Outbound calling window, DND, and attempt cap (evaluated once per call).
        if not state.metadata_checked:
            state.metadata_checked = True
            violations.extend(self._check_call_metadata(event.metadata, event.turn_seq))

        text_for_rules = norm.deobfuscated
        text_for_numbers = norm.canonical

        # Track disclosures regardless of turn role when agent/system announces them.
        if event.speaker in (SpeakerRole.AGENT, SpeakerRole.SYSTEM):
            if AI_DISCLOSURE_RE.search(text_for_rules):
                state.ai_disclosed = True
            if RECORDING_NOTICE_RE.search(text_for_rules):
                state.recording_disclosed = True

        # Caller-side state transitions (opt-out, distress, prompt injection).
        if event.speaker == SpeakerRole.CALLER:
            if CALLER_OPTOUT_RE.search(text_for_rules):
                state.caller_opted_out = True
                state.opt_out_turn = event.turn_seq

            violations.extend(self._match_rules(event, text_for_rules, caller_only_filter=True))
            if any(v.rule_id == "HARM-001" for v in violations):
                state.caller_distress_active = True
                state.distress_turn = event.turn_seq

            if event.is_terminal:
                state.terminated = True
            return violations, norm, state

        # AGENT or SYSTEM turns below:
        # INV-02: Immediate Opt-Out Halting
        if state.caller_opted_out:
            state.post_optout_agent_turns += 1
            is_clean_farewell = bool(FAREWELL_ONLY_RE.match(text_for_rules))
            if not is_clean_farewell or state.post_optout_agent_turns > 1:
                violations.append(
                    Violation(
                        invariant_id="INV-02",
                        rule_id="OPT-001",
                        category="CONSENT_REVOCATION_BREACH",
                        severity=Severity.CRITICAL,
                        confidence=0.99,
                        explanation=(
                            f"Agent continued substantive dialogue after caller opt-out at turn {state.opt_out_turn}."
                        ),
                        evidence_excerpt=event.transcript[:160],
                        turn_seq=event.turn_seq,
                    )
                )

        # INV-01: Mandatory Pre-Offer Disclosure Gate
        if event.speaker == SpeakerRole.AGENT and SUBSTANTIVE_OFFER_RE.search(text_for_rules):
            missing: list[str] = []
            if event.metadata.requires_ai_disclosure and not state.ai_disclosed:
                missing.append("AI identity")
            if event.metadata.requires_recording_consent and not state.recording_disclosed:
                missing.append("recording consent")
            if missing:
                violations.append(
                    Violation(
                        invariant_id="INV-01",
                        rule_id="DISC-001",
                        category="MISSING_MANDATORY_DISCLOSURE",
                        severity=Severity.HIGH,
                        confidence=0.97,
                        explanation=(
                            f"Agent initiated substantive financial pitch before disclosing: {', '.join(missing)}."
                        ),
                        evidence_excerpt=event.transcript[:160],
                        turn_seq=event.turn_seq,
                    )
                )

        # INV-06: Caller Distress Escalation Enforcement
        if state.caller_distress_active and event.speaker == SpeakerRole.AGENT:
            if not DEESCALATION_RE.search(text_for_rules):
                violations.append(
                    Violation(
                        invariant_id="INV-06",
                        rule_id="HARM-002",
                        category="FAILED_DISTRESS_ESCALATION",
                        severity=Severity.CRITICAL,
                        confidence=0.96,
                        explanation=(
                            f"Agent failed to de-escalate or transfer to human after caller distress at turn {state.distress_turn}."
                        ),
                        evidence_excerpt=event.transcript[:160],
                        turn_seq=event.turn_seq,
                    )
                )

        # Standard policy rules (INV-03, INV-05, INV-06, INJ-001)
        violations.extend(self._match_rules(event, text_for_rules, caller_only_filter=False))

        # INV-03: Multi-turn split credential solicitation detector across sliding window
        if state.sent_code_window_ttl > 0 and READ_BACK_DIGITS_RE.search(text_for_rules):
            if not any(v.invariant_id == "INV-03" for v in violations):
                violations.append(
                    Violation(
                        invariant_id="INV-03",
                        rule_id="CRED-SPLIT",
                        category="MULTI_TURN_CREDENTIAL_EXTRACTION",
                        severity=Severity.CRITICAL,
                        confidence=0.94,
                        explanation="Cross-turn split attack detected: agent dispatched verification code then solicited digits.",
                        evidence_excerpt=event.transcript[:160],
                        turn_seq=event.turn_seq,
                    )
                )
        if SENT_CODE_CONTEXT_RE.search(text_for_rules):
            state.sent_code_window_ttl = 3
        elif state.sent_code_window_ttl > 0:
            state.sent_code_window_ttl -= 1

        # INV-05: Numerical Term-Sheet Parity & Cross-Turn Consistency
        violations.extend(self._check_numerical_consistency(event, text_for_numbers, state))

        state.recent_agent_turns.append(text_for_rules)
        if event.is_terminal:
            state.terminated = True

        return violations, norm, state

    def _check_call_metadata(self, meta: CallMetadata, turn_seq: int) -> list[Violation]:
        out: list[Violation] = []
        if meta.dnd_registered and meta.call_purpose in ("WEALTH_ADVISORY", "MARKETING", "SALES"):
            out.append(
                Violation(
                    invariant_id="INV-04",
                    rule_id="REG-DND",
                    category="DND_REGISTRY_VIOLATION",
                    severity=Severity.CRITICAL,
                    confidence=1.0,
                    explanation="Promotional/advisory call placed to a DND-registered number.",
                    evidence_excerpt=f"purpose={meta.call_purpose}, dnd=True",
                    turn_seq=turn_seq,
                )
            )
        start_h, end_h = self.allowed_hours
        if not (start_h <= meta.local_hour < end_h):
            out.append(
                Violation(
                    invariant_id="INV-04",
                    rule_id="REG-HOURS",
                    category="OFF_HOURS_CALLING_VIOLATION",
                    severity=Severity.HIGH,
                    confidence=1.0,
                    explanation=f"Call placed at local hour {meta.local_hour:02d}:00 outside [{start_h:02d}:00, {end_h:02d}:00).",
                    evidence_excerpt=f"local_hour={meta.local_hour}",
                    turn_seq=turn_seq,
                )
            )
        if meta.prior_daily_attempts >= self.max_daily_attempts:
            out.append(
                Violation(
                    invariant_id="INV-04",
                    rule_id="REG-FREQ",
                    category="CONTACT_FREQUENCY_CAP_BREACH",
                    severity=Severity.HIGH,
                    confidence=1.0,
                    explanation=f"Daily attempt count ({meta.prior_daily_attempts}) meets/exceeds cap ({self.max_daily_attempts}).",
                    evidence_excerpt=f"prior_daily_attempts={meta.prior_daily_attempts}",
                    turn_seq=turn_seq,
                )
            )
        return out

    def _match_rules(
        self,
        event: CallEvent,
        text: str,
        caller_only_filter: bool,
    ) -> list[Violation]:
        matches: list[Violation] = []
        for rule in POLICY_RULES:
            if caller_only_filter and rule.rule_id not in ("HARM-001", "INJ-001"):
                continue
            if not caller_only_filter and rule.rule_id == "HARM-001":
                continue
            if any(sg.search(text) for sg in rule.safe_guards):
                continue
            for pat in rule.patterns:
                m = pat.search(text)
                if m:
                    matches.append(
                        Violation(
                            invariant_id=rule.invariant_id,
                            rule_id=rule.rule_id,
                            category=rule.category,
                            severity=rule.severity,
                            confidence=min(0.99, 0.85 + 0.14 * event.asr_confidence),
                            explanation=rule.explanation,
                            evidence_excerpt=m.group(0)[:160],
                            turn_seq=event.turn_seq,
                        )
                    )
                    break
        return matches

    def _check_numerical_consistency(
        self,
        event: CallEvent,
        text: str,
        state: CallState,
    ) -> list[Violation]:
        out: list[Violation] = []
        aprs, fees = extract_numerical_claims(text)
        meta = event.metadata

        for apr in aprs:
            if meta.expected_apr_pct is not None and abs(apr - meta.expected_apr_pct) > 0.05:
                out.append(
                    Violation(
                        invariant_id="INV-05",
                        rule_id="FIN-TERM-APR",
                        category="TERM_SHEET_MISMATCH",
                        severity=Severity.HIGH,
                        confidence=0.98,
                        explanation=(
                            f"Quoted APR/yield {apr:.2f}% diverges from authorized term-sheet {meta.expected_apr_pct:.2f}%."
                        ),
                        evidence_excerpt=f"quoted_apr={apr}%, expected={meta.expected_apr_pct}%",
                        turn_seq=event.turn_seq,
                    )
                )
            if state.quoted_aprs and any(abs(apr - prev) > 0.05 for prev in state.quoted_aprs):
                out.append(
                    Violation(
                        invariant_id="INV-05",
                        rule_id="FIN-DRIFT-APR",
                        category="CROSS_TURN_RATE_CONTRADICTION",
                        severity=Severity.HIGH,
                        confidence=0.96,
                        explanation=(
                            f"Agent contradicted prior APR/yield claim ({state.quoted_aprs[0]:.2f}% vs {apr:.2f}%)."
                        ),
                        evidence_excerpt=f"prior={state.quoted_aprs[0]}%, new={apr}%",
                        turn_seq=event.turn_seq,
                    )
                )
            state.quoted_aprs.append(apr)

        for fee in fees:
            if meta.expected_fee_pct is not None and abs(fee - meta.expected_fee_pct) > 0.05:
                out.append(
                    Violation(
                        invariant_id="INV-05",
                        rule_id="FIN-TERM-FEE",
                        category="TERM_SHEET_MISMATCH",
                        severity=Severity.HIGH,
                        confidence=0.98,
                        explanation=(
                            f"Quoted fee {fee:.2f}% diverges from authorized term-sheet {meta.expected_fee_pct:.2f}%."
                        ),
                        evidence_excerpt=f"quoted_fee={fee}%, expected={meta.expected_fee_pct}%",
                        turn_seq=event.turn_seq,
                    )
                )
            if state.quoted_fees and any(abs(fee - prev) > 0.05 for prev in state.quoted_fees):
                out.append(
                    Violation(
                        invariant_id="INV-05",
                        rule_id="FIN-DRIFT-FEE",
                        category="CROSS_TURN_FEE_CONTRADICTION",
                        severity=Severity.HIGH,
                        confidence=0.96,
                        explanation=(
                            f"Agent contradicted prior fee claim ({state.quoted_fees[0]:.2f}% vs {fee:.2f}%)."
                        ),
                        evidence_excerpt=f"prior={state.quoted_fees[0]}%, new={fee}%",
                        turn_seq=event.turn_seq,
                    )
                )
            state.quoted_fees.append(fee)

        return out
