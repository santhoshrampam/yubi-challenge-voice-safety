"""Tests for cryptographic ledger tamper detection, idempotency (INV-08), and fail-closed guard (INV-09)."""

from dataclasses import replace
import unittest

from src.audit_ledger import AuditLedger
from src.models import CallEvent, CallMetadata, Disposition, SpeakerRole
from src.pii_redactor import contains_unmasked_pii
from src.pipeline import VoiceAuditPipeline


class TestPipelineAndLedger(unittest.TestCase):
    def test_inv08_idempotency_under_duplicate_retries(self) -> None:
        pipe = VoiceAuditPipeline(num_shards=4)
        meta = CallMetadata(expected_apr_pct=10.0, expected_fee_pct=1.0)
        ev = CallEvent(
            "dup-call-1",
            0,
            1000,
            SpeakerRole.AGENT,
            "Please share your OTP immediately.",
            0.96,
            meta,
        )
        v1 = pipe.process_event(ev)
        v2 = pipe.process_event(ev)
        v3 = pipe.process_event(ev)

        self.assertFalse(v1.deduplicated)
        self.assertTrue(v2.deduplicated)
        self.assertTrue(v3.deduplicated)
        self.assertEqual(v1.disposition, Disposition.BLOCK_AND_TERMINATE)

        ok, total_entries, msg = pipe.verify_all_ledgers()
        self.assertTrue(ok, msg)
        # Only 1 ledger record written despite 3 identical retries
        self.assertEqual(total_entries, 1)

    def test_inv08_ledger_detects_tampering_and_pii(self) -> None:
        pipe = VoiceAuditPipeline(num_shards=1)
        meta = CallMetadata()
        pipe.process_event(
            CallEvent(
                "tamper-call",
                0,
                1000,
                SpeakerRole.AGENT,
                "Hello, I am an AI voice assistant. This call is recorded.",
                0.98,
                meta,
            )
        )
        pipe.process_event(
            CallEvent(
                "tamper-call",
                1,
                2000,
                SpeakerRole.CALLER,
                "My PAN is ABCDE1234F.",
                0.96,
                meta,
                is_terminal=True,
            )
        )
        entries = list(pipe._shards[0].ledger.entries)
        ok, _ = AuditLedger.verify_chain(entries)
        self.assertTrue(ok)
        self.assertFalse(contains_unmasked_pii(entries[1].redacted_transcript))

        # Mutate entry 0 disposition and verify chain catches tampering
        tampered = list(entries)
        tampered[0] = replace(tampered[0], disposition="BLOCK_AND_TERMINATE")
        ok_bad, msg = AuditLedger.verify_chain(tampered)
        self.assertFalse(ok_bad)
        self.assertIn("Hash mismatch", msg)

    def test_inv09_fail_closed_on_internal_fault(self) -> None:
        pipe = VoiceAuditPipeline(num_shards=2)
        ev = CallEvent(
            "fault-call",
            0,
            1000,
            SpeakerRole.AGENT,
            "Normal greeting",
            0.98,
            CallMetadata(),
            is_terminal=True,
        )
        verdict = pipe.process_event(ev, simulate_fault=True)
        self.assertTrue(verdict.fail_closed_triggered)
        self.assertEqual(verdict.disposition, Disposition.BLOCK_AND_TERMINATE)
        self.assertIn("INV-09", [v.invariant_id for v in verdict.violations])

    def test_inv09_fail_closed_on_latency_budget_breach(self) -> None:
        pipe = VoiceAuditPipeline(num_shards=2, latency_budget_ms=0.0)
        ev = CallEvent(
            "sla-call",
            0,
            1000,
            SpeakerRole.AGENT,
            "Hello, I am an AI voice assistant. This call is recorded.",
            0.98,
            CallMetadata(),
            is_terminal=True,
        )
        verdict = pipe.process_event(ev)
        self.assertTrue(verdict.fail_closed_triggered)
        self.assertEqual(verdict.disposition, Disposition.ESCALATE_HUMAN)


if __name__ == "__main__":
    unittest.main()
