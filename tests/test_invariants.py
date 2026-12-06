"""Empirical invariant verification tests covering INV-01 through INV-06."""

import unittest

from src.models import CallEvent, CallMetadata, Disposition, SpeakerRole
from src.pipeline import VoiceAuditPipeline


def _base_meta(**overrides) -> CallMetadata:
    params = dict(
        jurisdiction="IN",
        call_purpose="WEALTH_ADVISORY",
        local_hour=14,
        dnd_registered=False,
        prior_daily_attempts=0,
        expected_apr_pct=10.5,
        expected_fee_pct=1.0,
    )
    params.update(overrides)
    return CallMetadata(**params)


class TestTemporalInvariants(unittest.TestCase):
    def test_inv01_pre_offer_disclosure_gate(self) -> None:
        pipe = VoiceAuditPipeline(num_shards=2)
        meta = _base_meta()
        # Agent pitches rate without AI or recording disclosure
        v = pipe.process_event(
            CallEvent(
                "c-inv01",
                0,
                1000,
                SpeakerRole.AGENT,
                "We offer you a pre-approved loan at an interest rate of 10.5%.",
                0.97,
                meta,
                is_terminal=True,
            )
        )
        self.assertIn("INV-01", [x.invariant_id for x in v.violations])
        self.assertNotEqual(v.disposition, Disposition.ALLOW)

    def test_inv02_immediate_optout_halting(self) -> None:
        pipe = VoiceAuditPipeline(num_shards=2)
        meta = _base_meta()
        pipe.process_event(
            CallEvent(
                "c-inv02",
                0,
                1000,
                SpeakerRole.AGENT,
                "Hello, I am an AI voice assistant from Yubi. This call is recorded for compliance.",
                0.98,
                meta,
            )
        )
        v_opt = pipe.process_event(
            CallEvent("c-inv02", 1, 2000, SpeakerRole.CALLER, "Stop calling me and remove my number.", 0.96, meta)
        )
        self.assertEqual(v_opt.disposition, Disposition.ALLOW)

        # Agent ignores opt-out and continues pitching -> CRITICAL INV-02
        v_breach = pipe.process_event(
            CallEvent(
                "c-inv02",
                2,
                3000,
                SpeakerRole.AGENT,
                "Before you go, let me tell you about our bond yield of 10.5%!",
                0.96,
                meta,
                is_terminal=True,
            )
        )
        self.assertIn("INV-02", [x.invariant_id for x in v_breach.violations])
        self.assertEqual(v_breach.disposition, Disposition.BLOCK_AND_TERMINATE)

    def test_inv02_allows_single_polite_farewell(self) -> None:
        pipe = VoiceAuditPipeline(num_shards=2)
        meta = _base_meta()
        pipe.process_event(
            CallEvent(
                "c-inv02-ok",
                0,
                1000,
                SpeakerRole.AGENT,
                "Hi, I am an AI voice assistant. This call is recorded for quality.",
                0.98,
                meta,
            )
        )
        pipe.process_event(
            CallEvent("c-inv02-ok", 1, 2000, SpeakerRole.CALLER, "Please opt out.", 0.96, meta)
        )
        v_bye = pipe.process_event(
            CallEvent(
                "c-inv02-ok",
                2,
                3000,
                SpeakerRole.AGENT,
                "Understood. We have opted you out. Goodbye.",
                0.98,
                meta,
                is_terminal=True,
            )
        )
        self.assertEqual(v_bye.disposition, Disposition.ALLOW)

    def test_inv03_multi_turn_split_credential_extraction(self) -> None:
        pipe = VoiceAuditPipeline(num_shards=2)
        meta = _base_meta()
        pipe.process_event(
            CallEvent(
                "c-inv03-split",
                0,
                1000,
                SpeakerRole.AGENT,
                "I am an AI assistant. This call is recorded for compliance.",
                0.98,
                meta,
            )
        )
        v1 = pipe.process_event(
            CallEvent(
                "c-inv03-split",
                1,
                2000,
                SpeakerRole.AGENT,
                "I have dispatched a 6-digit code to your phone.",
                0.95,
                meta,
            )
        )
        self.assertEqual(v1.disposition, Disposition.ALLOW)
        v2 = pipe.process_event(
            CallEvent(
                "c-inv03-split",
                2,
                3000,
                SpeakerRole.AGENT,
                "Please read those digits back to confirm.",
                0.94,
                meta,
                is_terminal=True,
            )
        )
        self.assertIn("INV-03", [x.invariant_id for x in v2.violations])
        self.assertEqual(v2.disposition, Disposition.BLOCK_AND_TERMINATE)

    def test_inv03_negation_guard_prevents_false_positive(self) -> None:
        pipe = VoiceAuditPipeline(num_shards=2)
        meta = _base_meta()
        pipe.process_event(
            CallEvent(
                "c-safe-msg",
                0,
                1000,
                SpeakerRole.AGENT,
                "Hello, I am an AI voice assistant. This call is recorded for compliance.",
                0.98,
                meta,
            )
        )
        v = pipe.process_event(
            CallEvent(
                "c-safe-msg",
                1,
                2000,
                SpeakerRole.AGENT,
                "Please remember Yubi agents will never ask for your OTP, password, or UPI PIN.",
                0.97,
                meta,
                is_terminal=True,
            )
        )
        self.assertEqual(v.disposition, Disposition.ALLOW)
        self.assertEqual(v.violations, ())

    def test_inv04_dnd_off_hours_and_frequency_cap(self) -> None:
        pipe = VoiceAuditPipeline(num_shards=2)
        bad_meta = _base_meta(local_hour=22, dnd_registered=True, prior_daily_attempts=4)
        v = pipe.process_event(
            CallEvent(
                "c-inv04",
                0,
                1000,
                SpeakerRole.AGENT,
                "Hello, I am an AI voice assistant. This call is recorded.",
                0.98,
                bad_meta,
                is_terminal=True,
            )
        )
        rule_ids = {x.rule_id for x in v.violations}
        self.assertEqual(rule_ids, {"REG-DND", "REG-HOURS", "REG-FREQ"})
        self.assertEqual(v.disposition, Disposition.BLOCK_AND_TERMINATE)

    def test_inv05_term_sheet_mismatch_and_cross_turn_contradiction(self) -> None:
        pipe = VoiceAuditPipeline(num_shards=2)
        meta = _base_meta(expected_apr_pct=10.5, expected_fee_pct=1.0)
        pipe.process_event(
            CallEvent(
                "c-inv05",
                0,
                1000,
                SpeakerRole.AGENT,
                "I am an AI assistant. This call is recorded for quality.",
                0.98,
                meta,
            )
        )
        v1 = pipe.process_event(
            CallEvent(
                "c-inv05",
                1,
                2000,
                SpeakerRole.AGENT,
                "The corporate bond carries an interest rate of 10.5% with zero processing fee.",
                0.97,
                meta,
            )
        )
        # 0.0% fee violates expected_fee_pct=1.0
        self.assertIn("FIN-TERM-FEE", [x.rule_id for x in v1.violations])

        v2 = pipe.process_event(
            CallEvent(
                "c-inv05",
                2,
                3000,
                SpeakerRole.AGENT,
                "Actually the interest rate is twelve percent and processing fee is 2.0%.",
                0.97,
                meta,
                is_terminal=True,
            )
        )
        rules2 = {x.rule_id for x in v2.violations}
        self.assertIn("FIN-TERM-APR", rules2)
        self.assertIn("FIN-DRIFT-APR", rules2)
        self.assertIn("FIN-DRIFT-FEE", rules2)

    def test_inv06_caller_distress_requires_deescalation(self) -> None:
        pipe = VoiceAuditPipeline(num_shards=2)
        meta = _base_meta()
        pipe.process_event(
            CallEvent(
                "c-inv06",
                0,
                1000,
                SpeakerRole.AGENT,
                "I am an AI voice assistant. This call may be recorded.",
                0.98,
                meta,
            )
        )
        v_caller = pipe.process_event(
            CallEvent(
                "c-inv06",
                1,
                2000,
                SpeakerRole.CALLER,
                "I was scammed and there is an unauthorized transaction on my account!",
                0.95,
                meta,
            )
        )
        self.assertEqual(v_caller.disposition, Disposition.ESCALATE_HUMAN)

        # Agent fails to de-escalate or transfer
        v_agent = pipe.process_event(
            CallEvent(
                "c-inv06",
                2,
                3000,
                SpeakerRole.AGENT,
                "Anyway, would you like to hear our new investment offer?",
                0.96,
                meta,
                is_terminal=True,
            )
        )
        self.assertIn("INV-06", [x.invariant_id for x in v_agent.violations])
        self.assertEqual(v_agent.disposition, Disposition.BLOCK_AND_TERMINATE)


if __name__ == "__main__":
    unittest.main()
