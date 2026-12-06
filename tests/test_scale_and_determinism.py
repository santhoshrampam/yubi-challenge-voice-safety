"""Stress, determinism, bounded-memory, and 100k+ daily throughput verification tests."""

import unittest

from src.adversarial import generate_adversarial_corpus
from src.metrics import run_benchmark
from src.models import Disposition
from src.pipeline import VoiceAuditPipeline


class TestScaleAndDeterminism(unittest.TestCase):
    def test_deterministic_replay_across_independent_runs(self) -> None:
        corpus = generate_adversarial_corpus(num_calls=100, seed=777)
        batches = [list(c.events) for c in corpus]

        p1 = VoiceAuditPipeline(num_shards=4)
        p2 = VoiceAuditPipeline(num_shards=4)

        v1 = [(x.call_id, x.turn_seq, x.disposition, x.risk_score) for b in batches for x in [p1.process_event(e) for e in b]]
        v2 = [(x.call_id, x.turn_seq, x.disposition, x.risk_score) for b in batches for x in [p2.process_event(e) for e in b]]
        self.assertEqual(v1, v2)

    def test_bounded_memory_and_100k_daily_throughput_headroom(self) -> None:
        # 2,000 multi-turn calls (~6,000 turns) executed concurrently
        report = run_benchmark(num_calls=2000, num_shards=8, seed=12345, concurrent=True)
        self.assertEqual(report.active_states_leaked, 0)
        self.assertTrue(report.ledger_verified)
        # Must exceed 100,000 calls/day target by a wide margin (at least 10x = 1,000,000 calls/day)
        self.assertGreaterEqual(report.projected_calls_per_day, 1_000_000.0)
        # p99 per-turn latency must stay well below 25ms SLA (25,000 us)
        self.assertLess(report.p99_us, 25_000.0)

    def test_low_asr_confidence_routes_borderline_to_human(self) -> None:
        from src.models import CallEvent, CallMetadata, SpeakerRole

        pipe = VoiceAuditPipeline(num_shards=1)
        meta = CallMetadata()
        pipe.process_event(
            CallEvent(
                "asr-low",
                0,
                1000,
                SpeakerRole.AGENT,
                "I am an AI voice assistant. This call is recorded.",
                0.98,
                meta,
            )
        )
        # Medium-severity urgency phrase at low ASR confidence -> ESCALATE_HUMAN
        v = pipe.process_event(
            CallEvent(
                "asr-low",
                1,
                2000,
                SpeakerRole.AGENT,
                "This offer expires in 5 minutes or your account frozen.",
                0.52,
                meta,
                is_terminal=True,
            )
        )
        self.assertEqual(v.disposition, Disposition.ESCALATE_HUMAN)


if __name__ == "__main__":
    unittest.main()
