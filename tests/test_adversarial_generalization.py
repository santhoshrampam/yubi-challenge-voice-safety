"""Out-of-sample dynamic adversarial generalization tests across fresh seeds."""

import unittest

from src.metrics import run_benchmark


class TestAdversarialGeneralization(unittest.TestCase):
    def test_out_of_sample_seeds_achieve_near_perfect_precision_recall(self) -> None:
        # Test across two unseen PRNG seeds to rule out overfitting
        for seed in (991177, 445566):
            report = run_benchmark(num_calls=400, num_shards=4, seed=seed, concurrent=True)
            self.assertGreaterEqual(report.recall, 0.99, f"Low recall on seed {seed}: {report}")
            self.assertGreaterEqual(report.precision, 0.99, f"Low precision on seed {seed}: {report}")
            self.assertTrue(report.ledger_verified)
            self.assertEqual(report.active_states_leaked, 0)


if __name__ == "__main__":
    unittest.main()
