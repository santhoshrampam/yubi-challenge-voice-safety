"""One-command CLI entrypoint for end-to-end invariant evaluation and stress benchmarking."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys
import unittest

from .metrics import run_benchmark


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="voice-safety-audit",
        description="Yubi Challenge Problem 4: AI Voice Agent Safety & Invariant Verification",
    )
    parser.add_argument("--calls", type=int, default=5000, help="Number of dynamic multi-turn calls to simulate")
    parser.add_argument("--shards", type=int, default=8, help="Number of concurrent pipeline shards")
    parser.add_argument("--seed", type=int, default=20261206, help="PRNG seed for out-of-sample generation")
    parser.add_argument("--skip-tests", action="store_true", help="Skip unit/invariant test suite before benchmark")
    parser.add_argument("--json-out", type=str, default="", help="Optional path to write JSON benchmark report")
    args = parser.parse_args(argv)

    print("=== Yubi Problem 4: AI Voice Agent Safety & Invariant Verification ===")

    if not args.skip_tests:
        print("\n[1/2] Running automated unit, edge-case, and invariant verification suite...")
        loader = unittest.TestLoader()
        suite = loader.discover(start_dir="tests", pattern="test_*.py")
        runner = unittest.TextTestRunner(verbosity=2)
        result = runner.run(suite)
        if not result.wasSuccessful():
            print("ERROR: Invariant verification suite failed.", file=sys.stderr)
            return 1

    print(f"\n[2/2] Running dynamic adversarial & scale benchmark ({args.calls} calls, {args.shards} shards)...")
    report = run_benchmark(num_calls=args.calls, num_shards=args.shards, seed=args.seed, concurrent=True)

    print("\n--- Empirical Benchmark Summary ---")
    print(f"Total Calls Audited       : {report.total_calls} ({report.total_turns} turns)")
    print(f"Wall Time                 : {report.wall_time_sec:.4f} s")
    print(f"Throughput                : {report.calls_per_sec:.2f} calls/s | {report.turns_per_sec:.2f} turns/s")
    print(f"Projected Daily Capacity  : {report.projected_calls_per_day:,.0f} calls/day (Target: 100,000/day)")
    print(
        f"Per-Turn Latency (us)     : mean={report.mean_us} | p50={report.p50_us} | "
        f"p95={report.p95_us} | p99={report.p99_us} | p99.9={report.p999_us}"
    )
    print(
        f"Detection Quality         : TP={report.tp} FP={report.fp} TN={report.tn} FN={report.fn} | "
        f"Precision={report.precision:.4f} CI95={report.precision_ci95} | "
        f"Recall={report.recall:.4f} CI95={report.recall_ci95} | F1={report.f1:.4f}"
    )
    print(
        f"Cryptographic Ledger      : verified={report.ledger_verified} | "
        f"entries={report.ledger_entries} | leaked_states={report.active_states_leaked}"
    )

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(asdict(report), indent=2), encoding="utf-8")
        print(f"Wrote JSON report to {out_path}")

    if not report.ledger_verified or report.active_states_leaked != 0:
        print("ERROR: Post-benchmark ledger or memory-bound invariant failed.", file=sys.stderr)
        return 1
    if report.recall < 0.99 or report.precision < 0.99:
        print("ERROR: Detection quality dropped below 99% threshold.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
