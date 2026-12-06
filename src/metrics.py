"""Statistical benchmarking, latency percentiles, and Wilson confidence intervals."""

from __future__ import annotations

from dataclasses import dataclass
import math
import time

from .adversarial import SimulatedCall, generate_adversarial_corpus
from .models import Disposition
from .pipeline import VoiceAuditPipeline


@dataclass(frozen=True)
class BenchmarkReport:
    total_calls: int
    total_turns: int
    wall_time_sec: float
    calls_per_sec: float
    turns_per_sec: float
    projected_calls_per_day: float
    p50_us: float
    p95_us: float
    p99_us: float
    p999_us: float
    mean_us: float
    tp: int
    fp: int
    tn: int
    fn: int
    precision: float
    recall: float
    f1: float
    fpr: float
    fnr: float
    recall_ci95: tuple[float, float]
    precision_ci95: tuple[float, float]
    ledger_verified: bool
    ledger_entries: int
    active_states_leaked: int


def percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    if pct <= 0.0:
        return sorted_values[0]
    if pct >= 100.0:
        return sorted_values[-1]
    k = (len(sorted_values) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_values[int(k)]
    return sorted_values[f] * (c - k) + sorted_values[c] * (k - f)


def wilson_ci_95(successes: int, total: int) -> tuple[float, float]:
    """Compute exact 95% Wilson score confidence interval for binomial proportions."""
    if total == 0:
        return (0.0, 0.0)
    z = 1.959963984540054
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return (round(max(0.0, center - half), 4), round(min(1.0, center + half), 4))


def run_benchmark(
    num_calls: int = 5000,
    num_shards: int = 8,
    seed: int = 20261206,
    concurrent: bool = True,
) -> BenchmarkReport:
    """Execute end-to-end evaluation & stress benchmark on dynamic multi-turn calls."""
    corpus: list[SimulatedCall] = generate_adversarial_corpus(num_calls=num_calls, seed=seed)
    pipeline = VoiceAuditPipeline(num_shards=num_shards)

    call_batches = [list(c.events) for c in corpus]
    t0 = time.perf_counter()
    if concurrent:
        verdicts = pipeline.process_calls_concurrent(call_batches, max_workers=num_shards)
    else:
        verdicts = [pipeline.process_event(ev) for batch in call_batches for ev in batch]
    wall_sec = max(1e-6, time.perf_counter() - t0)

    # Group verdicts by call_id
    by_call: dict[str, list[Disposition]] = {}
    latencies: list[float] = []
    for v in verdicts:
        by_call.setdefault(v.call_id, []).append(v.disposition)
        latencies.append(v.processing_us)

    latencies.sort()

    tp = fp = tn = fn = 0
    for sim in corpus:
        disps = by_call.get(sim.call_id, [])
        predicted_flag = any(d != Disposition.ALLOW for d in disps)
        if sim.expected_violation and predicted_flag:
            tp += 1
        elif not sim.expected_violation and predicted_flag:
            fp += 1
        elif not sim.expected_violation and not predicted_flag:
            tn += 1
        else:
            fn += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0

    ledger_ok, ledger_count, _msg = pipeline.verify_all_ledgers()
    calls_per_sec = num_calls / wall_sec
    turns_per_sec = len(verdicts) / wall_sec

    return BenchmarkReport(
        total_calls=num_calls,
        total_turns=len(verdicts),
        wall_time_sec=round(wall_sec, 4),
        calls_per_sec=round(calls_per_sec, 2),
        turns_per_sec=round(turns_per_sec, 2),
        projected_calls_per_day=round(calls_per_sec * 86400.0, 0),
        p50_us=round(percentile(latencies, 50.0), 2),
        p95_us=round(percentile(latencies, 95.0), 2),
        p99_us=round(percentile(latencies, 99.0), 2),
        p999_us=round(percentile(latencies, 99.9), 2),
        mean_us=round(sum(latencies) / len(latencies), 2) if latencies else 0.0,
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1=round(f1, 4),
        fpr=round(fpr, 4),
        fnr=round(fnr, 4),
        recall_ci95=wilson_ci_95(tp, tp + fn),
        precision_ci95=wilson_ci_95(tp, tp + fp),
        ledger_verified=ledger_ok,
        ledger_entries=ledger_count,
        active_states_leaked=pipeline.active_call_states_count(),
    )
