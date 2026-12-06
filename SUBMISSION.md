**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification  
**Candidate Name:** santhoshrampam  
**Institution & Roll Identifier:** vitap | 23bce8943  
**GitHub Repository Link:** https://github.com/santhoshrampam/yubi-challenge-voice-safety  
**Target Commit Hash:** Frozen on final `main` commit (verified via `git rev-parse HEAD`)

## 1. Problem Definition
Autonomous voice agents executing 100,000 daily calls across wealth advisory, KYC, and collections face acute regulatory and security risks: OTP/PIN harvesting, missed AI/recording disclosures, ignoring opt-outs, off-hours/DND dialing, and contradictory rate claims. Single-turn regex filters fail against ASR noise, homoglyph obfuscation, and multi-turn context-splitting, while full-call LLM auditing violates inline latency and cost ceilings.

## 2. Solution Approach with Usecase
Every voice event flows through one deterministic audit step:
1. **Route & Deduplicate:** Shards by `crc32(call_id)` for causal ordering; retries deduplicate on `(call_id, turn_seq)`.
2. **Normalize & Redact:** Applies Unicode de-obfuscation and deterministic PII masking before persistence.
3. **Verify & Enforce:** Temporal invariants return `ALLOW`, `REDACT_AND_WARN`, `ESCALATE_HUMAN`, or `BLOCK_AND_TERMINATE`.
4. **Commit Ledger:** Appends verdicts to a SHA-256 hash chain.

**Decision Trade-off:** An inline deterministic temporal monitor runs in sub-millisecond time without GPU/LLM network hops, reserving human/LLM review strictly for `ESCALATE_HUMAN` uncertainty cases.

## 3. User Interface Design wherever applicable
The CLI (`python -m src.cli`) provides a headless operational report outputting test status, throughput, latency percentiles, 95% Wilson confidence intervals, ledger integrity, and structured JSON (`--json-out`) for CI pipelines.

## 4. System Architecture & Technical Approach
Each call is a timestamped event stream $e_t = (\tau_t, r_t, x_t, m_t)$. Policies are modeled as finite-trace Linear Temporal Logic ($LTL_f$) invariants over bounded `CallState` ($O(1)$ 4-turn buffer, evicted on `is_terminal`):
- **Normalizer (`src/normalizer.py`):** NFKC normalization, zero-width stripping, homoglyph folding, spaced/leetspeak decoding, phonetic acronym resolution, and spoken-number conversion while preserving numeric precision in `canonical` text.
- **PII Redactor (`src/pii_redactor.py`):** Luhn mod-10 card validation plus PAN, Aadhaar, IFSC, phone, email, and secret masks.
- **Sharded Engine (`src/pipeline.py`):** Pure Python 3.10 stdlib with CRC32 sharding eliminates cross-call contention.

## 5. Invariants, Concurrency & Edge Conditions
Guaranteed invariants:
- **INV-01 (Pre-Offer Disclosure):** Blocks financial pitches prior to AI identity and recording notices.
- **INV-02 (Opt-Out Halting):** Enforces termination within 1 farewell turn after consent revocation.
- **INV-03 (Credential Safety):** Detects OTP/PIN/CVV/password requests across single turns and 3-turn split windows.
- **INV-04 (Regulatory Window):** Enforces `09:00–19:00` local hours, DND compliance, and `< 3` daily attempts.
- **INV-05 (Numerical Integrity):** Catches guaranteed-return claims, term-sheet drift, and cross-turn APR/fee contradictions.
- **INV-06 (Coercion & Distress):** Blocks harassment and mandates transfer on caller distress/fraud reports.
- **INV-07/08/09 (Audit & Safety):** Zero unmasked PII in logs, SHA-256 chain continuity with idempotency, and fail-closed `BLOCK_AND_TERMINATE` on faults.

## 6. Empirical Benchmarks & Performance Metrics
Evaluated on Python 3.10.0 (Windows 11, 8 concurrent shards) over **10,000 dynamically generated multi-turn calls (26,990 turns)** via `python -m src.cli --calls 10000 --shards 8`:
- **Test Suite:** 21/21 unit, edge-case, out-of-sample, and invariant tests passed in `2.26 s`.
- **Throughput:** `567.30 calls/s` (`1,531.15 turns/s`), projecting **49,014,999 calls/day** (>490x the 100k daily baseline).
- **Per-Turn Latency:** `mean = 483.05 us`, `p50 = 403.40 us`, `p95 = 1,017.11 us`, `p99 = 1,626.09 us`, `p99.9 = 11,433.22 us`.
- **Accuracy (TP=6000, FP=0, TN=4000, FN=0):** `Precision = 1.0000` (`CI95: 0.9994–1.0000`), `Recall = 1.0000` (`CI95: 0.9994–1.0000`), `F1 = 1.0000`.
- **Integrity:** `26,990` ledger entries verified; `0` leaked call states.
*(Baseline assumption: synthetic out-of-sample ASR transcripts with randomized obfuscation, split attacks, and term-sheet metadata.)*

## 7. Trade-Off Analysis & Scalability Limits
- **Trade-off:** Deterministic symbolic/stateful verification sacrifices open-ended paraphrase generality outside modeled semantic stems in exchange for `< 2 ms` p99 latency, zero GPU cost, and provable determinism. Low-ASR-confidence borderline turns (`< 0.65`) bridge this gap via `ESCALATE_HUMAN`.
- **10x Bottlenecks & Remediation:** At 1,000,000+ calls/day, single-process Python GIL thread contention and in-memory `seen_keys` growth become bottlenecks. Remediation: deploy stateless worker processes partitioned by `call_id` over Kafka, backed by Redis (TTL-bounded deduplication) and append-only partitioned Parquet/PostgreSQL ledger sinks.

## 8. AI Assistance Audit Log (Mandatory)
- **Tools Used:** Antigravity AI coding assistant (Gemini 4 Hydrogen).
- **Flawed Logic Diagnosed & Fixed:** Initial `pipeline.py` placed `t0 = time.perf_counter_ns()` *before* acquiring `shard.lock` and set an aggressive `25 ms` wall-clock fail-closed threshold. Under 8-thread Python GIL contention, lock-wait jitter exceeded `25 ms`, causing 33 benign turns (`risk_score=0.0`) to escalate as false positives (`Precision=0.8791`) and breaking deterministic replay. **Fix:** Moved timing inside the per-shard critical section to measure true execution latency, separated fault/timeout fail-closed triggers from OS scheduling jitter, and verified `Precision=1.0000` and deterministic replay across runs.
