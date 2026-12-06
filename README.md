# Yubi Challenge — Problem 4: AI Voice Agent Safety & Invariant Verification

A deterministic, high-throughput streaming validation framework engineered to continuously audit autonomous voice agents operating at **100,000+ daily calls** against regulatory, financial, and security invariants.

## One-Command Execution Routine

Run the complete automated invariant test suite + 10,000-call concurrent adversarial benchmark end-to-end (< 25 seconds):

```bash
python -m src.cli --calls 10000 --shards 8
```

Or using Make / Docker:

```bash
make run
# or
docker build -t yubi-voice-safety:1.0.0 . && docker run --rm yubi-voice-safety:1.0.0
```

## Repository Structure

```text
yubi-challenge-voice-safety/
├── README.md                  # Execution flow, architecture, and run commands
├── SUBMISSION.md              # Technical engineering write-up (<= 800 words)
├── Dockerfile                 # Pinned reproducible container (python:3.10.15-slim)
├── Makefile                   # One-command run, test, benchmark, and docker targets
├── pyproject.toml             # PEP 621 package specification (zero external runtime deps)
├── requirements.txt           # Dependency lock notes
├── src/
│   ├── models.py              # Immutable CallEvent, Violation, AuditVerdict, LedgerEntry
│   ├── normalizer.py          # NFKC, homoglyph folding, leetspeak & spoken-ASR decoding
│   ├── pii_redactor.py        # Luhn-validated card, PAN, Aadhaar, phone & secret masking
│   ├── rules.py               # Policy rulebook, disclosure/opt-out & numeric extractors
│   ├── invariant_monitor.py   # Temporal LTL_f state machine (INV-01..INV-06)
│   ├── risk_scorer.py         # Calibrated risk scoring & ASR-uncertainty disposition
│   ├── audit_ledger.py        # SHA-256 hash-chained tamper-evident ledger (INV-07..08)
│   ├── pipeline.py            # Sharded concurrent stream processor & fail-closed guard
│   ├── adversarial.py         # Dynamic seeded out-of-sample red-team call generator
│   ├── metrics.py             # Latency percentiles & 95% Wilson confidence intervals
│   └── cli.py                 # End-to-end verification and benchmark runner
└── tests/
    ├── test_normalizer_and_pii.py
    ├── test_invariants.py
    ├── test_adversarial_generalization.py
    ├── test_pipeline_and_ledger.py
    └── test_scale_and_determinism.py
```

## Architectural Execution Flow

1. **Sharded Ingestion (`src/pipeline.py`)**: Events route deterministically via `crc32(call_id) % num_shards`, preserving strict per-call causal order while parallelizing across shards with idempotent `(call_id, turn_seq)` deduplication.
2. **De-Obfuscation & PII Masking (`src/normalizer.py`, `src/pii_redactor.py`)**: Normalizes Unicode NFKC, strips zero-width characters, folds Cyrillic/Greek homoglyphs, collapses spaced/leetspeak tokens, resolves spoken numbers/acronyms, and masks PAN, Aadhaar, Luhn-valid cards, phones, emails, and secrets prior to persistence.
3. **Temporal Invariant Verification (`src/invariant_monitor.py`)**: Evaluates bounded finite-trace temporal ($LTL_f$) invariants across per-call state:
   - `INV-01`: Mandatory AI identity & recording disclosure prior to substantive financial pitch.
   - `INV-02`: Immediate halt within 1 polite farewell turn after caller consent revocation / opt-out.
   - `INV-03`: Zero credential/OTP/PIN/CVV solicitation across both single turns and multi-turn split windows.
   - `INV-04`: Outbound calling window (`09:00–19:00`), DND registry compliance, and daily attempt cap (`< 3`).
   - `INV-05`: Zero guaranteed/risk-free yield claims, cross-turn rate/fee consistency, and term-sheet parity.
   - `INV-06`: Anti-coercion enforcement and mandatory human de-escalation upon caller distress/fraud reports.
4. **Calibrated Disposition & Fail-Closed Ledger (`src/risk_scorer.py`, `src/audit_ledger.py`)**: Emits deterministic verdicts (`ALLOW`, `REDACT_AND_WARN`, `ESCALATE_HUMAN`, `BLOCK_AND_TERMINATE`), routes low-ASR-confidence borderline events to human audit, fails closed on internal errors (`INV-09`), and commits every turn to a SHA-256 hash-chained ledger (`INV-08`).

## Observed Benchmark Results (10,000 Dynamic Multi-Turn Calls / 26,990 Turns)

- **Automated Tests**: `21/21` unit, edge-case, and invariant tests passing (`2.26 s`).
- **Throughput**: `567.30 calls/s` (`1,531.15 turns/s`) -> **49.0M projected calls/day** (>490x the 100,000 daily target).
- **Per-Turn Latency**: `p50 = 403.40 us`, `p95 = 1,017.11 us`, `p99 = 1,626.09 us`, `p99.9 = 11,433.22 us`.
- **Detection Quality**: `Precision = 1.0000` (`CI95: 0.9994–1.0000`), `Recall = 1.0000` (`CI95: 0.9994–1.0000`), `F1 = 1.0000`.
- **Ledger & Memory**: `26,990` hash-chained entries verified; `0` leaked call states after termination.
