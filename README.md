# AgentOps

**Mission:** Build an evidence-based execution verification and safe recovery layer for AI agents and automated workflows.

> [!NOTE]
> **Project Stage:** Milestone **M13** (Production Readiness Review — Milestones **M0–M8, M10–M12 DONE**; **M9 deferred**).
> Core engine (`v0.1.0.dev0`), deterministic simulator, M8 benchmark suite, M10 adversarial security suite (`T-01`–`T-14`), M11 Windows profiling harness, and M12 docs/wheel verification are implemented and accepted. Root `LICENSE` choice (`KI-011`), baseline `git commit`, and final owner sign-off remain pending in M13.

## Core Problem

An AI agent or tool call can return `"SUCCESS"` even when the intended business outcome never occurred. A network timeout can occur *after* an external side effect has already committed. A blind retry can duplicate that side effect. AgentOps investigates whether **independent, evidence-based postcondition verification** paired with **policy-based safe recovery** reduces false completions and duplicate side effects relative to self-report, retry-only, and durable-execution baselines.

This remains a bounded empirical research prototype evaluated against a synthetic failure-injection simulator (`baseline_c_mode="modeled_in_simulator"`). No claims of production superiority, universal novelty, or live Temporal/LangGraph feature parity are made.

## Four Outcome Distinctions

1. Execution **reported** as successful (claim only; `ToolObservation.is_proof` is strictly `False`).
2. Actual outcome **verified as successful** (`VERIFIED`) from independent allowlisted, fresh, non-contradictory evidence.
3. Actual outcome **verified as failed** (`FAILED`).
4. Actual outcome **cannot currently be determined** (`INDETERMINATE`, strictly non-terminal — triggers bounded `WAIT_AND_REVERIFY`, safe idempotent `RETRY`, `COMPENSATE`, or human `ESCALATE`).

## Non-Goals

AgentOps v1 is **not**:
- A general-purpose workflow orchestration framework, agent builder, or HTTP microservice (M9 deferred).
- A replacement for Temporal or LangGraph.
- An observability dashboard or general prompt-injection firewall.
- An LLM-authorized execution engine or blind retry wrapper.

## Environment Constraints

- Windows 10/11, PowerShell 5.1, 16 GB RAM, CPU-only (no dedicated GPU). *(RAM/GPU are developer-stated constraints.)*
- Python `>=3.12` (local `.venv` pinned to Python `3.13.1`, SQLite `3.45.3` — see [ADR-002](docs/05_DECISIONS_ADR.md#adr-002-python-runtime-baseline)).
- Zero paid APIs, Docker, Redis, Kafka, PostgreSQL, or hosted databases (`pydantic>=2.12,<3` is the sole runtime dependency).

## Architecture & Package Map (`src/agentops/`)

One-way modular monolith layered from contracts upward ([`docs/02_ARCHITECTURE.md`](docs/02_ARCHITECTURE.md)):

| Package | Responsibility |
| --- | --- |
| `agentops.contracts` | `StrEnum` domain types, `AgentOpsError` hierarchy, strict Pydantic v2 contracts (`TaskContract`, `EvidenceRecord`, `ApprovalRecord`, `ToolObservation`), iterative safe predicate AST, `parse_predicate_json`, `parse_contract_json` |
| `agentops.predicates` | Pure Strong Kleene ($K_3$) 3-valued predicate evaluator (`FieldStatus`, `evaluate_predicate`) with full non-short-circuiting traces |
| `agentops.execution` | Exact 14-state `ExecutionStateMachine`, single-use target-bound human approval validator, structural `Clock`/`ToolAdapter`/`EvidenceProvider`/`LedgerStore` protocols |
| `agentops.verification` | `EvidenceProviderRegistry` & `VerificationEngine` enforcing allowlists, anti-spoofing, digest integrity, per-condition freshness, contradiction detection, constant-comparison blocking, and fail-closed verdicts |
| `agentops.ledger` | `SQLiteEventLedger` (`STRICT`, `WAL`, `synchronous=FULL`, `trusted_schema=OFF`, schema v2 `idempotency_keys`, append-only triggers, SHA-256 hash chain) + iterative `redact_secrets` |
| `agentops.recovery` | Deterministic bounded `RecoveryPolicyEngine` (`POL-000`–`POL-005c`) and end-to-end `ExecutionRunner` (`COMPENSATE`/dispatch approval binding, idempotency, backoff clamping) |
| `agentops.simulator` | Seeded deterministic `SimulatedWorld`, `VirtualClock`, adapters/providers, explicit `GroundTruthSnapshot`, and 32 versioned scenarios (`SCENARIO_SET_VERSION="1.0.0"`) across 12 fault families |
| `agentops.benchmark` | Reproducible multi-seed benchmark harness (`metrics`, `strategies`, `harness`), CLI runner, and M11 CPU/memory/SQLite-WAL `profiling` harness |

## Quickstart (Windows PowerShell 5.1)

```powershell
# 1. Create isolated Python 3.13 virtual environment (avoid broken py -3.12 and global Py 3.14)
py -3.13 -m venv .venv

# 2. Install editable package and dev tooling
.venv\Scripts\python.exe -m pip install -e ".[dev]"

# 3. Run the LOST_ACK verification & reverify walkthrough
.venv\Scripts\python.exe examples\quickstart_lost_ack.py

# 4. Run quality gates and full test suite (109+ tests)
.venv\Scripts\python.exe -m ruff check src tests examples
.venv\Scripts\python.exe -m ruff format --check src tests examples
.venv\Scripts\python.exe -m mypy src tests examples
.venv\Scripts\python.exe -m pytest -v
```

## Empirical Summary & Honest Caveats

### M8 Synthetic Benchmark (`held_out`, Seeds `1..5`, 80 Trials/Strategy)

Source: [`docs/benchmarks/m8_v1_summary.csv`](docs/benchmarks/m8_v1_summary.csv) and [`docs/benchmarks/m8_v1_results.json`](docs/benchmarks/m8_v1_results.json) (`scenario_set_version="1.0.0"`, `latency_percentile_method="nearest_rank"`).

| Strategy | `FCR` | `VCR` | `DSER` | `RSR` | `URR` | `FFR` | `IR` | `p50 (ms)` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `A_SELF_REPORT` | 36.4% (`20/55`) | 77.8% (`35/45`) | 23.1% (`15/65`) | 0.0% (`0/10`) | 37.5% (`30/80`) | 40.0% (`10/25`) | 0.0% (`0/80`) | `0.152` |
| `B_RETRY_ONLY` | 28.6% (`20/70`) | 100.0% (`50/50`) | 46.2% (`30/65`) | 100.0% (`10/10`) | 50.0% (`40/80`) | 0.0% (`0/10`) | 0.0% (`0/80`) | `0.080` |
| `C_DURABLE_NO_VERIFICATION`* | 36.4% (`20/55`) | 100.0% (`35/35`) | 15.4% (`10/65`) | 100.0% (`10/10`) | 12.5% (`10/80`) | 0.0% (`0/10`) | 0.0% (`0/80`) | `31.350` |
| `D_AGENTOPS` | **0.0%** (`0/30`) | 85.7% (`30/35`) | **0.0%** (`0/65`) | **100.0%** (`10/10`) | **0.0%** (`0/80`) | **0.0%** (`0/15`) | 25.0% (`20/80`) | `50.809` |
| `D_NO_REVERIFY` | 0.0% (`0/30`) | 85.7% (`30/35`) | 0.0% (`0/65`) | 100.0% (`10/10`) | 0.0% (`0/80`) | 0.0% (`0/15`) | 25.0% (`20/80`) | `49.090` |
| `D_COLLAPSE_UNKNOWN` | 0.0% (`0/30`) | 85.7% (`30/35`) | 0.0% (`0/65`) | 100.0% (`10/10`) | 0.0% (`0/80`) | 16.7% (`5/30`) | 6.25% (`5/80`) | `49.727` |
| `D_NO_FRESHNESS` | 0.0% (`0/30`) | 85.7% (`30/35`) | 0.0% (`0/65`) | 100.0% (`10/10`) | 0.0% (`0/80`) | 0.0% (`0/20`) | 18.75% (`15/80`) | `51.068` |
| `D_NO_CONFLICT` | 14.3% (`5/35`) | 85.7% (`30/35`) | 0.0% (`0/65`) | 100.0% (`10/10`) | 0.0% (`0/80`) | 0.0% (`0/15`) | 18.75% (`15/80`) | `49.984` |
| `D_NO_IDEMPOTENCY` | 0.0% (`0/30`) | 85.7% (`30/35`) | 23.1% (`15/65`) | 100.0% (`10/10`) | 18.8% (`15/80`) | 0.0% (`0/15`) | 25.0% (`20/80`) | `48.509` |

\* `C_DURABLE_NO_VERIFICATION` has `baseline_c_mode="modeled_in_simulator"`. Key trade-offs and caveats:
- **Truthfulness vs. Completion Coverage:** `D_AGENTOPS` eliminated false completions (`0/30`) and unsafe retries (`0/80`) vs. modeled `C` (`20/55` `FCR`, `10/80` `URR`) at `+19.459 ms` `held_out` p50 overhead (`+15.152 ms` on `dev`), `25.0%` `IR` (`20/80`), and `85.7%` `VCR` (`30/35` — withholding `VERIFIED` on the 5 `UNSAFE_RETRY` trials where ground truth was `ACHIEVED` while evidence was unavailable).
- **Re-verify RPC Savings:** `D_AGENTOPS` recovered `LOST_ACK` with `1` primary tool call vs `3` calls under `D_NO_REVERIFY` (seen on `held_out` `seed=1`, where `D_NO_REVERIFY` avoided duplicate writes only because the simulated target honored idempotency keys).
- **External Validity (`KI-020`):** M8 `dev` and `held_out` splits instantiate the same 12 deterministic fault structures with varied seeds/parameters, producing identical aggregate ratios (`git_commit="uncommitted_head"`).

### M11 Windows Profiling Highlights

Source: [`docs/benchmarks/m11_profile_v1.json`](docs/benchmarks/m11_profile_v1.json) (`iterations=50`, `chain_sizes=[100, 1000]`).
- **Pure CPU governance is sub-millisecond:** Contract JSON parsing (`0.028 ms` p50), $K_3$ predicate evaluation (`0.006 ms` depth-1 / `0.050 ms` depth-10), `VerificationEngine` (`0.044 ms` p50), and nested secret redaction (`0.061 ms` p50) total under `0.2 ms`.
- **SQLite `WAL + synchronous=FULL` explains M8 latency:** Steady-state `ExecutionRunner.run` on a pre-opened file WAL ledger takes `10.167 ms` p50 (`2.614 ms` `:memory:` p50; `24.271 ms` when creating a fresh `.db` per trial due to `ledger_init_schema_file_wal` at `9.862 ms` p50). Production `PRAGMA synchronous = FULL` is preserved unchanged (`0.667 ms` raw WAL/FULL commit p50 vs `0.017 ms` measurement-only WAL/`NORMAL`).
- **Linear chain verification & low memory:** `verify_chain()` measures `1.150 ms` (`100` events) and `11.967 ms` (`1,000` events); `tracemalloc` peaks are `33.97 KiB` (10x runner) and `887.44 KiB` (`verify_chain(1000)`), with `37.63 MiB` Windows peak RSS.

## Reproducibility & Security

- Step-by-step setup, benchmark/profile reproduction, and wheel build verification: [`docs/13_REPRODUCIBILITY_GUIDE.md`](docs/13_REPRODUCIBILITY_GUIDE.md)
- 14-threat catalog (`T-01`–`T-14`, tested in [`tests/test_security_adversarial.py`](tests/test_security_adversarial.py)): [`docs/10_THREAT_MODEL.md`](docs/10_THREAT_MODEL.md)
- Audit ledger tamper-evidence caveat (`KI-008`): SQLite triggers and SHA-256 hash chaining detect post-hoc DB row tampering cleanly, but cannot protect against a local OS attacker with direct filesystem write access.

## Documentation Index (Source of Truth)

| Document | Purpose |
| --- | --- |
| [`docs/01_REQUIREMENTS_AND_SCOPE.md`](docs/01_REQUIREMENTS_AND_SCOPE.md) | Problem, research hypothesis, related work, functional/NFR scope, non-goals |
| [`docs/02_ARCHITECTURE.md`](docs/02_ARCHITECTURE.md) | Modular monolith design, 10 invariants, state machine, 3-valued logic |
| [`docs/03_DOMAIN_AND_CONTRACTS.md`](docs/03_DOMAIN_AND_CONTRACTS.md) | Domain models, predicate AST, adapter/provider/policy interfaces |
| [`docs/04_DATABASE_SCHEMA.md`](docs/04_DATABASE_SCHEMA.md) | SQLite append-only ledger & idempotency schema (v2) |
| [`docs/05_DECISIONS_ADR.md`](docs/05_DECISIONS_ADR.md) | Architecture Decision Records (ADR-001 through ADR-008) |
| [`docs/06_ROADMAP.md`](docs/06_ROADMAP.md) | Dependency-aware milestones M0–M13 and exit criteria |
| [`docs/07_TASK_TRACKER.md`](docs/07_TASK_TRACKER.md) | Stable task IDs (`AOPS-001`–`AOPS-016`), status, dependencies, acceptance records |
| [`docs/08_BENCHMARK_METHODOLOGY.md`](docs/08_BENCHMARK_METHODOLOGY.md) | Baselines A–D, ablations, 12 scenario families, 9 metrics, reproducibility rules |
| [`docs/09_TEST_STRATEGY.md`](docs/09_TEST_STRATEGY.md) | Test pyramid, invariants, adversarial & Windows SQLite test rules |
| [`docs/10_THREAT_MODEL.md`](docs/10_THREAT_MODEL.md) | Threat catalog (14 threats), mitigations, trust boundaries, residual risks |
| [`docs/11_DEPENDENCY_REGISTER.md`](docs/11_DEPENDENCY_REGISTER.md) | Approved, candidate, deferred, and excluded dependencies with verified licenses |
| [`docs/12_KNOWN_ISSUES_AND_CHANGELOG.md`](docs/12_KNOWN_ISSUES_AND_CHANGELOG.md) | Known issues (`KI-001`–`KI-021`), environment findings, and changelog |
| [`docs/13_REPRODUCIBILITY_GUIDE.md`](docs/13_REPRODUCIBILITY_GUIDE.md) | End-to-end setup, test, benchmark, profiling, and wheel verification guide |

## Current Status

- **Milestone:** M13 — Production readiness review & honest scope/limitations audit.
- **Assigned Task:** Owner sign-off checklist (`KI-011` root `LICENSE`, baseline `git commit`, release version decision).
- **Last Accepted Task:** `AOPS-016` (**Milestone M12 Complete**).
