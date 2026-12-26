# 12 — Known Issues and Changelog

**Last Updated:** 2026-12-26

## 1. Known Issues & Environment Findings

| ID | Severity | Area | Description | Status / Mitigation |
| --- | --- | --- | --- | --- |
| `KI-001` | Medium | Local Environment | `py -0p` lists `C:\Program Files\Python312\python.exe`, which fails with *"The system cannot find the file specified."* | Open (external host state). Do **not** use `py -3.12`; use `py -3.13` (`3.13.1`) for `.venv` per ADR-002. |
| `KI-002` | Low | Local Environment | Global `C:\Python314` has unrelated pre-installed packages (`pydantic-settings`, `opentelemetry-*`, etc.). | Mitigated via ADR-002: use isolated project-local `.venv` (no `--system-site-packages`). |
| `KI-003` | Low | Local Environment | `uv` is not installed on PATH; `pip` is available. | Mitigated via ADR-006: use stdlib `venv` + `pip`; `pyproject.toml` remains compatible with `uv` if adopted later. |
| `KI-004` | Low | Local Environment | Host global Git `init.defaultBranch` is `master`. | Mitigated in `AOPS-001`: explicitly run `git init -b main`. |
| `KI-005` | Info | Verification | Sandbox blocked `Get-CimInstance Win32_OperatingSystem`; 16 GB RAM and CPU-only constraints are recorded as developer-stated rather than directly probed. | Open (informational). |
| `KI-006` | Medium | Dependency Verification | Web search returned conflicting license summaries for `hypothesis` (MPL-2.0 vs. Apache-2.0 in one snippet). | Open (no impact until M2+). Must inspect wheel `METADATA`/`LICENSE` directly before adding `hypothesis`. |
| `KI-007` | Medium | Research Rigor | Three 2026 arXiv papers cited as related work context were gathered via web search summaries, not full PDF review. | Open (low impact in M0). Read PDFs and verify exact IDs/claims before any formal writeup or publication. |
| `KI-008` | Low | Security Design | SQLite `BEFORE UPDATE`/`DELETE` triggers + SHA-256 hash chain provide tamper-*evidence*, not OS-proof immutability against a local attacker with file write access. | Accepted v1 residual risk documented in `docs/04_DATABASE_SCHEMA.md` and `docs/10_THREAT_MODEL.md`. |
| `KI-009` | Low | Environment Risk | Python 3.14 Windows wheel compatibility for future optional `temporalio` integration has reported upstream subinterpreter/import-lock edge cases. | Mitigated via ADR-002 (local `.venv` on Python 3.13.1). |
| `KI-010` | Info | Tooling | `pydantic.v1` compatibility namespace does not support Python 3.14. | Mitigated via ADR-003 (strictly Pydantic V2 APIs only). |
| `KI-011` | Low | Governance | Root `LICENSE` file and `[project].license` metadata are unset. | Open — awaiting human owner decision (e.g., MIT vs. Apache-2.0). |
| `KI-012` | Low | Git Hygiene | `.gitattributes` lacked explicit `eol=lf` rules for `.gitignore`/`.gitattributes`, producing LF→CRLF warnings under `core.autocrlf=true`. | **Closed** (`AOPS-002` verified: `i/lf w/lf attr/text eol=lf` for both files). |
| `KI-013` | Info | Supply Chain | `pathspec==1.1.1` (transitive dev-only dep of `mypy`) is licensed under MPL-2.0 (weak file-level copyleft). | Accepted for dev-only tooling; never bundled in `agentops` runtime wheel. |
| `KI-014` | Info | Verification | `hatchling==1.33.0` runs in an ephemeral PEP 517 build-isolation env so it is absent from `.venv\Lib\site-packages`; its metadata was verified from pip wheel cache by Coding Agent, not re-opened inside sandbox review. | Low risk (MIT per PyPI); no action required unless offline builds need it pre-installed. |
| `KI-015` | Medium | Security / Parser | Live review probe: `parse_predicate_json` leaks raw CPython `ValueError` on JSON integer literals exceeding 4300 digits (`sys.set_int_max_str_digits`). | **Closed** (`AOPS-004` verified: `except ValueError` -> `PredicateLimitError(code="PREDICATE_INT_LIMIT_EXCEEDED")`). |
| `KI-016` | Medium | Security / Parser | Live review probe: `parse_predicate_json` accepts duplicate JSON object keys (silent last-key-wins), e.g., duplicate `"ref"` overwriting `"source_id"`. | **Closed** (`AOPS-004` verified: `object_pairs_hook=_reject_duplicate_keys` -> `ContractValidationError(code="DUPLICATE_JSON_KEY")`). |
| `KI-017` | Low | Design Reminder (M6) | `ExecutionStateMachine` gates `DISPATCHING` on `ApprovalRecord` (INV-08), while `COMPENSATING` is not yet approval-gated directly in the state machine. | **Closed** (`AOPS-011` verified: `ExecutionRunner` requires valid unconsumed `action_type="COMPENSATE"` approval bound to `compensation_tool_name` + `parameters`). |
| `KI-018` | Low | Verification Hardening (M10) | In `AnyOf((Equals(Literal(1), Literal(1)), Equals(FieldRef(...), Literal("SETTLED"))))`, if the `FieldRef` evaluates `FALSE` with evidence, `AnyOf` returns `TRUE` carrying the `FALSE` branch's `evidence_ids`, bypassing the `len(evidence_ids) == 0` no-tautology check. | **Closed** (`AOPS-014` verified: iterative `_contains_constant_only_comparison` blocks constant-only comparisons when `require_independent_evidence=True` and `outcome == TriBool.TRUE`). |
| `KI-019` | Low | Error Handling Robustness | `SQLiteEventLedger` executes unconditional `conn.execute("ROLLBACK;")` inside `except` blocks; if SQLite auto-rolled back an active transaction, a secondary `OperationalError` could mask the root error. | **Closed** (`AOPS-009` verified: `_safe_rollback(conn)` checks `conn.in_transaction` across all transaction blocks). |
| `KI-020` | Medium | Benchmark External Validity | M8 v1 `dev` and `held_out` splits instantiate the same 12 deterministic fault structures with varied parameters/seeds, producing identical aggregate ratios (only latencies differ). | Open (documented caveat in `docs/08_BENCHMARK_METHODOLOGY.md` Section 7; consider stochastic fault-rate benchmark v2 after M10/M11). |
| `KI-021` | Low | Code Hygiene | `src/agentops/benchmark/strategies.py:183` imports `EvidenceRecord as AnyRecord` mid-file with `# noqa: E402` instead of importing `EvidenceRecord` at module top. | **Closed** (`AOPS-014` verified: `EvidenceRecord` imported at top of `strategies.py`, zero `E402`). |

## 2. Progress & Release Notes

### `v0.0.0` — 2026-12-24 (Milestone M0 Initialized)
- Inspected greenfield workspace `d:\AgentOps` (0 files, no `.git` repository).
- Probed installed Python runtimes (`3.13.1` w/ SQLite `3.45.3`, `3.14.0` w/ SQLite `3.50.4`, broken `3.12` launcher entry) and Git (`2.52.0.windows.1`).
- Conducted initial web verification for dependency versions/licenses (`pydantic`, `pytest`, `pytest-cov`, `ruff`, `mypy`, `hatchling`, `setuptools`, `hypothesis`) and related work positioning (`temporalio`, `langgraph`, 2026 arXiv preprints).
- Created 13 source-of-truth project documents (`README.md` + `docs/01`–`docs/12`), including ADRs 001–008, 10 refined invariants, execution state machine, strong Kleene 3-valued semantics, SQLite target schema, threat model, benchmark methodology, and task tracker.
- Defined and assigned **`AOPS-001`** (no application code written by the Architect Agent).

### `v0.1.0.dev0` (M0 Scaffold) — 2026-12-24 (`AOPS-001` Accepted with Follow-Up)
- Independently verified Git init on `main`, `.gitignore`, `.gitattributes`, `pyproject.toml`, `src/agentops/__init__.py`, `src/agentops/py.typed`, `tests/test_smoke.py`, isolated `.venv` (Python `3.13.1`, SQLite `3.45.3`), `pytest` (3/3 passed), `ruff check`, `ruff format --check`, `mypy src tests`, `pip check`, and metadata licenses.
- Logged minor follow-ups (`KI-011`–`KI-014`), closed M0 structurally (pending owner baseline commit & `LICENSE` choice), entered **M1**, and assigned **`AOPS-002`**.

### `v0.1.0.dev0` (M1 — Enums & Errors) — 2026-12-24 (`AOPS-002` Accepted)
- Added `pydantic>=2.12,<3` (`2.14.4` installed in `.venv` with `pydantic_core 2.50.5`, `annotated-types 0.8.0`, `typing-inspection 0.4.5`, `typing_extensions 4.16.0`; licenses metadata-verified).
- Implemented stdlib-only `agentops.contracts.enums` (9 `StrEnum`s, 3 semantic `frozenset` constants) and `agentops.contracts.errors` (`AgentOpsError` + 7 subclasses) with 100% test coverage.
- Closed `KI-012` (`.gitattributes` dotfile LF rules). Assigned **`AOPS-003`**.

### `v0.1.0.dev0` (M1 — Predicate AST) — 2026-12-24 (`AOPS-003` Accepted with Follow-Up)
- Implemented `agentops.contracts.predicates` (6 static bounds, 2 value nodes, 12 predicate nodes, discriminated unions, `model_rebuild()`, iterative depth/node guards, `parse_predicate_json`). Verified 19/19 tests, 99% coverage, `ruff`/`mypy` clean.
- Live adversarial probe identified `KI-015` (5000-digit int `ValueError`) and `KI-016` (duplicate JSON keys). Assigned **`AOPS-004`** (includes both fixes + core domain models).

### `v0.1.0.dev0` (M1 Complete) — 2026-12-24 (`AOPS-004` Accepted)
- Closed `KI-015` and `KI-016` with regression tests in `agentops.contracts.predicates`.
- Implemented `agentops.contracts.models` (8 strict/frozen domain models, canonical JSON SHA-256 helpers, iterative payload checks, UTC-only timestamps, fail-closed `VerificationResult`). Verified 28/28 tests, 100% coverage on `models.py` (99% across `agentops.contracts`), `ruff`/`mypy strict` clean.
- **Milestone M1 complete.** Entered **M2** and assigned **`AOPS-005`** (deterministic 3-valued predicate evaluator).

### `v0.1.0.dev0` (M2 Complete) — 2026-12-24 (`AOPS-005` Accepted)
- Implemented pure `agentops.predicates` package (`FieldStatus`, `FieldBinding`, `FieldResolver`, `PredicateEvaluation`, Strong Kleene $K_3$ combinators, iterative cycle/depth-guarded strict equality, UTC ISO-8601 comparison, safe `ABSENT` rules, non-short-circuiting traces, fail-closed evaluation).
- Verified 36/36 tests, 99% coverage on `agentops.predicates`, `ruff`/`mypy strict` clean.
- **Milestone M2 complete.** Entered **M3** and assigned **`AOPS-006`** (execution state machine & core protocols).

### `v0.1.0.dev0` (M3 Complete) — 2026-12-25 (`AOPS-006` Accepted)
- Implemented pure `agentops.execution` package (`protocols.py`, `state_machine.py`, `__init__.py`) with exact 14-state `ALLOWED_TRANSITIONS`, `ToolAdapterRegistry`, structural `Clock`/`ToolAdapter`/`EvidenceProvider`/`LedgerStore` protocols, INV-07 budgets, and single-use action-scoped INV-08 approval checks.
- Verified 43/43 tests, **100%** coverage on `agentops.execution` (203/203 stmts), `ruff`/`mypy strict` clean. Logged `KI-017` reminder for M6 compensation approval gating.
- **Milestone M3 complete.** Entered **M4** and assigned **`AOPS-007`** (verification engine & evidence provenance).

### `v0.1.0.dev0` (M4 Complete) — 2026-12-25 (`AOPS-007` Accepted)
- Implemented `agentops.verification` (`EvidenceProviderRegistry`, `VerificationEngine`) enforcing source allowlists, anti-spoofing, cross-execution/entity checks, SHA-256 digest re-verification, per-condition freshness windows, duplicate-ID/value contradiction detection, batch malformed-provider rejection, no-tautology guard, `evidence_coverage`, and fail-closed `INDETERMINATE` verdicts.
- Verified 50/50 tests, 99% coverage on `agentops.verification` (303/305 stmts), `ruff`/`mypy strict` clean. Logged `KI-018` (`AnyOf` literal-tautology edge case for M10).
- **Milestone M4 complete.** Entered **M5** and assigned **`AOPS-008`** (SQLite append-only ledger & secret redaction).

### `v0.1.0.dev0` (M5 — Event Ledger & Redaction) — 2026-12-25 (`AOPS-008` Accepted)
- Implemented `agentops.ledger` (`redaction.py`, `sqlite_store.py`, `__init__.py`) with schema v1 (`STRICT`, WAL, triggers, `synchronous=FULL`, `trusted_schema=OFF`), atomic single-step SHA-256 hash chain, `verify_chain()`, and iterative secret redaction before hashing/persistence.
- Verified 56/56 tests, 97% coverage on `agentops.ledger` (309/320 stmts), `ruff`/`mypy strict` clean, zero stray `.db` files. Logged `KI-019` (`conn.in_transaction` rollback guard). Assigned **`AOPS-009`**.

### `v0.1.0.dev0` (M5 Complete) — 2026-12-25 (`AOPS-009` Accepted)
- Closed `KI-019` (`_safe_rollback`). Migrated SQLite schema `v1 -> v2` adding `STRICT` `idempotency_keys` without losing existing v1 rows or hash chain.
- Implemented `reserve_idempotency_key` and `update_idempotency_outcome`, completing structural `LedgerStore` conformance under `mypy --strict`.
- Verified 63/63 tests (incl. 3 Windows WAL `Barrier(8)` concurrency tests), 96% coverage on `agentops.ledger` (376/393 stmts), `ruff`/`mypy strict` clean, zero stray `.db` files.
- **Milestone M5 complete.** Entered **M6** and assigned **`AOPS-010`** (deterministic bounded recovery policy engine).

### `v0.1.0.dev0` (M6 — Recovery Policy) — 2026-12-25 (`AOPS-010` Accepted)
- Implemented pure `agentops.recovery.policy` (`RecoveryPolicyConfig`, `RecoveryContext`, `RecoveryPolicyEngine`) covering `POL-000`–`POL-005c`, overflow-safe zero-base-aware backoff, deadline clamping, `allow_reverify` ablation flag, and zero `collapse_unknown` flag in production policy.
- Verified 70/70 tests, 99% coverage on `agentops.recovery` (137/139 stmts), `ruff`/`mypy strict` clean. Assigned **`AOPS-011`** (end-to-end deterministic runner, closing `KI-017`).

### `v0.1.0.dev0` (M6 Complete) — 2026-12-25 (`AOPS-011` Accepted)
- Implemented `agentops.recovery.runner` (`ExecutionRunResult`, `ExecutionRunner`) wiring contracts, state machine, allowlisted tools, verification engine, recovery policy, and `LedgerStore` protocol. Closed `KI-017` (`COMPENSATE` approval gate).
- Verified 82/82 tests (incl. 12 real file-backed Windows SQLite E2E scenarios with `verify_chain().valid is True`), 93% coverage across `agentops.recovery` (`runner.py` 90%), `ruff`/`mypy strict` clean, zero stray `.db` files.
- **Milestone M6 complete.** Entered **M7** and assigned **`AOPS-012`** (seeded deterministic failure-scenario simulator).

### `v0.1.0.dev0` (M7 Complete) — 2026-12-25 (`AOPS-012` Accepted)
- Implemented strategy-agnostic `agentops.simulator` (`world.py`, `scenarios.py`, `__init__.py`) with thread-safe `VirtualClock`, `SimulatedWorld`, adapters, evidence provider, `GroundTruthSnapshot`, and 32 versioned scenarios (`SCENARIO_SET_VERSION = "1.0.0"`, 16 `dev` / 16 `held_out`) across all 12 required families.
- Verified 88/88 tests, 98% coverage on `agentops.simulator` (`scenarios.py` 100%), seed-42 reproducible digest (`265b4ab5...`), `ruff`/`mypy strict` clean, zero stray `.db` files.
- **Milestone M7 complete.** Entered **M8** and assigned **`AOPS-013`** (benchmark harness, Baselines A–D, 5 ablations, 9 metrics, JSON/CSV reports).

### `v0.1.0.dev0` (M8 Complete) — 2026-12-25 (`AOPS-013` Accepted)
- Implemented `agentops.benchmark` (`metrics.py`, `strategies.py`, `harness.py`, `__main__.py`, `__init__.py`) and generated reproducible v1 artifacts ([m8_v1_results.json](file:///d:/AgentOps/docs/benchmarks/m8_v1_results.json), [m8_v1_summary.csv](file:///d:/AgentOps/docs/benchmarks/m8_v1_summary.csv)) across 5 seeds (`1..5`), 1,440 trials, `baseline_c_mode="modeled_in_simulator"`, `git_commit="uncommitted_head"`.
- Verified 92/92 tests passed (62.01s), **97%** coverage on `agentops.benchmark` (486/499; `metrics.py` 100%), `ruff`/`mypy strict` clean across 40 files, zero stray `.db` files.
- Empirical summary (identical aggregate ratios on `dev` and `held_out`, 80 trials/strategy/split): `D_AGENTOPS` achieved `FCR=0.0% (0/30)`, `DSER=0.0% (0/65)`, `URR=0.0% (0/80)`, `FFR=0.0% (0/15)`, `RSR=100.0% (10/10)` vs modeled `C` (`FCR=36.4% (20/55)`, `DSER=15.4% (10/65)`, `URR=12.5% (10/80)`), trading `+15.15–19.46 ms` p50 overhead over C, `IR=25.0% (20/80)`, and `VCR=85.7% (30/35)` vs C's `100.0% (35/35)`. `D_NO_REVERIFY` kept `DSER=0%` only via target idempotency while tripling `LOST_ACK` tool calls (`1 -> 3` on `held_out` `seed=1`).
- Logged `KI-020` (`dev`==`held_out` external-validity caveat) and `KI-021` (`strategies.py:183` `# noqa: E402` nit).
- **Milestone M8 complete.** Kept **M9 deferred** (no HTTP API or live external adapter justified yet), entered **M10**, and assigned **`AOPS-014`**.

### `v0.1.0.dev0` (M10 Complete) — 2026-12-25 (`AOPS-014` Accepted)
- Closed `KI-018` via iterative `_contains_constant_only_comparison` in `agentops.verification.engine` (preserving AST/evaluator unit tests and valid non-constant `AnyOf` disjuncts; general semantic SAT tautologies over `FieldRef`s remain an accepted v1 theoretical residual risk).
- Added strict bounded duplicate-key-rejecting `parse_contract_json` to `agentops.contracts.models` (reusing `predicates.py` helpers) and exported it from `agentops.contracts`.
- Closed `KI-021` by moving `EvidenceRecord` to top-level imports in `agentops.benchmark.strategies`.
- Added 14-threat adversarial test suite ([test_security_adversarial.py](file:///d:/AgentOps/tests/test_security_adversarial.py)) mapped 1-to-1 to `T-01`–`T-14`, including deterministic 200-iteration JSON fuzzing and AST unsafe-call/import scan.
- Verified 106/106 tests passed (29.80s), **99%** coverage across `contracts` & `verification` (895/898; `models.py` 100%, `engine.py` 99%), live adversarial probes passed (`depth-10 AllOf(Equals)`, `1e500`, lone surrogate, trailing null byte, whitespace padding), `ruff`/`mypy strict` clean across 41 files, zero stray `.db` files.
- **Milestone M10 complete.** Entered **M11** (Windows CPU/RAM/SQLite-WAL profiling before any optimization) and assigned **`AOPS-015`**.

### `v0.1.0.dev0` (M11 Complete) — 2026-12-26 (`AOPS-015` Accepted)
- Implemented `agentops.benchmark.profiling` (20 measured stages, `nearest_rank` percentiles, `tracemalloc`, Windows RSS via `GetProcessMemoryInfo`, WAL size telemetry, zero `_conn` access, zero new deps) and captured [m11_profile_v1.json](file:///d:/AgentOps/docs/benchmarks/m11_profile_v1.json).
- Verified 109/109 tests passed (`241.11s` host run vs `49.09s` agent run), `profiling.py` **96%** coverage (`428/448`), `ruff`/`mypy strict` clean across 43 files, zero stray `.db` files.
- Empirical breakdown (Windows 11, Python `3.13.1`, SQLite `3.45.3`): pure CPU governance totals `< 0.2 ms` (`contract_parse_json` `0.028 ms`, `predicate_eval_depth_1` `0.006 ms`, `predicate_eval_depth_10` `0.050 ms`, `verification_engine_postcondition` `0.044 ms`, `secret_redaction_nested` `0.061 ms`); `runner_e2e_happy_path_memory` (7 events) takes `2.614 ms` p50; steady-state `runner_e2e_happy_path_open_file_wal` (`WAL + synchronous=FULL`) takes `10.167 ms` p50; fresh-DB `ledger_init_schema_file_wal` adds `9.862 ms` p50 (`24.271 ms` fresh-DB happy path). Raw commit: `WAL+FULL` `0.667 ms` vs measurement-only `WAL+NORMAL` `0.017 ms` vs `:memory:` `0.003 ms`. Memory: `runner_10x_peak=33.975 KiB`, `verify_chain_1000_peak=887.438 KiB`, `peak_rss=37.633 MiB`. `verify_chain()` scales linearly at `0.0115–0.0120 ms/event`.
- Decision: **No production optimization justified**; keep `PRAGMA synchronous = FULL` untouched (preserving power-loss durability). *(Minor telemetry note: external `ckpt_conn` reported `checkpoint_log_frames=0` / `checkpoint_moved_frames=0` while `wal_bytes` truncated `2,204,232 -> 0` and `db_bytes` grew `4,096 -> 98,304`.)*
- **Milestone M11 complete.** Entered **M12** (documentation, quickstart example, wheel build & clean fresh-`.venv` install verification) and assigned **`AOPS-016`**.

### `v0.1.0.dev0` (M12 Complete) — 2026-12-26 (`AOPS-016` Accepted)
- Updated [README.md](file:///d:/AgentOps/README.md) with accurate package map, Windows PowerShell quickstart, M8/M11 empirical summaries with caveats, and full docs index (`01`–`13`).
- Added standalone [quickstart_lost_ack.py](file:///d:/AgentOps/examples/quickstart_lost_ack.py), [13_REPRODUCIBILITY_GUIDE.md](file:///d:/AgentOps/docs/13_REPRODUCIBILITY_GUIDE.md), and [test_packaging_and_example.py](file:///d:/AgentOps/tests/test_packaging_and_example.py).
- Verified `agentops-0.1.0.dev0-py3-none-any.whl` (`92,434 B`, SHA-256 `9c54526c305aa1295f91f2973558a63980f1e5bdd5909000b85261fbd3690b33`, 32 files, `py.typed` + all 8 subpackages included, `tests/`/`docs/`/`examples/`/`.db*` excluded) via offline `--no-index` install into a fresh `.venv` outside `src/` (`quickstart_lost_ack.py` + CLI `--help` passed; temp dirs deleted).
- Verified `ruff`/`format`/`mypy strict` clean across 45 files, `test_packaging_and_example.py` 3/3 passed (`1.30s`; full suite reported 112/112 passed in `214.82s`), zero stray `.db` files.
- Architect review correction in `README.md`: corrected `VCR` `30/35` attribution to `UNSAFE_RETRY` (`gt=ACHIEVED`, evidence outage -> fail-closed `ESCALATED`), not `CONTRADICTORY_EVIDENCE` (`gt=AMBIGUOUS`), and displayed exact `6.25%` / `18.75%` ratios.
- **Milestone M12 complete.** Ready for **M13** (Production Readiness Review & Owner Sign-Off).
