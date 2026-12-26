# 09 — Test Strategy

**Status:** Baseline Approved · **Last Updated:** 2026-12-24

## 1. Test Pyramid & Required Categories

| Layer | Tooling | Purpose | Target Milestone |
| --- | --- | --- | --- |
| **Smoke** | `pytest` | Package imports cleanly, Python `>=3.12`, SQLite `>=3.37` (`STRICT` support). | M0 (`AOPS-001`) |
| **Unit** | `pytest` | Pure validation rules, predicate truth tables ($K_3$), state transitions, recovery rules, metric math. | M1–M8 |
| **Contract / Protocol** | `pytest` | Fake `ToolAdapter`, `EvidenceProvider`, `LedgerStore` conform identically to protocols; strict type rejection (`bool` vs `int`, `NaN`, extra fields). | M1, M3, M5 |
| **Property / Fuzz (optional)** | `hypothesis` *(defer until M2; verify license first)* | Algebraic properties of $K_3$, AST depth/size fuzzing, serialization round-trip invariance, never-crash fail-closed guarantees. | M2, M4, M10 |
| **Concurrency & File-Backed DB** | `pytest` + `threading` + `tmp_path` | Real Windows SQLite WAL file-backed tests: simultaneous idempotency reservations, lock timeouts, clean handle teardown (`PermissionError` check). | M5, M10 |
| **Fault-Injection & Replay** | `pytest` + Simulator | Seed-identical replay across all 12 scenario families; invariant assertions on every run. | M7, M8 |
| **Adversarial / Security** | `pytest` | Deeply nested ASTs, oversized payloads, `__dunder__` path segments, forged/self-report evidence, expired/mismatched approvals, SQL trigger bypass attempts, secret leakage in ledger payloads. | M2, M4, M5, M10 |

## 2. Invariant-to-Test Mapping

Every invariant (INV-01 through INV-10) must have at least one negative test proving the forbidden behavior is **rejected** or **fails closed**, not just a happy-path test.

## 3. Quality Gates (Run on Every Task)

Inside `.venv`:
```powershell
.venv\Scripts\python.exe -m pytest
.venv\Scripts\python.exe -m ruff check src tests
.venv\Scripts\python.exe -m ruff format --check src tests
.venv\Scripts\python.exe -m mypy src tests
```

- **Coverage target:** No arbitrary vanity threshold in M0. Starting M1, aim for `>= 90%` line coverage on pure core modules (`contracts`, `predicates`, `execution`, `verification`, `recovery`) and `>= 85%` on `ledger`, inspecting *branch* coverage on safety-critical gates (verdict aggregation, approval checks, idempotency collision paths).
- **Synthetic data only:** Zero real credentials, PII, live API keys, or external network calls in automated unit/integration tests.
- **No silent skips:** Any skipped test requires an explicit reason string and reviewer approval.
- **Determinism:** Never call `time.sleep()` or `datetime.now()` directly inside core engine tests; use injectable fake clocks and seeded RNGs.
