# 05 — Architecture Decision Records (ADRs)

**Status:** Living Log · **Last Updated:** 2026-12-24

Every major architectural decision records: Context, Options Considered, Decision, Rationale, Trade-offs, Consequences, and Evidence/Assumptions.

---

## ADR-001: Modular Monolith in Python (`src/` Layout)

- **Status:** Accepted (2026-12-24)
- **Context:** Greenfield Windows, 16 GB RAM, CPU-only, beginner-to-intermediate developer. First version is a deterministic verification engine + simulator + benchmark harness.
- **Options Considered:**
  1. Modular monolith with `src/agentops/` package layout and clear subpackage boundaries.
  2. Flat single-directory scripts.
  3. Microservices (API service + verifier worker + ledger DB service via Docker).
- **Decision:** Option 1 — modular monolith with `src/` layout.
- **Rationale:** `src/` prevents accidental imports from the repo root during tests, enforces testing the installed package, and keeps boundaries crisp without distributed operational overhead.
- **Trade-offs:** Slightly more initial boilerplate (`pyproject.toml`, editable install) than flat scripts.
- **Consequences:** Single Python process for dev/test/benchmarks; clean future extraction seam if HTTP/service separation is ever justified in M9+.
- **Evidence/Assumptions:** Python Packaging User Guide recommends `src/` layout for libraries/packages tested via `pytest`.

---

## ADR-002: Python Runtime Baseline

- **Status:** Accepted (2026-12-24)
- **Context:** Local machine inspection discovered:
  - `C:\Python314\python.exe` — Python **3.14.0** (SQLite `3.50.4`), globally polluted with unrelated packages (`pydantic 2.13.4`, `opentelemetry-*`, etc.).
  - `C:\Python313\python.exe` — Python **3.13.1** (SQLite `3.45.3`).
  - `C:\Program Files\Python312\python.exe` — broken `py` launcher entry (missing executable).
  - `uv` is not installed; `pip` is available.
- **Options Considered:**
  1. Target `requires-python = ">=3.12"`, create project-local `.venv` using **Python 3.13.1**.
  2. Target `requires-python = ">=3.14"`, create `.venv` using Python 3.14.0.
  3. Use global Python 3.14 directly without a `.venv` (or Anaconda).
- **Decision:** Option 1 — `requires-python = ">=3.12"`, local `.venv` pinned to **Python 3.13.1** (with future CI/manual compatibility checks on 3.14).
- **Rationale:**
  - Python 3.13.1 has mature Windows pre-compiled wheels across the entire ecosystem—including Rust-extension packages we may evaluate in M8 baselines (e.g., `temporalio`, where 3.14 still has upstream wheel/subinterpreter/import-lock edge cases reported).
  - SQLite `3.45.3` supports `STRICT` tables (3.37+) and JSON1.
  - Project-local `.venv` isolates dependencies from the polluted global 3.14 site-packages and avoids Anaconda's heavy footprint.
- **Trade-offs:** Installing dev packages into a fresh 3.13 `.venv` requires one-time wheel download (free, fast via PyPI). Python 3.14.0 features (e.g., PEP 750 t-strings) cannot be used since we support `>=3.12`.
- **Consequences:** All scripts/docs use `.venv\Scripts\python.exe`. Do NOT invoke the broken `py -3.12` launcher.
- **Evidence/Assumptions:** Direct local inspection (`task-8`, 2026-12-24) + web check of `temporalio` Python 3.14 wheel/issue status (2026-12-24).

---

## ADR-003: Domain Validation Layer — Pydantic v2 (Introduced in M1)

- **Status:** Accepted — Deferred Installation Until M1 (2026-12-24)
- **Context:** Task contracts, predicate ASTs, evidence records, and approval records are security-critical boundaries that must reject malformed/oversized/extra fields and serialize canonically to JSON.
- **Options Considered:**
  1. **Pydantic v2** (`>=2.12,<3`, MIT License; latest observed on PyPI: v2.14.4 as of Nov 2026; local 3.14 has v2.13.4).
  2. Standard-library `dataclasses` + hand-written validation and JSON serialization.
  3. `attrs` + `cattrs`.
- **Decision:** Option 1 — Pydantic v2 (`frozen=True`, `extra="forbid"`, `strict=True` on critical types, discriminated unions for AST nodes), added in **M1 (`AOPS-002`)**, **not** in M0 (`AOPS-001`).
- **Rationale:** Built-in Rust-backed validation (`pydantic-core`), JSON Schema generation, discriminated unions for safe predicate ASTs, strict mode preventing coercion bugs (`"1"` vs `1`, `True` vs `1`), MIT license, native Windows wheels for Python 3.12–3.14, and strong career value for the developer.
- **Trade-offs:** Adds one compiled runtime dependency (`pydantic` + `pydantic-core` + `annotated-types`/`typing-extensions`). Note: legacy Pydantic V1 compatibility namespace does not support Python 3.14; strictly use V2 APIs only.
- **Consequences:** Zero runtime dependencies during M0 scaffold (`AOPS-001`). Verify exact installed wheel metadata and licenses in `11_DEPENDENCY_REGISTER.md` during M1.
- **Evidence/Assumptions:** PyPI/docs search (2026-12-24): MIT license, Python 3.12–3.14 support in v2.12+.

---

## ADR-004: Safe Allowlisted Predicate AST

- **Status:** Accepted (2026-12-24)
- **Context:** Task contracts must express business postconditions safely without risking arbitrary code execution, ReDoS, or ambiguous natural-language evaluation.
- **Options Considered:**
  1. Custom JSON-serializable discriminated-union AST with pure 3-valued (`TriBool`) evaluator and strict depth/node/size bounds.
  2. Restricted Python expression evaluator using `ast.parse` + node allowlist.
  3. External policy engine/DSL (OPA/Rego, CEL-python, jsonlogic).
- **Decision:** Option 1 — small, typed, JSON-serializable allowlisted AST evaluated by a pure Python tree-walker using strong Kleene 3-valued logic ($K_3$).
- **Rationale:**
  - Restricted Python `ast.parse` is historically fragile (attribute traversal gadgets, dunder escapes, format-string abuse).
  - External engines (OPA binary, CEL ports) add external runtime/maintenance/Windows friction or lack native 3-valued (`UNKNOWN` + conflict) semantics tailored to evidence freshness and provenance.
  - A ~12-node typed AST is tiny, auditable, fully deterministic, produces step-by-step evaluation traces, and is easy for a beginner-to-intermediate developer to understand and fuzz-test.
- **Trade-offs:** Less expressive than general-purpose languages or Rego (no loops, UDFs, or regex in v1).
- **Consequences:** Postcondition authors express checks declaratively over structured evidence fields. If a domain ever needs richer expressiveness, propose a versioned AST addition via ADR (never `eval`).
- **Evidence/Assumptions:** Engineering judgment aligned with Section 3 & INV-06.

---

## ADR-005: Persistence — Local SQLite (`sqlite3` Stdlib, WAL, `STRICT`, Triggers)

- **Status:** Accepted (2026-12-24)
- **Context:** Need an append-only execution ledger and atomic idempotency key registry on Windows with 16 GB RAM and zero hosted DB / Docker prerequisites.
- **Options Considered:**
  1. Python stdlib `sqlite3` with WAL mode, `synchronous=FULL`, `STRICT` tables, `BEFORE UPDATE`/`DELETE` abort triggers, and SHA-256 event hash chain.
  2. Append-only JSONL flat files.
  3. PostgreSQL / Redis (Docker or hosted).
- **Decision:** Option 1 — local SQLite (`sqlite3`).
- **Rationale:** ACID transactions, atomic unique-constraint idempotency reservations (`BEGIN IMMEDIATE`), indexed lookups by `execution_id`, zero external server, zero extra license/cost, and built into Python. JSONL lacks atomic concurrent idempotency reservations and efficient indexed queries; Postgres/Redis violate free/local simplicity constraints for v1.
- **Trade-offs:** Single-writer concurrency (fine for single-host v1); Windows file locking requires strict connection closing and local-disk-only DB paths (never OneDrive/SMB); triggers provide tamper-evidence/guardrails, not OS-proof immutability.
- **Consequences:** Schema lives behind a `LedgerStore` protocol so a PostgreSQL adapter could theoretically be added in a future phase if multi-host deployment is ever justified.
- **Evidence/Assumptions:** SQLite docs & local runtime verification (`3.45.3` on Python 3.13.1, `3.50.4` on Python 3.14.0).

---

## ADR-006: Packaging & Quality Tooling Stack

- **Status:** Accepted (2026-12-24)
- **Context:** Need reproducible local packaging, linting, formatting, type checking, and testing on Windows with zero paid services.
- **Options Considered:**
  1. `hatchling` build backend (MIT) + `pytest`, `pytest-cov`, `ruff`, `mypy` (all MIT) installed in `.venv`. Defer `hypothesis` until M2/M4 property testing, `fastapi` until M9, `opentelemetry` until justified.
  2. `setuptools` (MIT) + `unittest` + `flake8` + `black`.
  3. `uv` workspace + `pyright`.
- **Decision:** Option 1 — `hatchling` + `pytest` + `pytest-cov` + `ruff` + `mypy`. (Defer `uv` since it is not currently installed on the machine; users may optionally adopt `uv` later without changing `pyproject.toml`.)
- **Rationale:** `ruff` replaces flake8+isort+black in one fast binary; `pytest` is the Python standard; `mypy` validates static types strictly; `hatchling` is minimal, modern, PEP 517-compliant, and MIT-licensed.
- **Trade-offs:** Slightly slower dev setup than pre-cached `uv`, and requires checking `hatchling` + dev tools are installed inside `.venv`.
- **Consequences:** Every task runs `pytest`, `ruff check`, `ruff format --check`, and `mypy src tests`. Re-verify `hypothesis` MPL-2.0 license directly from wheel metadata before adding it in M2+.
- **Evidence/Assumptions:** PyPI search (2026-12-24) confirming MIT licenses for `hatchling`, `pytest`, `pytest-cov`, `ruff`, `mypy`. Exact versions installed in `.venv` will be recorded by `AOPS-001`.

---

## ADR-007: Positioning Relative to Temporal and LangGraph

- **Status:** Accepted (2026-12-24)
- **Context:** Temporal (`temporalio/sdk-python`, MIT) and LangGraph (`langchain-ai/langgraph`, MIT core/checkpointers; some commercial Platform features differ) already provide durable execution, checkpointing, replay, activity timeouts, and retries.
- **Options Considered:**
  1. Build AgentOps as an **independent business-outcome verification & safe recovery layer** evaluated *against* durable-execution baselines (including simulated durable execution in M8, and optional real Temporal/LangGraph adapter later if justified).
  2. Reimplement a workflow engine / DAG checkpointer from scratch.
  3. Build AgentOps exclusively as a `temporalio-langgraph` plugin.
- **Decision:** Option 1 — runtime-agnostic verification layer.
- **Rationale:** Reimplementing durable execution adds complexity without testing the core hypothesis. Tying v1 exclusively to Temporal/LangGraph would violate lightweight Windows-first scope and prevent clean ablation comparisons. Keeping AgentOps runtime-agnostic lets us measure the *incremental* value of independent postcondition verification over durable execution cleanly.
- **Trade-offs:** Baseline C in the M8 simulator will initially be a *faithful modeled durable-execution baseline* (checkpointing + retry + idempotency key without independent postcondition verification) unless real LangGraph/Temporal integration is later added; we must label modeled vs. live baselines transparently!
- **Consequences:** Do not build DAG scheduling, cron, or distributed worker queues inside AgentOps.
- **Evidence/Assumptions:** Official Temporal & LangGraph GitHub repos/docs checked 2026-12-24.

---

## ADR-008: Strictly Deterministic v1; LLM Layer Deferred

- **Status:** Accepted (2026-12-24)
- **Context:** Optional LLM-assisted features (e.g., drafting candidate contracts) are tempting, but violate determinism, cost ($0), hardware (no GPU), and trust-boundary goals if introduced early.
- **Options Considered:**
  1. Strictly deterministic v1; defer optional LLM-assisted proposal/explanation tooling until *after* M8 benchmarks pass.
  2. Integrate a paid LLM API or small local LLM in v1.
- **Decision:** Option 1.
- **Rationale:** Scientific rigor requires isolating deterministic verification/recovery gains from stochastic LLM variance. Also respects INV-01, INV-06, and free-resource constraints.
- **Trade-offs:** Users author typed contracts manually (via Python/JSON) in v1.
- **Consequences:** Even in any future v2+, an LLM may **never** authorize actions, override policy, or manufacture evidence.
- **Evidence/Assumptions:** Project boundaries (Section 3) and hardware constraints (Section 4).
