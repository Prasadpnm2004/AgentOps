# 01 — Requirements and Scope

**Status:** Baseline Approved (M0) · **Last Updated:** 2026-12-24

## 1. Mission & Problem Statement

**Mission:** Build an evidence-based execution verification and safe recovery layer for AI agents and automated workflows.

**Problem:** In real-world non-atomic systems, agent and tool execution signals are unreliable:
1. A tool or agent reports success even though the intended business outcome did not occur (false completion).
2. A timeout or dropped acknowledgement occurs *after* an external side effect has already committed.
3. A blind retry duplicates that side effect (e.g., double charge, duplicate ticket, duplicate message).
4. A workflow reaches a terminal "done" node without satisfying the actual business postcondition.

AgentOps must explicitly distinguish four states:
1. Execution **reported** as successful (unverified claim).
2. Actual outcome **verified as successful** (`VERIFIED`).
3. Actual outcome **verified as failed** (`FAILED`).
4. Actual outcome **cannot currently be determined** (`INDETERMINATE`).

## 2. Core Principles

- A tool response is not proof of a business outcome.
- An LLM's completion statement is not proof.
- A timeout does not prove that an operation failed.
- Retrying is not automatically safe.
- Unknown (`INDETERMINATE`) and failed (`FAILED`) are different states.
- Evidence must be attributable to an observable, permitted source.
- Recovery must respect idempotency, risk, and permissions.
- Every decision must be explainable and auditable.

## 3. Research Hypothesis & Related Work Context

**Primary Hypothesis (Unvalidated):**
Adding independent, evidence-based business-level postcondition verification plus policy-based safe recovery reduces false completion rate and duplicate side-effect rate compared to (A) self-report, (B) retry-only, and (C) durable-execution-without-postcondition-verification baselines, at acceptable latency overhead.

**Knowledge Classification:**
- **Verified facts:** Durable execution frameworks (Temporal, LangGraph) provide workflow checkpointing, replay, activity timeouts, and retry policies (official documentation & MIT-licensed repositories checked 2026-12-24).
- **Research findings (preprints, not yet independently replicated by AgentOps):**
  - *Verified Tool Calls Improve LLM Agent Reliability Under Non-Atomic Failures* (Mansoor, Phadke, Rana; arXiv, Aug 2026) studies postcondition verification, verify-before-retry, and idempotency keys via a simulated wrapper over non-atomic failures.
  - *Idempotency Is Not Recovery: A Fault-Injection Study of Language-Model Agent Tool Actions* (Song Xu; arXiv:2611.23353, Nov 2026) argues target-side idempotency alone suppresses duplicates but does not handle state reconstruction, orphans, or reconciliation; combines ledgers, idempotency, reconciliation, and evidence sealing across 10 fault classes.
  - *Proof of Execution: Runtime Verification for Governed AI Agent Actions* (arXiv:2607.05397, Apr/Jul 2026) formalizes contract, tamper-evident causal event stream, and replay context for governed agent actions.
- **Unvalidated hypothesis:** Whether AgentOps' specific deterministic postcondition contract, three-valued verification semantics, and bounded recovery policy yield measurable incremental gains over durable-execution baselines on our 12 scenario families. We will **not** claim superiority or novelty until benchmark evidence supports it.
- **Engineering judgment:** Starting with a deterministic Python engine before any optional LLM layer ensures reproducibility, auditability, zero API cost, and clear ablation boundaries.

*(Note: Verify exact arXiv IDs/PDFs before citing formally in any paper or publication.)*

## 4. Functional Requirements (v1 — Deterministic Core)

| ID | Requirement | Target Milestone |
| --- | --- | --- |
| FR-01 | Typed, immutable, versioned task contracts with explicit side-effect class, risk level, idempotency strategy, preconditions, and postconditions. | M1 |
| FR-02 | Safe, JSON-serializable, allowlisted predicate AST (no arbitrary code or natural-language execution). | M1, M2 |
| FR-03 | Deterministic three-valued predicate evaluator (`TRUE`, `FALSE`, `UNKNOWN`) with size/depth/node limits and evaluation traces. | M2 |
| FR-04 | Explicit execution state machine rejecting invalid transitions. | M3 |
| FR-05 | Typed `ToolAdapter` and `EvidenceProvider` protocols/interfaces separating action execution from independent outcome observation. | M3 |
| FR-06 | Verification engine enforcing permitted sources, evidence freshness, contradiction detection, and fail-closed `VERIFIED` / `FAILED` / `INDETERMINATE` verdicts. | M4 |
| FR-07 | Persistent SQLite append-only execution event ledger and idempotency key registry with schema versioning and WAL mode. | M5 |
| FR-08 | Deterministic, bounded recovery policy engine mapping `(verdict, state, contract, attempt_budget, approval)` to explicit recovery actions. | M6 |
| FR-09 | Explicit human-approval gate (`ApprovalRecord`) for `HIGH`/`CRITICAL` risk or approval-required actions. | M3, M6 |
| FR-10 | Deterministic seeded failure-scenario simulator covering all 12 required scenario families. | M7 |
| FR-11 | Reproducible benchmark harness comparing Baselines A, B, C, and D with machine-readable outputs and ablation support. | M8 |
| FR-12 | Optional FastAPI wrapper / external reference adapters — only if justified after M8. | M9 |

## 5. Non-Functional Requirements & Hardware Constraints

- **Operating System:** Windows 10/11 (primary dev target); avoid POSIX-only assumptions (`os.fork`, `fcntl`, `/` hardcoded paths).
- **Hardware:** 16 GB RAM, CPU-only, no dedicated GPU *(developer-stated constraints)*.
- **Cost:** Free-resource-first ($0 mandatory spend). No mandatory paid LLM APIs, cloud DBs, or SaaS tools.
- **Dependencies:** Standard library first; minimal justified open-source packages with verified licenses in [11_DEPENDENCY_REGISTER.md](11_DEPENDENCY_REGISTER.md).
- **Runtime:** `requires-python = ">=3.12"`; recommended local `.venv`: Python 3.13.1 (see ADR-002).
- **Determinism:** Clock and RNG must be injectable (`Clock` protocol, seeded `random.Random`) so tests and benchmarks are reproducible.
- **Security:** Fail-closed verifier; allowlisted predicates only; no secrets in code/logs/fixtures; synthetic test data by default.
- **Local Dev Loop:** No Docker, Redis, Kafka, Kubernetes, vector DB, or microservice prerequisite for core dev and tests.
- **Developer Accessibility:** Readable modular Python, clear docstrings, explicit error types, strong typing, beginner-to-intermediate-friendly explanations.

## 6. Explicit Fixed Boundaries & Out-of-Scope (Non-Goals)

**Forbidden in v1:**
- Collapsing `INDETERMINATE` into `FAILED` (or `VERIFIED`).
- Interpreting arbitrary natural-language instructions as executable predicates.
- Evaluating arbitrary Python expressions (`eval`, `exec`, dynamic imports, restricted AST execution of Python syntax) from task input.
- Allowing an LLM to authorize actions, override policy, or manufacture evidence.
- Introducing GPU requirements, large local models, paid APIs, Docker-only dev workflows, or premature distributed infrastructure.

**Explicit Non-Goals:**
- General-purpose workflow orchestration framework.
- Generic agent builder or prompt framework.
- Generic observability / tracing dashboard.
- Prompt-injection firewall.
- Replacement for Temporal or LangGraph.
- Blind retry library.

An optional LLM-assisted layer (e.g., drafting candidate contracts for *human approval*) may only be proposed **after** the deterministic baseline is complete and benchmarked (see ADR-008).
