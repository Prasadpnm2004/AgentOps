# 02 — Architecture Overview

**Status:** Baseline Approved — Target Design (M0; no code implemented yet) · **Last Updated:** 2026-12-24

## 1. Architectural Style: Modular Monolith (`src/` Layout)

AgentOps v1 is a **deterministic Python modular monolith** packaged under `src/agentops/` (see [ADR-001](05_DECISIONS_ADR.md#adr-001-modular-monolith-in-python-src-layout)). Every component runs in-process with injectable clocks, adapters, evidence providers, and storage—no network daemons required for core development or benchmarks.

### Planned Module Boundaries

```text
src/agentops/
├── __init__.py          # Package version & minimal public metadata (M0: AOPS-001)
├── py.typed             # PEP 561 typing marker (M0: AOPS-001)
├── contracts/           # Typed domain models, enums, predicate AST schema (M1)
├── predicates/          # Pure, bounded, allowlisted 3-valued predicate evaluator (M2)
├── execution/           # Execution state machine, transition guard, protocols (M3)
├── verification/        # Verification engine, provenance, freshness, conflict check (M4)
├── ledger/              # SQLite append-only event ledger & idempotency registry (M5)
├── recovery/            # Deterministic bounded recovery policy engine (M6)
├── simulator/           # Seeded failure-scenario simulator (M7)
├── benchmark/           # Baselines A–D, metrics, runner, JSON/CSV reports (M8)
└── api/                 # Optional FastAPI layer — deferred until justified (M9)
```

### Dependency Direction (Strict One-Way Layering)

```mermaid
flowchart TD
    contracts["contracts (models, enums, AST)"]
    predicates["predicates (pure 3-valued eval)"]
    execution["execution (state machine, protocols)"]
    verification["verification (provenance, freshness, verdict)"]
    ledger["ledger (SQLite append-only + idempotency)"]
    recovery["recovery (policy engine)"]
    simulator["simulator (seeded fault injection)"]
    benchmark["benchmark (Baselines A-D, metrics)"]

    predicates --> contracts
    execution --> contracts
    verification --> contracts
    verification --> predicates
    verification --> execution
    ledger --> contracts
    ledger --> execution
    recovery --> contracts
    recovery --> execution
    recovery --> verification
    simulator --> contracts
    simulator --> execution
    benchmark --> simulator
    benchmark --> verification
    benchmark --> ledger
    benchmark --> recovery
```

*Rule:* Lower layers (`contracts`, `predicates`) must **never** import `sqlite3`, I/O adapters, `recovery`, `simulator`, or `benchmark`. `predicates` is 100% pure (zero I/O, zero wall-clock calls, zero randomness).

## 2. Ten Architectural Invariants

Every invariant must have dedicated automated tests before its corresponding milestone exits.

| ID | Invariant | Enforced In |
| --- | --- | --- |
| **INV-01** | A successful tool response or agent self-report alone **cannot** produce `VERIFIED`. | `verification` (M4) |
| **INV-02** | `VERIFIED` requires **all** required postconditions to evaluate to `TRUE` using only evidence whose `source_id` is in `allowed_sources` (and not flagged `self_report_only`) and satisfies freshness bounds. | `verification` (M4) |
| **INV-03** | Missing, stale, malformed, or out-of-scope evidence **never** silently evaluates to `TRUE` and **never** collapses to `FALSE`; it produces `INDETERMINATE` (at verdict level) / `UNKNOWN` (at predicate level). | `predicates` (M2), `verification` (M4) |
| **INV-04** | `INDETERMINATE` **must not** trigger blind retries of non-read-only actions. Only `WAIT_REVERIFY`, `ESCALATE`, or (when policy + verified idempotency explicitly allow) bounded `IDEMPOTENT_RETRY` is permitted. | `recovery` (M6) |
| **INV-05** | Every action with `side_effect_class != READ_ONLY` must define an explicit `idempotency_strategy`. Actions with `NONE_REQUIRES_APPROVAL` cannot be automatically retried. | `contracts` (M1), `ledger` (M5), `recovery` (M6) |
| **INV-06** | Task inputs cannot execute arbitrary code. Predicates use a JSON-compatible allowlisted AST with explicit limits (depth, node count, payload size, regex forbidden or bounded — exact equality/comparison/set ops only in v1). | `contracts` (M1), `predicates` (M2) |
| **INV-07** | Recovery actions are bounded by explicit policy (`max_attempts`, `max_reverify_attempts`, `max_elapsed_seconds`) and legal state transitions. | `execution` (M3), `recovery` (M6) |
| **INV-08** | Sensitive operations (`risk_level in {HIGH, CRITICAL}` or `requires_human_approval=True`) require an explicit, non-expired `ApprovalRecord` bound to `(execution_id, action_type, target_fingerprint)`. | `execution` (M3), `recovery` (M6) |
| **INV-09** | Execution history is an append-only event ledger preserving sequence, canonical UTC timestamp, correlation/execution ID, transition, evidence snapshot/digest, predicate trace, verdict, policy decision, and actor — with secret redaction. | `ledger` (M5) |
| **INV-10** | Fail-closed verifier: any exception, timeout, schema mismatch, clock error, or limit breach inside predicate evaluation, evidence collection, or verification produces `INDETERMINATE` (never `VERIFIED`). | `predicates` (M2), `verification` (M4) |

## 3. Execution State Machine

Transitions outside the diagram below are **illegal** and must raise `InvalidStateTransitionError`.

```mermaid
stateDiagram-v2
    [*] --> PENDING
    PENDING --> PRECHECK: contract_accepted
    PENDING --> ABORTED: cancelled_or_invalid

    PRECHECK --> AWAITING_APPROVAL: approval_required
    PRECHECK --> DISPATCHING: precheck_passed_no_approval
    PRECHECK --> ABORTED: precheck_failed
    PRECHECK --> ESCALATED: precheck_indeterminate

    AWAITING_APPROVAL --> DISPATCHING: approval_granted
    AWAITING_APPROVAL --> ABORTED: approval_denied_or_expired

    DISPATCHING --> VERIFYING: tool_returned_or_timed_out
    DISPATCHING --> WAIT_REVERIFY: async_ack_wait
    DISPATCHING --> ESCALATED: fatal_dispatch_violation

    VERIFYING --> VERIFIED: all_postconditions_true
    VERIFYING --> FAILED: postcondition_proven_false_no_recovery
    VERIFYING --> INDETERMINATE: unknown_conflict_or_verifier_error
    VERIFYING --> RETRY_SCHEDULED: policy_approved_retry
    VERIFYING --> WAIT_REVERIFY: policy_approved_reverify
    VERIFYING --> COMPENSATING: policy_approved_compensate
    VERIFYING --> ESCALATED: policy_escalate

    INDETERMINATE --> WAIT_REVERIFY: policy_reverify
    INDETERMINATE --> RETRY_SCHEDULED: idempotent_policy_retry
    INDETERMINATE --> AWAITING_APPROVAL: manual_override_requested
    INDETERMINATE --> ESCALATED: budget_exhausted_or_unsafe

    WAIT_REVERIFY --> VERIFYING: reverify_due
    WAIT_REVERIFY --> ESCALATED: reverify_budget_exhausted

    RETRY_SCHEDULED --> AWAITING_APPROVAL: retry_needs_approval
    RETRY_SCHEDULED --> DISPATCHING: retry_dispatched
    RETRY_SCHEDULED --> ESCALATED: retry_budget_exhausted

    COMPENSATING --> COMPENSATED: compensation_postcondition_verified
    COMPENSATING --> ESCALATED: compensation_failed_or_indeterminate

    VERIFIED --> [*]
    FAILED --> [*]
    COMPENSATED --> [*]
    ESCALATED --> [*]
    ABORTED --> [*]
```

**Design highlight:** `WAIT_REVERIFY` transitions back to `VERIFYING` *without* re-entering `DISPATCHING`. This handles lost acknowledgements and eventual consistency without duplicating side effects. `COMPENSATED` requires verifying the compensation's own postcondition—compensations are not blindly trusted either.

*(Note: `ESCALATED` is terminal for the automated run; any human-initiated follow-up creates a linked new attempt or explicit resolution event referencing the original `execution_id`.)*

## 4. Three-Valued Verification Semantics (Strong Kleene Logic $K_3$)

Predicate evaluation produces `TriBool ∈ {TRUE, FALSE, UNKNOWN}`:

- **AND:** `FALSE` if any operand is `FALSE`; `TRUE` if all operands are `TRUE`; otherwise `UNKNOWN`.
- **OR:** `TRUE` if any operand is `TRUE`; `FALSE` if all operands are `FALSE`; otherwise `UNKNOWN`.
- **NOT:** `NOT TRUE = FALSE`, `NOT FALSE = TRUE`, `NOT UNKNOWN = UNKNOWN`.

**Aggregation to Verdict (Contract-level):**
1. If an internal verifier error, timeout, or schema failure occurs → `INDETERMINATE` (`reason_code="VERIFIER_ERROR"`). (INV-10)
2. Each required postcondition is evaluated independently and recorded in `condition_results` (preserving full diagnostics and evidence coverage even if another condition fails).
3. If two permitted, fresh evidence records conflict on the same `(source_scope, entity_id, field)` beyond configured equality/tolerance → that field resolves to `CONFLICT` → dependent predicates yield `UNKNOWN` (`reason_code="CONTRADICTORY_EVIDENCE"`). Never use "last write wins."
4. Overall verdict:
   - All required postconditions `TRUE` → **`VERIFIED`**.
   - Any required postcondition `FALSE` → **`FAILED`** *(still exposes any `UNKNOWN` sibling conditions in `condition_results` and `evidence_coverage`)*.
   - Otherwise (at least one `UNKNOWN`, none `FALSE`) → **`INDETERMINATE`**.

**Vacuous truth guard:** Side-effecting contracts with zero required postconditions are rejected at validation time (cannot verify `all([])`).

## 5. Evidence Provenance & Freshness Model

Trust separation is enforced structurally:
- `ToolAdapter` performs an action and returns a `ToolObservation` (**claim**, never proof).
- `EvidenceProvider` queries an independent system-of-record (simulated store, DB state, API GET, webhook ledger, etc.) and returns typed `EvidenceRecord` entries with:
  - `source_id` and `source_type` (`INDEPENDENT_SYSTEM_OF_RECORD`, `AUDIT_LOG`, `SECONDARY_REPLICA`, `TOOL_SELF_REPORT`, `AGENT_CLAIM`).
  - `observed_at` (UTC) and `fetched_at` (UTC), evaluated against an injected `Clock`.
  - `freshness` check: reject records older than `max_age_seconds` or observed *before* `attempt_started_at` unless the postcondition explicitly sets `allow_pre_existing=True` (prevents stale/replayed evidence from passing a new execution!).
  - `evidence_digest` (SHA-256 of canonical JSON payload) for audit correlation.
- `TOOL_SELF_REPORT` and `AGENT_CLAIM` are **disallowed** from satisfying required postconditions (INV-01).

## 6. Separation of Concerns: Orchestration vs. Verification

AgentOps sits **beside or wrapping** an execution step (tool call or workflow node), *not* replacing Temporal or LangGraph (see [ADR-007](05_DECISIONS_ADR.md#adr-007-positioning-relative-to-temporal-and-langgraph)).

```text
TaskContract --> Precondition Check --> [Approval Gate?] --> ToolAdapter.execute()
                                                                    |
                                                          (claim / timeout / err)
                                                                    v
Ledger (append-only) <-- RecoveryPolicyEngine <-- VerificationEngine <-- EvidenceProvider.observe()
```
