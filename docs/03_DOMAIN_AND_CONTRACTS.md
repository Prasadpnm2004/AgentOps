# 03 — Domain Model and API Contracts (Target Design)

**Status:** Target Design — **Not Yet Implemented** (Scheduled for M1–M6) · **Last Updated:** 2026-12-24

> [!IMPORTANT]
> Field names and schemas below define the architectural contract before coding starts. Minor ergonomics may be refined during M1–M6 tasks via explicit review, never silently.

## 1. Enumerations (`src/agentops/contracts/enums.py` — M1)

| Enum | Values |
| --- | --- |
| `SideEffectClass` | `READ_ONLY`, `IDEMPOTENT_WRITE`, `NON_IDEMPOTENT_WRITE`, `EXTERNAL_IRREVERSIBLE` |
| `RiskLevel` | `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `IdempotencyStrategy` | `NOT_APPLICABLE` *(only allowed when `READ_ONLY`)*, `IDEMPOTENCY_KEY`, `NATURAL_UNIQUE_KEY`, `COMPENSATABLE`, `NONE_REQUIRES_APPROVAL` |
| `EvidenceSourceType` | `INDEPENDENT_SYSTEM_OF_RECORD`, `AUDIT_LOG`, `SECONDARY_REPLICA`, `TOOL_SELF_REPORT`, `AGENT_CLAIM` |
| `TriBool` | `TRUE`, `FALSE`, `UNKNOWN` |
| `VerificationVerdict` | `VERIFIED`, `FAILED`, `INDETERMINATE` |
| `ExecutionState` | `PENDING`, `PRECHECK`, `AWAITING_APPROVAL`, `DISPATCHING`, `VERIFYING`, `VERIFIED`, `FAILED`, `INDETERMINATE`, `RETRY_SCHEDULED`, `WAIT_REVERIFY`, `COMPENSATING`, `COMPENSATED`, `ESCALATED`, `ABORTED` |
| `RecoveryActionType` | `COMPLETE`, `FAIL`, `WAIT_AND_REVERIFY`, `RETRY`, `COMPENSATE`, `REQUEST_APPROVAL`, `ESCALATE`, `ABORT` |
| `ConditionKind` | `PRECONDITION`, `POSTCONDITION`, `COMPENSATION_POSTCONDITION` |

## 2. Safe Allowlisted Predicate AST (`src/agentops/contracts/predicates.py` — M1)

Strictly JSON-serializable, immutable, discriminated-union nodes (`ConfigDict(frozen=True, extra="forbid", strict=True)`). **No `eval`, no Python syntax, no unbounded regex, no lambdas.**

### Node Types

- **Value / Reference nodes:**
  - `FieldRef(source_id: str, path: tuple[str, ...])` — dot/segment path inside permitted evidence payload; segments restricted to safe identifiers (`^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}$`); no `__dunder__` segments allowed.
  - `LiteralValue(value: StrictScalar | tuple[StrictScalar, ...])` — `str | int | float | bool | None` (reject `NaN`/`Infinity`; reject `bool` coerced as `int`!).
- **Comparison nodes (atomic, return `TriBool`):**
  - `Equals(left, right)` / `NotEquals(left, right)`
  - `Compare(op: Literal["lt","lte","gt","gte"], left, right)` — numbers or ISO-8601 UTC timestamps only; strict type match (no `"10" > 2`, no `bool > int`).
  - `ApproxEquals(left, right, abs_tolerance: float >= 0)` — numeric only; finite floats.
  - `Exists(ref: FieldRef)` — `TRUE` if field present and non-missing, `FALSE` if verified snapshot explicitly omits key, `UNKNOWN` if source unavailable/stale/conflicted.
  - `IsNull(ref: FieldRef)`
  - `InSet(ref: FieldRef, allowed: tuple[StrictScalar, ...])` — bounded set size (e.g., `<= 256`).
  - `Contains(ref: FieldRef, value: StrictScalar)` — list/str membership only; bounded length.
  - `StartsWith(ref: FieldRef, prefix: str)` — bounded string prefix check (avoids ReDoS from arbitrary regex).
- **Logical combinators (Strong Kleene $K_3$):**
  - `AllOf(items: tuple[PredicateExpr, ...])` (non-empty)
  - `AnyOf(items: tuple[PredicateExpr, ...])` (non-empty)
  - `Not(item: PredicateExpr)`

### Static Bounds (DoS Guard, INV-06)
- `MAX_PREDICATE_DEPTH = 10`
- `MAX_PREDICATE_NODES = 100`
- `MAX_PATH_SEGMENTS = 12`
- `MAX_SET_SIZE = 256`
- `MAX_STRING_LENGTH = 4096`
- `MAX_CONTRACT_BYTES = 65536` (64 KiB canonical JSON)

*(Numeric bounds are v1 defaults; configurable downward by policy, never unbounded.)*

## 3. Core Domain Models (M1)

### `TaskContract`
- `schema_version: Literal["1.0"]`
- `contract_id: str` (stable identifier)
- `task_name: str`
- `tool_name: str` (allowlisted capability name)
- `side_effect_class: SideEffectClass`
- `risk_level: RiskLevel`
- `idempotency_strategy: IdempotencyStrategy`
- `requires_human_approval: bool` (forced `True` by validator when `risk_level in {HIGH, CRITICAL}` or `idempotency_strategy == NONE_REQUIRES_APPROVAL` for non-read-only tasks)
- `allowed_evidence_sources: tuple[str, ...]` (non-empty for non-read-only tasks)
- `preconditions: tuple[ConditionSpec, ...]`
- `required_postconditions: tuple[ConditionSpec, ...]` (must be non-empty when `side_effect_class != READ_ONLY`)
- `compensation_tool_name: str | None` (required if `idempotency_strategy == COMPENSATABLE`)
- `compensation_postconditions: tuple[ConditionSpec, ...]` (required non-empty if `idempotency_strategy == COMPENSATABLE`)
- `max_attempts: int` (`>= 1`, default `1`, cap e.g. `<= 10`)
- `max_reverify_attempts: int` (`>= 0`, default `3`, cap e.g. `<= 20`)
- `max_elapsed_seconds: float` (`> 0`, cap configurable)
- `parameters: dict[str, JsonValue]` (validated JSON-only, size-bounded; redacted in logs if field names match sensitive patterns)

### `ConditionSpec`
- `condition_id: str`
- `kind: ConditionKind`
- `description: str` (human-readable audit note — **never parsed or executed**)
- `predicate: PredicateExpr`
- `max_evidence_age_seconds: float` (`>= 0`, default `60.0`)
- `allow_pre_existing_evidence: bool` (default `False`)

### `EvidenceRecord`
- `evidence_id: str`
- `execution_id: str`
- `source_id: str`
- `source_type: EvidenceSourceType`
- `entity_id: str`
- `observed_at: datetime` (timezone-aware UTC required)
- `fetched_at: datetime` (timezone-aware UTC required)
- `payload: dict[str, JsonValue]` (JSON-safe, bounded)
- `payload_digest: str` (SHA-256 hex of canonical JSON)
- `signature_or_attestation: str | None` (reserved for later cryptographic signing; `None` in v1)

### `ApprovalRecord`
- `approval_id: str`
- `execution_id: str`
- `action_type: str`
- `target_fingerprint: str` (SHA-256 of canonical contract/action target + parameters)
- `approver_id: str`
- `decision: Literal["APPROVED", "DENIED"]`
- `granted_at: datetime` (UTC)
- `expires_at: datetime` (UTC, must be `> granted_at`)
- `reason: str`

### `ToolObservation` (NOT Proof!)
- `attempt_id: str`
- `tool_name: str`
- `reported_status: Literal["SUCCESS", "FAILURE", "TIMEOUT", "ERROR", "ASYNC_ACCEPTED"]`
- `raw_summary: dict[str, JsonValue]` (sanitized/bounded)
- `error_code: str | None`
- `started_at: datetime` (UTC)
- `ended_at: datetime` (UTC)
- `is_proof: Literal[False] = False` *(explicit type-level reminder of INV-01)*

### `ConditionEvaluationResult` & `VerificationResult`
- `ConditionEvaluationResult`: `condition_id`, `outcome: TriBool`, `reason_code: str`, `evidence_ids: tuple[str, ...]`, `conflicts: tuple[str, ...]`, `trace: tuple[str, ...]`
- `VerificationResult`: `execution_id`, `attempt_number`, `verdict: VerificationVerdict`, `reason_code: str`, `condition_results: tuple[ConditionEvaluationResult, ...]`, `evidence_coverage: float` (`0.0..1.0`), `evaluated_at: datetime`, `verifier_error: str | None`

### `RecoveryDecision`
- `execution_id: str`
- `action: RecoveryActionType`
- `reason_code: str`
- `policy_rule_id: str`
- `delay_seconds: float` (`>= 0`)
- `requires_approval: bool`
- `next_state: ExecutionState`
- `explanation: str`

## 4. Interfaces / Protocols (M3)

Python `typing.Protocol` definitions (structural subtyping — minimal coupling, easy fakes in tests):

- **`Clock`:** `def now(self) -> datetime` (always timezone-aware UTC).
- **`ToolAdapter`:**
  - `tool_name: str`
  - `def execute(self, request: ToolInvocationRequest) -> ToolObservation`
  - Note: `ToolInvocationRequest` carries `execution_id`, `attempt_id`, `idempotency_key: str | None`, `parameters`.
- **`EvidenceProvider`:**
  - `source_id: str`
  - `source_type: EvidenceSourceType`
  - `def collect(self, query: EvidenceQuery) -> tuple[EvidenceRecord, ...]`
- **`LedgerStore`** (interface in M3/M5, SQLite implementation in M5):
  - `append_event(event: LedgerEvent) -> int` (returns monotonic `seq`)
  - `get_events(execution_id: str) -> tuple[LedgerEvent, ...]`
  - `reserve_idempotency_key(...) -> IdempotencyReservation`
  - `update_idempotency_outcome(...)` *(note: idempotency key table is a controlled operational index, separate from the strictly append-only `events` table — see [04_DATABASE_SCHEMA.md](04_DATABASE_SCHEMA.md))*

## 5. Error Hierarchy (Planned)

Base: `AgentOpsError(Exception)`
- `ContractValidationError` (invalid schema, bounds, invariant violation at input)
- `PredicateLimitError` (depth/node/size cap breached)
- `PredicateEvaluationError` (internal error; verifier maps to `UNKNOWN`/`INDETERMINATE`, INV-10)
- `InvalidStateTransitionError` (illegal state transition attempt)
- `UnauthorizedActionError` (missing/expired/mismatched `ApprovalRecord`, unallowlisted tool)
- `IdempotencyConflictError` (duplicate key with mismatched payload fingerprint)
- `LedgerIntegrityError` (append-only violation, hash chain break, schema version mismatch)
