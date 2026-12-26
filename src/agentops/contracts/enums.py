"""Core domain enumerations and semantic constant sets for AgentOps."""

from __future__ import annotations

from enum import StrEnum


class SideEffectClass(StrEnum):
    """Classification of a tool action's external side-effect semantics."""

    READ_ONLY = "READ_ONLY"
    IDEMPOTENT_WRITE = "IDEMPOTENT_WRITE"
    NON_IDEMPOTENT_WRITE = "NON_IDEMPOTENT_WRITE"
    EXTERNAL_IRREVERSIBLE = "EXTERNAL_IRREVERSIBLE"


class RiskLevel(StrEnum):
    """Operational risk tier governing approval and recovery constraints."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class IdempotencyStrategy(StrEnum):
    """Mechanism supporting safe re-execution or recovery of an action."""

    NOT_APPLICABLE = "NOT_APPLICABLE"
    IDEMPOTENCY_KEY = "IDEMPOTENCY_KEY"
    NATURAL_UNIQUE_KEY = "NATURAL_UNIQUE_KEY"
    COMPENSATABLE = "COMPENSATABLE"
    NONE_REQUIRES_APPROVAL = "NONE_REQUIRES_APPROVAL"


class EvidenceSourceType(StrEnum):
    """Provenance category distinguishing independent proof from untrusted claims."""

    INDEPENDENT_SYSTEM_OF_RECORD = "INDEPENDENT_SYSTEM_OF_RECORD"
    AUDIT_LOG = "AUDIT_LOG"
    SECONDARY_REPLICA = "SECONDARY_REPLICA"
    TOOL_SELF_REPORT = "TOOL_SELF_REPORT"
    AGENT_CLAIM = "AGENT_CLAIM"


class TriBool(StrEnum):
    """Strong Kleene three-valued truth outcome for predicate evaluation."""

    TRUE = "TRUE"
    FALSE = "FALSE"
    UNKNOWN = "UNKNOWN"


class VerificationVerdict(StrEnum):
    """Contract-level postcondition verification outcome."""

    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    INDETERMINATE = "INDETERMINATE"


class ExecutionState(StrEnum):
    """Explicit lifecycle states for a guarded tool execution."""

    PENDING = "PENDING"
    PRECHECK = "PRECHECK"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    DISPATCHING = "DISPATCHING"
    VERIFYING = "VERIFYING"
    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    INDETERMINATE = "INDETERMINATE"
    RETRY_SCHEDULED = "RETRY_SCHEDULED"
    WAIT_REVERIFY = "WAIT_REVERIFY"
    COMPENSATING = "COMPENSATING"
    COMPENSATED = "COMPENSATED"
    ESCALATED = "ESCALATED"
    ABORTED = "ABORTED"


class RecoveryActionType(StrEnum):
    """Deterministic recovery action selected by the recovery policy engine."""

    COMPLETE = "COMPLETE"
    FAIL = "FAIL"
    WAIT_AND_REVERIFY = "WAIT_AND_REVERIFY"
    RETRY = "RETRY"
    COMPENSATE = "COMPENSATE"
    REQUEST_APPROVAL = "REQUEST_APPROVAL"
    ESCALATE = "ESCALATE"
    ABORT = "ABORT"


class ConditionKind(StrEnum):
    """Lifecycle phase at which a condition specification is evaluated."""

    PRECONDITION = "PRECONDITION"
    POSTCONDITION = "POSTCONDITION"
    COMPENSATION_POSTCONDITION = "COMPENSATION_POSTCONDITION"


TERMINAL_EXECUTION_STATES: frozenset[ExecutionState] = frozenset(
    {
        ExecutionState.VERIFIED,
        ExecutionState.FAILED,
        ExecutionState.COMPENSATED,
        ExecutionState.ESCALATED,
        ExecutionState.ABORTED,
    }
)

HIGH_RISK_LEVELS: frozenset[RiskLevel] = frozenset(
    {
        RiskLevel.HIGH,
        RiskLevel.CRITICAL,
    }
)

UNTRUSTED_EVIDENCE_SOURCE_TYPES: frozenset[EvidenceSourceType] = frozenset(
    {
        EvidenceSourceType.TOOL_SELF_REPORT,
        EvidenceSourceType.AGENT_CLAIM,
    }
)

__all__ = [
    "HIGH_RISK_LEVELS",
    "TERMINAL_EXECUTION_STATES",
    "UNTRUSTED_EVIDENCE_SOURCE_TYPES",
    "ConditionKind",
    "EvidenceSourceType",
    "ExecutionState",
    "IdempotencyStrategy",
    "RecoveryActionType",
    "RiskLevel",
    "SideEffectClass",
    "TriBool",
    "VerificationVerdict",
]
