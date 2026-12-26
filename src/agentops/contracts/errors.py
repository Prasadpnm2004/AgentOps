"""Domain, validation, verification, and ledger exception hierarchy for AgentOps."""

from __future__ import annotations


class AgentOpsError(Exception):
    """Base exception for all AgentOps domain, verification, and ledger failures."""

    def __init__(self, message: str, *, code: str | None = None) -> None:
        """Initialize the error with a human-readable message and optional error code."""
        super().__init__(message)
        self.message: str = message
        self.code: str | None = code


class ContractValidationError(AgentOpsError):
    """Raised when a contract, schema, or domain invariant fails validation."""


class PredicateLimitError(AgentOpsError):
    """Raised when a predicate AST breaches static depth, node, or size bounds."""


class PredicateEvaluationError(AgentOpsError):
    """Raised on internal errors during predicate evaluation (fails closed)."""


class InvalidStateTransitionError(AgentOpsError):
    """Raised when an execution attempts a disallowed state transition."""


class UnauthorizedActionError(AgentOpsError):
    """Raised when an action lacks a valid, unexpired, matching approval or allowlist."""


class IdempotencyConflictError(AgentOpsError):
    """Raised when an idempotency key collides with a mismatched payload fingerprint."""


class LedgerIntegrityError(AgentOpsError):
    """Raised when ledger append-only invariants, hash chain, or schema fail checks."""


__all__ = [
    "AgentOpsError",
    "ContractValidationError",
    "IdempotencyConflictError",
    "InvalidStateTransitionError",
    "LedgerIntegrityError",
    "PredicateEvaluationError",
    "PredicateLimitError",
    "UnauthorizedActionError",
]
