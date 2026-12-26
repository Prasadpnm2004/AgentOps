"""Explicit guarded execution state machine and human approval verification."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from types import MappingProxyType

from agentops.contracts import (
    SAFE_ID_RE,
    TERMINAL_EXECUTION_STATES,
    ApprovalRecord,
    ContractValidationError,
    ExecutionState,
    InvalidStateTransitionError,
    TaskContract,
    UnauthorizedActionError,
    compute_target_fingerprint,
)

ALLOWED_TRANSITIONS: Mapping[ExecutionState, frozenset[ExecutionState]] = MappingProxyType(
    {
        ExecutionState.PENDING: frozenset({ExecutionState.PRECHECK, ExecutionState.ABORTED}),
        ExecutionState.PRECHECK: frozenset(
            {
                ExecutionState.AWAITING_APPROVAL,
                ExecutionState.DISPATCHING,
                ExecutionState.ABORTED,
                ExecutionState.ESCALATED,
            }
        ),
        ExecutionState.AWAITING_APPROVAL: frozenset(
            {ExecutionState.DISPATCHING, ExecutionState.ABORTED}
        ),
        ExecutionState.DISPATCHING: frozenset(
            {
                ExecutionState.VERIFYING,
                ExecutionState.WAIT_REVERIFY,
                ExecutionState.ESCALATED,
            }
        ),
        ExecutionState.VERIFYING: frozenset(
            {
                ExecutionState.VERIFIED,
                ExecutionState.FAILED,
                ExecutionState.INDETERMINATE,
                ExecutionState.RETRY_SCHEDULED,
                ExecutionState.WAIT_REVERIFY,
                ExecutionState.COMPENSATING,
                ExecutionState.ESCALATED,
            }
        ),
        ExecutionState.INDETERMINATE: frozenset(
            {
                ExecutionState.WAIT_REVERIFY,
                ExecutionState.RETRY_SCHEDULED,
                ExecutionState.AWAITING_APPROVAL,
                ExecutionState.ESCALATED,
            }
        ),
        ExecutionState.WAIT_REVERIFY: frozenset(
            {ExecutionState.VERIFYING, ExecutionState.ESCALATED}
        ),
        ExecutionState.RETRY_SCHEDULED: frozenset(
            {
                ExecutionState.AWAITING_APPROVAL,
                ExecutionState.DISPATCHING,
                ExecutionState.ESCALATED,
            }
        ),
        ExecutionState.COMPENSATING: frozenset(
            {ExecutionState.COMPENSATED, ExecutionState.ESCALATED}
        ),
        ExecutionState.VERIFIED: frozenset(),
        ExecutionState.FAILED: frozenset(),
        ExecutionState.COMPENSATED: frozenset(),
        ExecutionState.ESCALATED: frozenset(),
        ExecutionState.ABORTED: frozenset(),
    }
)

_DEADLINE_GATED_STATES: frozenset[ExecutionState] = frozenset(
    {
        ExecutionState.DISPATCHING,
        ExecutionState.WAIT_REVERIFY,
        ExecutionState.RETRY_SCHEDULED,
    }
)


def _is_utc_datetime(value: object) -> bool:
    """Return True if value is a timezone-aware UTC datetime."""
    return (
        isinstance(value, datetime)
        and value.tzinfo is not None
        and value.utcoffset() == timedelta(0)
    )


def _is_valid_execution_id(execution_id: object) -> bool:
    """Validate an execution identifier against SAFE_ID_RE without dunders/traversal."""
    return (
        isinstance(execution_id, str)
        and not execution_id.startswith("__")
        and ".." not in execution_id
        and SAFE_ID_RE.match(execution_id) is not None
    )


@dataclass(frozen=True, slots=True)
class StateTransitionRecord:
    """Immutable audit record of a completed execution state transition."""

    seq: int
    execution_id: str
    from_state: ExecutionState
    to_state: ExecutionState
    event: str
    actor: str
    occurred_at: datetime
    reason: str


def validate_approval_record(
    approval: ApprovalRecord | None,
    *,
    execution_id: str,
    action_type: str,
    target_fingerprint: str,
    now: datetime,
) -> ApprovalRecord:
    """Verify an ApprovalRecord matches execution, action, target, and UTC validity window."""
    if not _is_utc_datetime(now):
        raise UnauthorizedActionError(
            "Approval check requires a timezone-aware UTC timestamp",
            code="APPROVAL_INVALID_CLOCK",
        )
    if approval is None:
        raise UnauthorizedActionError(
            "Human approval record is missing for guarded action",
            code="APPROVAL_MISSING",
        )
    if approval.execution_id != execution_id:
        raise UnauthorizedActionError(
            f"Approval execution_id {approval.execution_id!r} != {execution_id!r}",
            code="APPROVAL_EXECUTION_MISMATCH",
        )
    if approval.decision != "APPROVED":
        raise UnauthorizedActionError(
            f"Approval decision is {approval.decision!r}, expected 'APPROVED'",
            code="APPROVAL_DENIED",
        )
    if approval.action_type != action_type:
        raise UnauthorizedActionError(
            f"Approval action_type {approval.action_type!r} != {action_type!r}",
            code="APPROVAL_ACTION_MISMATCH",
        )
    if approval.target_fingerprint != target_fingerprint:
        raise UnauthorizedActionError(
            "Approval target_fingerprint does not match contract tool and parameters",
            code="APPROVAL_FINGERPRINT_MISMATCH",
        )
    if now < approval.granted_at:
        raise UnauthorizedActionError(
            "Approval is not yet valid at the current UTC timestamp",
            code="APPROVAL_NOT_YET_VALID",
        )
    if now >= approval.expires_at:
        raise UnauthorizedActionError(
            "Approval record has expired",
            code="APPROVAL_EXPIRED",
        )
    return approval


class ExecutionStateMachine:
    """Explicit finite state machine enforcing INV-07 budgets and INV-08 approval binding."""

    def __init__(
        self,
        *,
        execution_id: str,
        contract: TaskContract,
        started_at: datetime,
    ) -> None:
        """Initialize a new execution state machine in PENDING."""
        if not _is_valid_execution_id(execution_id):
            raise ContractValidationError(
                f"Unsafe or invalid execution_id: {execution_id!r}",
                code="INVALID_EXECUTION_ID",
            )
        if not _is_utc_datetime(started_at):
            raise ContractValidationError(
                "started_at must be a timezone-aware UTC datetime",
                code="NON_UTC_TIMESTAMP",
            )

        self._execution_id: str = execution_id
        self._contract: TaskContract = contract
        self._started_at: datetime = started_at
        self._state: ExecutionState = ExecutionState.PENDING
        self._attempt_count: int = 0
        self._reverify_count: int = 0
        self._history: list[StateTransitionRecord] = []
        self._consumed_approval_ids: set[str] = set()

    @property
    def execution_id(self) -> str:
        """Return the stable execution identifier."""
        return self._execution_id

    @property
    def contract(self) -> TaskContract:
        """Return the validated TaskContract governing this execution."""
        return self._contract

    @property
    def state(self) -> ExecutionState:
        """Return the current ExecutionState."""
        return self._state

    @property
    def attempt_count(self) -> int:
        """Return the number of tool dispatches entered so far."""
        return self._attempt_count

    @property
    def reverify_count(self) -> int:
        """Return the number of re-verification waits entered so far."""
        return self._reverify_count

    @property
    def started_at(self) -> datetime:
        """Return the UTC start timestamp of this execution."""
        return self._started_at

    @property
    def history(self) -> tuple[StateTransitionRecord, ...]:
        """Return an immutable snapshot of transition history."""
        return tuple(self._history)

    @property
    def is_terminal(self) -> bool:
        """Return True when the state machine is in a terminal execution state."""
        return self._state in TERMINAL_EXECUTION_STATES

    def can_transition(self, to_state: ExecutionState) -> bool:
        """Return True if to_state is structurally reachable from the current state."""
        return to_state in ALLOWED_TRANSITIONS[self._state]

    def transition_to(
        self,
        to_state: ExecutionState,
        *,
        event: str,
        actor: str,
        occurred_at: datetime,
        reason: str,
        approval: ApprovalRecord | None = None,
    ) -> StateTransitionRecord:
        """Validate all state, clock, budget, and approval rules, then transition atomically."""
        for label, text in (("event", event), ("actor", actor), ("reason", reason)):
            if not isinstance(text, str) or not text.strip():
                raise InvalidStateTransitionError(
                    f"Transition {label} must be a non-empty string",
                    code="INVALID_TRANSITION_METADATA",
                )

        if not _is_utc_datetime(occurred_at):
            raise InvalidStateTransitionError(
                "occurred_at must be a timezone-aware UTC datetime",
                code="NON_UTC_TIMESTAMP",
            )

        if to_state not in ALLOWED_TRANSITIONS[self._state]:
            raise InvalidStateTransitionError(
                f"Illegal state transition: {self._state} -> {to_state}",
                code="ILLEGAL_STATE_TRANSITION",
            )

        if occurred_at < self._started_at or (
            self._history and occurred_at < self._history[-1].occurred_at
        ):
            raise InvalidStateTransitionError(
                "Transition timestamp cannot move backward relative to execution timeline",
                code="BACKWARD_CLOCK",
            )

        if to_state in _DEADLINE_GATED_STATES:
            elapsed = (occurred_at - self._started_at).total_seconds()
            if elapsed > self._contract.max_elapsed_seconds:
                raise InvalidStateTransitionError(
                    f"Elapsed time {elapsed:.3f}s exceeds max_elapsed_seconds "
                    f"({self._contract.max_elapsed_seconds})",
                    code="ELAPSED_TIME_EXCEEDED",
                )

        if (
            to_state == ExecutionState.DISPATCHING
            and self._attempt_count >= self._contract.max_attempts
        ):
            raise InvalidStateTransitionError(
                f"Attempt budget exhausted ({self._attempt_count}/{self._contract.max_attempts})",
                code="ATTEMPT_BUDGET_EXCEEDED",
            )

        if (
            to_state == ExecutionState.WAIT_REVERIFY
            and self._reverify_count >= self._contract.max_reverify_attempts
        ):
            raise InvalidStateTransitionError(
                f"Reverify budget exhausted "
                f"({self._reverify_count}/{self._contract.max_reverify_attempts})",
                code="REVERIFY_BUDGET_EXCEEDED",
            )

        consumed_approval_id: str | None = None
        if to_state == ExecutionState.DISPATCHING and self._contract.requires_human_approval:
            action_type = "RETRY" if self._attempt_count > 0 else "DISPATCH"
            target_fingerprint = compute_target_fingerprint(
                self._contract.tool_name,
                self._contract.parameters,
            )
            validated_approval = validate_approval_record(
                approval,
                execution_id=self._execution_id,
                action_type=action_type,
                target_fingerprint=target_fingerprint,
                now=occurred_at,
            )
            if validated_approval.approval_id in self._consumed_approval_ids:
                raise UnauthorizedActionError(
                    f"Approval {validated_approval.approval_id!r} was already consumed",
                    code="APPROVAL_ALREADY_CONSUMED",
                )
            consumed_approval_id = validated_approval.approval_id

        # All checks passed: commit state, counters, consumed approval, and history atomically.
        from_state = self._state
        record = StateTransitionRecord(
            seq=len(self._history) + 1,
            execution_id=self._execution_id,
            from_state=from_state,
            to_state=to_state,
            event=event,
            actor=actor,
            occurred_at=occurred_at,
            reason=reason,
        )
        self._state = to_state
        if to_state == ExecutionState.DISPATCHING:
            self._attempt_count += 1
            if consumed_approval_id is not None:
                self._consumed_approval_ids.add(consumed_approval_id)
        elif to_state == ExecutionState.WAIT_REVERIFY:
            self._reverify_count += 1
        self._history.append(record)
        return record


__all__ = [
    "ALLOWED_TRANSITIONS",
    "ExecutionStateMachine",
    "StateTransitionRecord",
    "validate_approval_record",
]
