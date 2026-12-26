"""Unit, matrix, and security tests for execution state machine and protocols."""

from __future__ import annotations

import ast
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal

import pytest

from agentops import execution
from agentops.contracts import (
    TERMINAL_EXECUTION_STATES,
    ApprovalRecord,
    ConditionKind,
    ConditionSpec,
    ContractValidationError,
    Equals,
    EvidenceRecord,
    EvidenceSourceType,
    ExecutionState,
    FieldRef,
    IdempotencyStrategy,
    InvalidStateTransitionError,
    LiteralValue,
    RiskLevel,
    SideEffectClass,
    TaskContract,
    ToolObservation,
    UnauthorizedActionError,
    compute_sha256_hex,
    compute_target_fingerprint,
)
from agentops.execution import (
    ALLOWED_TRANSITIONS,
    Clock,
    EvidenceProvider,
    EvidenceQuery,
    ExecutionStateMachine,
    IdempotencyReservation,
    LedgerEvent,
    LedgerStore,
    StateTransitionRecord,
    ToolAdapter,
    ToolAdapterRegistry,
    ToolInvocationRequest,
    protocols,
    state_machine,
    validate_approval_record,
)

_T0 = datetime(2026, 12, 24, 12, 0, 0, tzinfo=UTC)


def _ts(offset_seconds: int) -> datetime:
    return _T0 + timedelta(seconds=offset_seconds)


def _assert_state(sm: ExecutionStateMachine, expected: ExecutionState) -> None:
    assert sm.state == expected


def _make_contract(
    *,
    risk_level: RiskLevel = RiskLevel.LOW,
    requires_human_approval: bool = False,
    max_attempts: int = 3,
    max_reverify_attempts: int = 3,
    max_elapsed_seconds: float = 300.0,
    idempotency_strategy: IdempotencyStrategy = IdempotencyStrategy.IDEMPOTENCY_KEY,
) -> TaskContract:
    post = ConditionSpec(
        condition_id="post_1",
        kind=ConditionKind.POSTCONDITION,
        description="Status settled",
        predicate=Equals(
            left=FieldRef(source_id="ledger", path=("status",)),
            right=LiteralValue(value="SETTLED"),
        ),
    )
    comp = ConditionSpec(
        condition_id="comp_1",
        kind=ConditionKind.COMPENSATION_POSTCONDITION,
        description="Refund settled",
        predicate=Equals(
            left=FieldRef(source_id="ledger", path=("refunded",)),
            right=LiteralValue(value=True),
        ),
    )
    is_comp = idempotency_strategy == IdempotencyStrategy.COMPENSATABLE
    return TaskContract(
        contract_id="ctr_1",
        task_name="Charge invoice",
        tool_name="billing.charge",
        side_effect_class=SideEffectClass.IDEMPOTENT_WRITE,
        risk_level=risk_level,
        idempotency_strategy=idempotency_strategy,
        requires_human_approval=requires_human_approval,
        allowed_evidence_sources=("ledger",),
        required_postconditions=(post,),
        compensation_tool_name="billing.refund" if is_comp else None,
        compensation_postconditions=(comp,) if is_comp else (),
        max_attempts=max_attempts,
        max_reverify_attempts=max_reverify_attempts,
        max_elapsed_seconds=max_elapsed_seconds,
        parameters={"invoice_id": "inv_100"},
    )


def _make_approval(
    contract: TaskContract,
    *,
    approval_id: str = "apr_1",
    execution_id: str = "exec_1",
    action_type: str = "DISPATCH",
    decision: Literal["APPROVED", "DENIED"] = "APPROVED",
    granted_at: datetime = _T0,
    expires_at: datetime | None = None,
    fingerprint: str | None = None,
) -> ApprovalRecord:
    fp = (
        fingerprint
        if fingerprint is not None
        else compute_target_fingerprint(contract.tool_name, contract.parameters)
    )
    return ApprovalRecord(
        approval_id=approval_id,
        execution_id=execution_id,
        action_type=action_type,
        target_fingerprint=fp,
        approver_id="alice",
        decision=decision,
        granted_at=granted_at,
        expires_at=expires_at if expires_at is not None else _ts(600),
        reason="Reviewed by operator",
    )


def _reach_state(
    target_state: ExecutionState,
    *,
    contract: TaskContract | None = None,
) -> ExecutionStateMachine:
    """Create a fresh ExecutionStateMachine and drive it legally to target_state."""
    ctr = contract or _make_contract(
        max_attempts=5,
        max_reverify_attempts=5,
        idempotency_strategy=IdempotencyStrategy.COMPENSATABLE,
    )
    sm = ExecutionStateMachine(execution_id="exec_1", contract=ctr, started_at=_T0)
    if target_state == ExecutionState.PENDING:
        return sm

    paths: dict[ExecutionState, tuple[ExecutionState, ...]] = {
        ExecutionState.PRECHECK: (ExecutionState.PRECHECK,),
        ExecutionState.AWAITING_APPROVAL: (
            ExecutionState.PRECHECK,
            ExecutionState.AWAITING_APPROVAL,
        ),
        ExecutionState.DISPATCHING: (ExecutionState.PRECHECK, ExecutionState.DISPATCHING),
        ExecutionState.VERIFYING: (
            ExecutionState.PRECHECK,
            ExecutionState.DISPATCHING,
            ExecutionState.VERIFYING,
        ),
        ExecutionState.VERIFIED: (
            ExecutionState.PRECHECK,
            ExecutionState.DISPATCHING,
            ExecutionState.VERIFYING,
            ExecutionState.VERIFIED,
        ),
        ExecutionState.FAILED: (
            ExecutionState.PRECHECK,
            ExecutionState.DISPATCHING,
            ExecutionState.VERIFYING,
            ExecutionState.FAILED,
        ),
        ExecutionState.INDETERMINATE: (
            ExecutionState.PRECHECK,
            ExecutionState.DISPATCHING,
            ExecutionState.VERIFYING,
            ExecutionState.INDETERMINATE,
        ),
        ExecutionState.RETRY_SCHEDULED: (
            ExecutionState.PRECHECK,
            ExecutionState.DISPATCHING,
            ExecutionState.VERIFYING,
            ExecutionState.RETRY_SCHEDULED,
        ),
        ExecutionState.WAIT_REVERIFY: (
            ExecutionState.PRECHECK,
            ExecutionState.DISPATCHING,
            ExecutionState.WAIT_REVERIFY,
        ),
        ExecutionState.COMPENSATING: (
            ExecutionState.PRECHECK,
            ExecutionState.DISPATCHING,
            ExecutionState.VERIFYING,
            ExecutionState.COMPENSATING,
        ),
        ExecutionState.COMPENSATED: (
            ExecutionState.PRECHECK,
            ExecutionState.DISPATCHING,
            ExecutionState.VERIFYING,
            ExecutionState.COMPENSATING,
            ExecutionState.COMPENSATED,
        ),
        ExecutionState.ESCALATED: (ExecutionState.PRECHECK, ExecutionState.ESCALATED),
        ExecutionState.ABORTED: (ExecutionState.ABORTED,),
    }
    for idx, step in enumerate(paths[target_state], start=1):
        sm.transition_to(
            step,
            event=f"evt_{idx}",
            actor="runner",
            occurred_at=_ts(idx),
            reason=f"step {idx}",
        )
    return sm


def test_allowed_transitions_matrix_immutability_and_terminal_states() -> None:
    """Verify ALLOWED_TRANSITIONS matches docs/02_ARCHITECTURE.md and is immutable."""
    expected: dict[ExecutionState, frozenset[ExecutionState]] = {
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

    assert set(ALLOWED_TRANSITIONS.keys()) == set(ExecutionState)
    assert dict(ALLOWED_TRANSITIONS) == expected
    assert isinstance(ALLOWED_TRANSITIONS, MappingProxyType)

    with pytest.raises(TypeError):
        ALLOWED_TRANSITIONS[ExecutionState.PENDING] = frozenset()  # type: ignore[index]

    derived_terminals = frozenset(
        state for state, targets in ALLOWED_TRANSITIONS.items() if not targets
    )
    assert derived_terminals == TERMINAL_EXECUTION_STATES


def test_lifecycle_paths_and_exhaustive_196_transition_pairs() -> None:
    """Test all 196 (from, to) transition pairs and key lifecycle invariants."""
    # Lost-ack WAIT_REVERIFY loop: reverify_count increments while attempt_count stays 1.
    sm_reverify = _reach_state(ExecutionState.WAIT_REVERIFY)
    assert sm_reverify.attempt_count == 1
    assert sm_reverify.reverify_count == 1
    sm_reverify.transition_to(
        ExecutionState.VERIFYING,
        event="reverify_due",
        actor="runner",
        occurred_at=_ts(10),
        reason="poll",
    )
    sm_reverify.transition_to(
        ExecutionState.WAIT_REVERIFY,
        event="still_pending",
        actor="recovery",
        occurred_at=_ts(11),
        reason="wait again",
    )
    assert sm_reverify.attempt_count == 1
    assert sm_reverify.reverify_count == 2
    sm_reverify.transition_to(
        ExecutionState.VERIFYING,
        event="reverify_due_2",
        actor="runner",
        occurred_at=_ts(12),
        reason="poll 2",
    )
    sm_reverify.transition_to(
        ExecutionState.VERIFIED,
        event="verified",
        actor="verifier",
        occurred_at=_ts(13),
        reason="settled",
    )
    assert sm_reverify.attempt_count == 1
    assert sm_reverify.is_terminal is True
    assert [rec.seq for rec in sm_reverify.history] == [1, 2, 3, 4, 5, 6, 7]

    # Compensation verified vs compensation escalated.
    sm_comp = _reach_state(ExecutionState.COMPENSATING)
    sm_comp.transition_to(
        ExecutionState.COMPENSATED,
        event="comp_ok",
        actor="verifier",
        occurred_at=_ts(10),
        reason="refunded",
    )
    assert sm_comp.is_terminal is True

    sm_comp_esc = _reach_state(ExecutionState.COMPENSATING)
    sm_comp_esc.transition_to(
        ExecutionState.ESCALATED,
        event="comp_failed",
        actor="verifier",
        occurred_at=_ts(10),
        reason="refund indeterminate",
    )
    assert sm_comp_esc.is_terminal is True

    # Exhaustive 14 x 14 = 196 pair matrix check on live ExecutionStateMachine instances.
    pair_count = 0
    for from_state in ExecutionState:
        for to_state in ExecutionState:
            pair_count += 1
            sm = _reach_state(from_state)
            is_legal = to_state in ALLOWED_TRANSITIONS[from_state]
            assert sm.can_transition(to_state) is is_legal
            assert sm.is_terminal is (from_state in TERMINAL_EXECUTION_STATES)

            before_state = sm.state
            before_attempts = sm.attempt_count
            before_reverify = sm.reverify_count
            before_history = sm.history

            if is_legal:
                rec = sm.transition_to(
                    to_state,
                    event="matrix_step",
                    actor="tester",
                    occurred_at=_ts(20),
                    reason="legal transition",
                )
                assert isinstance(rec, StateTransitionRecord)
                assert sm.state == to_state
                assert len(sm.history) == len(before_history) + 1
            else:
                with pytest.raises(InvalidStateTransitionError) as exc_info:
                    sm.transition_to(
                        to_state,
                        event="matrix_step",
                        actor="tester",
                        occurred_at=_ts(20),
                        reason="illegal transition",
                    )
                assert exc_info.value.code == "ILLEGAL_STATE_TRANSITION"
                assert sm.state == before_state
                assert sm.attempt_count == before_attempts
                assert sm.reverify_count == before_reverify
                assert sm.history == before_history

    assert pair_count == 196


def test_validate_approval_record_all_error_codes_and_boundaries() -> None:
    """Verify validate_approval_record success boundaries and all 8 error codes."""
    ctr = _make_contract(risk_level=RiskLevel.HIGH, requires_human_approval=True)
    fp = compute_target_fingerprint(ctr.tool_name, ctr.parameters)
    apr = _make_approval(ctr, granted_at=_T0, expires_at=_ts(60))

    # Allowed at now == granted_at and inside window.
    assert (
        validate_approval_record(
            apr,
            execution_id="exec_1",
            action_type="DISPATCH",
            target_fingerprint=fp,
            now=_T0,
        )
        == apr
    )
    assert (
        validate_approval_record(
            apr,
            execution_id="exec_1",
            action_type="DISPATCH",
            target_fingerprint=fp,
            now=_ts(59),
        )
        == apr
    )

    # 1. APPROVAL_INVALID_CLOCK (naive and non-UTC)
    for bad_now in (
        datetime(2026, 12, 24, 12, 0, 0),
        datetime(2026, 12, 24, 17, 30, 0, tzinfo=timezone(timedelta(hours=5, minutes=30))),
    ):
        with pytest.raises(UnauthorizedActionError) as exc_clock:
            validate_approval_record(
                apr,
                execution_id="exec_1",
                action_type="DISPATCH",
                target_fingerprint=fp,
                now=bad_now,
            )
        assert exc_clock.value.code == "APPROVAL_INVALID_CLOCK"

    # 2. APPROVAL_MISSING
    with pytest.raises(UnauthorizedActionError) as exc_missing:
        validate_approval_record(
            None,
            execution_id="exec_1",
            action_type="DISPATCH",
            target_fingerprint=fp,
            now=_T0,
        )
    assert exc_missing.value.code == "APPROVAL_MISSING"

    # 3. APPROVAL_EXECUTION_MISMATCH
    with pytest.raises(UnauthorizedActionError) as exc_exec:
        validate_approval_record(
            apr,
            execution_id="exec_other",
            action_type="DISPATCH",
            target_fingerprint=fp,
            now=_T0,
        )
    assert exc_exec.value.code == "APPROVAL_EXECUTION_MISMATCH"

    # 4. APPROVAL_DENIED
    denied = _make_approval(ctr, decision="DENIED")
    with pytest.raises(UnauthorizedActionError) as exc_denied:
        validate_approval_record(
            denied,
            execution_id="exec_1",
            action_type="DISPATCH",
            target_fingerprint=fp,
            now=_T0,
        )
    assert exc_denied.value.code == "APPROVAL_DENIED"

    # 5. APPROVAL_ACTION_MISMATCH
    with pytest.raises(UnauthorizedActionError) as exc_action:
        validate_approval_record(
            apr,
            execution_id="exec_1",
            action_type="RETRY",
            target_fingerprint=fp,
            now=_T0,
        )
    assert exc_action.value.code == "APPROVAL_ACTION_MISMATCH"

    # 6. APPROVAL_FINGERPRINT_MISMATCH
    with pytest.raises(UnauthorizedActionError) as exc_fp:
        validate_approval_record(
            apr,
            execution_id="exec_1",
            action_type="DISPATCH",
            target_fingerprint="0" * 64,
            now=_T0,
        )
    assert exc_fp.value.code == "APPROVAL_FINGERPRINT_MISMATCH"

    # 7. APPROVAL_NOT_YET_VALID
    with pytest.raises(UnauthorizedActionError) as exc_early:
        validate_approval_record(
            apr,
            execution_id="exec_1",
            action_type="DISPATCH",
            target_fingerprint=fp,
            now=_T0 - timedelta(seconds=1),
        )
    assert exc_early.value.code == "APPROVAL_NOT_YET_VALID"

    # 8. APPROVAL_EXPIRED (boundary now == expires_at and now > expires_at)
    for exp_now in (_ts(60), _ts(61)):
        with pytest.raises(UnauthorizedActionError) as exc_exp:
            validate_approval_record(
                apr,
                execution_id="exec_1",
                action_type="DISPATCH",
                target_fingerprint=fp,
                now=exp_now,
            )
        assert exc_exp.value.code == "APPROVAL_EXPIRED"


def test_state_machine_approval_gate_single_use_and_retry_scoping() -> None:
    """Verify HIGH risk approval gate, retry scoping, and single-use consumption."""
    ctr = _make_contract(
        risk_level=RiskLevel.HIGH,
        requires_human_approval=True,
        max_attempts=3,
    )
    sm = ExecutionStateMachine(execution_id="exec_1", contract=ctr, started_at=_T0)
    sm.transition_to(
        ExecutionState.PRECHECK,
        event="precheck_ok",
        actor="runner",
        occurred_at=_ts(1),
        reason="ok",
    )
    sm.transition_to(
        ExecutionState.AWAITING_APPROVAL,
        event="need_approval",
        actor="runner",
        occurred_at=_ts(2),
        reason="high risk",
    )

    # Missing approval rejected atomically (attempt_count stays 0, state unchanged).
    with pytest.raises(UnauthorizedActionError) as exc_missing:
        sm.transition_to(
            ExecutionState.DISPATCHING,
            event="dispatch",
            actor="runner",
            occurred_at=_ts(3),
            reason="try without approval",
        )
    assert exc_missing.value.code == "APPROVAL_MISSING"
    _assert_state(sm, ExecutionState.AWAITING_APPROVAL)
    assert sm.attempt_count == 0
    assert len(sm.history) == 2

    # Initial DISPATCH with apr_dispatch succeeds.
    apr_dispatch = _make_approval(ctr, approval_id="apr_dispatch", action_type="DISPATCH")
    sm.transition_to(
        ExecutionState.DISPATCHING,
        event="dispatch_1",
        actor="runner",
        occurred_at=_ts(4),
        reason="approved",
        approval=apr_dispatch,
    )
    assert sm.attempt_count == 1

    sm.transition_to(
        ExecutionState.VERIFYING,
        event="verify_1",
        actor="runner",
        occurred_at=_ts(5),
        reason="check",
    )
    sm.transition_to(
        ExecutionState.RETRY_SCHEDULED,
        event="schedule_retry_1",
        actor="recovery",
        occurred_at=_ts(6),
        reason="retryable failure",
    )

    # Reusing initial DISPATCH approval on retry must fail with APPROVAL_ACTION_MISMATCH.
    with pytest.raises(UnauthorizedActionError) as exc_reuse_dispatch:
        sm.transition_to(
            ExecutionState.DISPATCHING,
            event="retry_bad",
            actor="runner",
            occurred_at=_ts(7),
            reason="replay dispatch approval",
            approval=apr_dispatch,
        )
    assert exc_reuse_dispatch.value.code == "APPROVAL_ACTION_MISMATCH"
    assert sm.attempt_count == 1
    _assert_state(sm, ExecutionState.RETRY_SCHEDULED)

    # Fresh RETRY approval succeeds.
    apr_retry_1 = _make_approval(ctr, approval_id="apr_retry_1", action_type="RETRY")
    sm.transition_to(
        ExecutionState.DISPATCHING,
        event="retry_1",
        actor="runner",
        occurred_at=_ts(8),
        reason="fresh retry approval",
        approval=apr_retry_1,
    )
    assert sm.attempt_count == 2

    sm.transition_to(
        ExecutionState.VERIFYING,
        event="verify_2",
        actor="runner",
        occurred_at=_ts(9),
        reason="check 2",
    )
    sm.transition_to(
        ExecutionState.RETRY_SCHEDULED,
        event="schedule_retry_2",
        actor="recovery",
        occurred_at=_ts(10),
        reason="retryable again",
    )

    # Replaying apr_retry_1 (action_type="RETRY" matches, but approval_id already consumed!)
    with pytest.raises(UnauthorizedActionError) as exc_replay:
        sm.transition_to(
            ExecutionState.DISPATCHING,
            event="retry_replay",
            actor="runner",
            occurred_at=_ts(11),
            reason="replay retry approval",
            approval=apr_retry_1,
        )
    assert exc_replay.value.code == "APPROVAL_ALREADY_CONSUMED"
    assert sm.attempt_count == 2
    _assert_state(sm, ExecutionState.RETRY_SCHEDULED)

    # Second distinct RETRY approval succeeds.
    apr_retry_2 = _make_approval(ctr, approval_id="apr_retry_2", action_type="RETRY")
    sm.transition_to(
        ExecutionState.DISPATCHING,
        event="retry_2",
        actor="runner",
        occurred_at=_ts(12),
        reason="fresh retry approval 2",
        approval=apr_retry_2,
    )
    assert sm.attempt_count == 3


def test_budgets_deadlines_clock_and_constructor_guards() -> None:
    """Verify constructor checks, INV-07 budgets, deadline closeouts, and clock monotonicity."""
    ctr = _make_contract(max_attempts=1, max_reverify_attempts=1, max_elapsed_seconds=10.0)

    for bad_exec_id in ("", "__sys", "a..b", "bad/id", "exec\n"):
        with pytest.raises(ContractValidationError) as exc_id:
            ExecutionStateMachine(execution_id=bad_exec_id, contract=ctr, started_at=_T0)
        assert exc_id.value.code == "INVALID_EXECUTION_ID"

    for bad_ts in (
        datetime(2026, 12, 24, 12, 0, 0),
        datetime(2026, 12, 24, 17, 30, 0, tzinfo=timezone(timedelta(hours=5, minutes=30))),
    ):
        with pytest.raises(ContractValidationError) as exc_start:
            ExecutionStateMachine(execution_id="exec_1", contract=ctr, started_at=bad_ts)
        assert exc_start.value.code == "NON_UTC_TIMESTAMP"

    sm = ExecutionStateMachine(execution_id="exec_1", contract=ctr, started_at=_T0)
    assert sm.execution_id == "exec_1"
    assert sm.contract == ctr
    assert sm.started_at == _T0

    # Metadata & timestamp validation on transition_to.
    with pytest.raises(InvalidStateTransitionError) as exc_meta:
        sm.transition_to(
            ExecutionState.PRECHECK,
            event="   ",
            actor="runner",
            occurred_at=_ts(1),
            reason="ok",
        )
    assert exc_meta.value.code == "INVALID_TRANSITION_METADATA"

    with pytest.raises(InvalidStateTransitionError) as exc_tz:
        sm.transition_to(
            ExecutionState.PRECHECK,
            event="start",
            actor="runner",
            occurred_at=datetime(2026, 12, 24, 12, 0, 1),
            reason="naive",
        )
    assert exc_tz.value.code == "NON_UTC_TIMESTAMP"

    with pytest.raises(InvalidStateTransitionError) as exc_back0:
        sm.transition_to(
            ExecutionState.PRECHECK,
            event="start",
            actor="runner",
            occurred_at=_T0 - timedelta(seconds=1),
            reason="before start",
        )
    assert exc_back0.value.code == "BACKWARD_CLOCK"

    sm.transition_to(
        ExecutionState.PRECHECK,
        event="start",
        actor="runner",
        occurred_at=_ts(5),
        reason="ok",
    )
    with pytest.raises(InvalidStateTransitionError) as exc_back1:
        sm.transition_to(
            ExecutionState.DISPATCHING,
            event="dispatch",
            actor="runner",
            occurred_at=_ts(4),
            reason="backward vs history",
        )
    assert exc_back1.value.code == "BACKWARD_CLOCK"

    # Attempt budget exhausted (max_attempts == 1).
    sm.transition_to(
        ExecutionState.DISPATCHING,
        event="dispatch",
        actor="runner",
        occurred_at=_ts(6),
        reason="first attempt",
    )
    sm.transition_to(
        ExecutionState.VERIFYING,
        event="verify",
        actor="runner",
        occurred_at=_ts(7),
        reason="check",
    )
    sm.transition_to(
        ExecutionState.RETRY_SCHEDULED,
        event="retry_sched",
        actor="recovery",
        occurred_at=_ts(8),
        reason="want retry",
    )
    with pytest.raises(InvalidStateTransitionError) as exc_att:
        sm.transition_to(
            ExecutionState.DISPATCHING,
            event="retry_over_budget",
            actor="runner",
            occurred_at=_ts(9),
            reason="over attempt budget",
        )
    assert exc_att.value.code == "ATTEMPT_BUDGET_EXCEEDED"
    assert sm.attempt_count == 1

    # Reverify budget exhausted (max_reverify_attempts == 1).
    sm_rev = _reach_state(
        ExecutionState.VERIFYING,
        contract=_make_contract(max_attempts=2, max_reverify_attempts=1, max_elapsed_seconds=50.0),
    )
    sm_rev.transition_to(
        ExecutionState.WAIT_REVERIFY,
        event="wait_1",
        actor="recovery",
        occurred_at=_ts(5),
        reason="first wait",
    )
    sm_rev.transition_to(
        ExecutionState.VERIFYING,
        event="recheck_1",
        actor="runner",
        occurred_at=_ts(6),
        reason="poll",
    )
    with pytest.raises(InvalidStateTransitionError) as exc_rev:
        sm_rev.transition_to(
            ExecutionState.WAIT_REVERIFY,
            event="wait_2",
            actor="recovery",
            occurred_at=_ts(7),
            reason="over reverify budget",
        )
    assert exc_rev.value.code == "REVERIFY_BUDGET_EXCEEDED"
    assert sm_rev.reverify_count == 1

    # Deadline exceeded blocks DISPATCHING / WAIT_REVERIFY / RETRY_SCHEDULED,
    # yet permits terminal closeout (ESCALATED / VERIFIED / FAILED / ABORTED / COMPENSATED).
    sm_dl = _reach_state(
        ExecutionState.VERIFYING,
        contract=_make_contract(max_attempts=3, max_reverify_attempts=3, max_elapsed_seconds=10.0),
    )
    for blocked_state in (ExecutionState.WAIT_REVERIFY, ExecutionState.RETRY_SCHEDULED):
        with pytest.raises(InvalidStateTransitionError) as exc_dl:
            sm_dl.transition_to(
                blocked_state,
                event="past_deadline",
                actor="recovery",
                occurred_at=_ts(11),
                reason="past deadline",
            )
        assert exc_dl.value.code == "ELAPSED_TIME_EXCEEDED"
    sm_dl.transition_to(
        ExecutionState.ESCALATED,
        event="timeout_escalate",
        actor="recovery",
        occurred_at=_ts(15),
        reason="clean terminal escalation past deadline",
    )
    assert sm_dl.is_terminal is True

    sm_dl_disp = _reach_state(
        ExecutionState.PRECHECK,
        contract=_make_contract(max_elapsed_seconds=10.0),
    )
    with pytest.raises(InvalidStateTransitionError) as exc_dl_disp:
        sm_dl_disp.transition_to(
            ExecutionState.DISPATCHING,
            event="past_deadline_dispatch",
            actor="runner",
            occurred_at=_ts(11),
            reason="past deadline",
        )
    assert exc_dl_disp.value.code == "ELAPSED_TIME_EXCEEDED"
    sm_dl_disp.transition_to(
        ExecutionState.ABORTED,
        event="abort_past_deadline",
        actor="runner",
        occurred_at=_ts(12),
        reason="clean abort past deadline",
    )
    assert sm_dl_disp.is_terminal is True


def test_tool_adapter_registry_and_structural_protocols() -> None:
    """Verify ToolAdapterRegistry allowlisting and structural Protocol fakes in mypy strict."""

    class FakeClock:
        def now(self) -> datetime:
            return _T0

    class FakeToolAdapter:
        @property
        def tool_name(self) -> str:
            return "billing.charge"

        def execute(self, request: ToolInvocationRequest) -> ToolObservation:
            return ToolObservation(
                attempt_id=request.attempt_id,
                tool_name=request.tool_name,
                reported_status="SUCCESS",
                raw_summary={"idempotency_key": request.idempotency_key},
                started_at=_T0,
                ended_at=_ts(1),
            )

    class FakeAttributeAdapter:
        tool_name = "billing.refund"

        def execute(self, request: ToolInvocationRequest) -> ToolObservation:
            return ToolObservation(
                attempt_id=request.attempt_id,
                tool_name=request.tool_name,
                reported_status="SUCCESS",
                started_at=_T0,
                ended_at=_ts(1),
            )

    class FakeEvidenceProvider:
        @property
        def source_id(self) -> str:
            return "ledger"

        @property
        def source_type(self) -> EvidenceSourceType:
            return EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD

        def collect(self, query: EvidenceQuery) -> tuple[EvidenceRecord, ...]:
            payload = {"status": "SETTLED"}
            return (
                EvidenceRecord(
                    evidence_id="ev_1",
                    execution_id=query.execution_id,
                    source_id=self.source_id,
                    source_type=self.source_type,
                    entity_id=query.entity_id,
                    observed_at=query.requested_at,
                    fetched_at=query.requested_at,
                    payload=payload,
                    payload_digest=compute_sha256_hex(payload),
                ),
            )

    class FakeLedgerStore:
        def __init__(self) -> None:
            self._events: list[LedgerEvent] = []

        def register_execution(
            self, execution_id: str, contract: TaskContract, created_at: datetime
        ) -> None:
            return None

        def append_event(self, event: LedgerEvent) -> int:
            self._events.append(event)
            return len(self._events)

        def get_events(self, execution_id: str) -> tuple[LedgerEvent, ...]:
            return tuple(e for e in self._events if e.execution_id == execution_id)

        def reserve_idempotency_key(
            self,
            *,
            idempotency_key: str,
            execution_id: str,
            tool_name: str,
            request_fingerprint: str,
            now: datetime,
            expires_at: datetime | None = None,
        ) -> IdempotencyReservation:
            return IdempotencyReservation(
                outcome="RESERVED",
                status="RESERVED",
                request_fingerprint=request_fingerprint,
                execution_id=execution_id,
            )

        def update_idempotency_outcome(
            self,
            *,
            idempotency_key: str,
            status: Literal["DISPATCHED", "VERIFIED", "FAILED", "INDETERMINATE"],
            updated_at: datetime,
        ) -> None:
            return None

    # Verify structural typing conformance with zero Protocol inheritance.
    clock: Clock = FakeClock()
    adapter_1: ToolAdapter = FakeToolAdapter()
    adapter_2: ToolAdapter = FakeAttributeAdapter()
    provider: EvidenceProvider = FakeEvidenceProvider()
    store: LedgerStore = FakeLedgerStore()

    registry = ToolAdapterRegistry((adapter_1, adapter_2))
    assert registry.allowed_tool_names == frozenset({"billing.charge", "billing.refund"})
    assert "billing.charge" in registry
    assert "unregistered" not in registry
    assert registry.get("billing.charge") is adapter_1

    req = ToolInvocationRequest(
        execution_id="exec_1",
        attempt_id="att_1",
        tool_name="billing.charge",
        idempotency_key="idem_1",
        parameters={"amount": 10},
    )
    obs = registry.get("billing.charge").execute(req)
    assert obs.is_proof is False

    ev = provider.collect(
        EvidenceQuery(
            execution_id="exec_1",
            entity_id="inv_100",
            source_ids=("ledger",),
            requested_at=clock.now(),
        )
    )
    assert len(ev) == 1

    ctr = _make_contract()
    store.register_execution("exec_1", ctr, clock.now())
    resv = store.reserve_idempotency_key(
        idempotency_key="idem_1",
        execution_id="exec_1",
        tool_name="billing.charge",
        request_fingerprint="a" * 64,
        now=clock.now(),
    )
    assert resv.outcome == "RESERVED"
    seq = store.append_event(
        LedgerEvent(
            event_id="evt_1",
            execution_id="exec_1",
            execution_seq=1,
            event_type="STATE_TRANSITION",
            from_state=ExecutionState.PENDING,
            to_state=ExecutionState.PRECHECK,
            attempt_number=0,
            actor="runner",
            payload={},
            occurred_at=clock.now(),
        )
    )
    assert seq == 1
    assert len(store.get_events("exec_1")) == 1
    store.update_idempotency_outcome(
        idempotency_key="idem_1",
        status="VERIFIED",
        updated_at=clock.now(),
    )

    with pytest.raises(UnauthorizedActionError) as exc_unreg:
        registry.get("shell.exec")
    assert exc_unreg.value.code == "TOOL_NOT_ALLOWLISTED"

    with pytest.raises(ContractValidationError) as exc_dup:
        ToolAdapterRegistry((adapter_1, adapter_1))
    assert exc_dup.value.code == "INVALID_TOOL_REGISTRATION"

    class BadNameAdapter:
        tool_name = "__bad_tool"

        def execute(self, request: ToolInvocationRequest) -> ToolObservation:
            return obs

    for bad_name in ("", "__bad", "a..b", "bad/tool", "tool\n"):
        bad_adapter: Any = BadNameAdapter()
        bad_adapter.tool_name = bad_name
        with pytest.raises(ContractValidationError) as exc_bad_name:
            ToolAdapterRegistry((bad_adapter,))
        assert exc_bad_name.value.code == "INVALID_TOOL_REGISTRATION"


def test_execution_package_purity_and_public_exports() -> None:
    """Verify agentops.execution imports only stdlib + contracts and exports exact symbols."""
    expected_exports = {
        "ALLOWED_TRANSITIONS",
        "StateTransitionRecord",
        "validate_approval_record",
        "ExecutionStateMachine",
        "Clock",
        "ToolInvocationRequest",
        "ToolAdapter",
        "ToolAdapterRegistry",
        "EvidenceQuery",
        "EvidenceProvider",
        "LedgerEvent",
        "IdempotencyReservation",
        "LedgerStore",
    }
    assert set(execution.__all__) == expected_exports
    assert set(protocols.__all__) | set(state_machine.__all__) == expected_exports

    forbidden_modules = {
        "sqlite3",
        "pydantic",
        "random",
        "os",
        "pathlib",
        "io",
        "subprocess",
        "socket",
        "urllib",
        "http",
        "time",
    }
    allowed_stdlib = {
        "__future__",
        "collections.abc",
        "dataclasses",
        "datetime",
        "types",
        "typing",
    }

    pkg_dir = Path(__file__).resolve().parent.parent / "src" / "agentops" / "execution"
    for py_file in sorted(pkg_dir.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name in allowed_stdlib
                    assert alias.name not in forbidden_modules
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                root = node.module.split(".", 1)[0]
                assert root not in forbidden_modules
                if root == "agentops":
                    assert node.module in (
                        "agentops.contracts",
                        "agentops.execution.protocols",
                        "agentops.execution.state_machine",
                    )
                    assert not node.module.startswith("agentops.predicates")
                else:
                    assert node.module in allowed_stdlib
            elif isinstance(node, ast.Attribute) and node.attr in ("now", "utcnow", "sleep"):
                if not (isinstance(node.value, ast.Name) and node.value.id in ("clock",)):
                    # Ensure datetime.now / time.sleep never appear in execution source.
                    assert not (
                        isinstance(node.value, ast.Name) and node.value.id in ("datetime", "time")
                    )
            elif isinstance(node, ast.Name) and node.id in {"eval", "exec", "open", "compile"}:
                raise AssertionError(f"Forbidden builtin {node.id!r} in {py_file}")
