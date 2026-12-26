"""End-to-end deterministic guarded execution runner orchestrating verification and recovery."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal

from agentops.contracts import (
    ApprovalRecord,
    ContractValidationError,
    ExecutionState,
    IdempotencyConflictError,
    IdempotencyStrategy,
    InvalidStateTransitionError,
    RecoveryActionType,
    RecoveryDecision,
    SideEffectClass,
    TaskContract,
    ToolObservation,
    UnauthorizedActionError,
    VerificationResult,
    VerificationVerdict,
    compute_sha256_hex,
    compute_target_fingerprint,
)
from agentops.execution import (
    Clock,
    ExecutionStateMachine,
    LedgerEvent,
    LedgerStore,
    StateTransitionRecord,
    ToolAdapterRegistry,
    ToolInvocationRequest,
    validate_approval_record,
)
from agentops.recovery.policy import RecoveryContext, RecoveryPolicyEngine
from agentops.verification import VerificationEngine


def _require_utc(dt: object, label: str) -> datetime:
    """Validate that a timestamp returned by Clock is a timezone-aware UTC datetime."""
    if not isinstance(dt, datetime) or dt.tzinfo is None or dt.utcoffset() != timedelta(0):
        raise ContractValidationError(
            f"{label} must be a timezone-aware UTC datetime",
            code="NON_UTC_TIMESTAMP",
        )
    return dt


def _select_approval(
    approvals: Sequence[ApprovalRecord],
    *,
    action_type: str,
    consumed_ids: set[str],
) -> ApprovalRecord | None:
    """Select the first unconsumed ApprovalRecord matching action_type."""
    for approval in approvals:
        if approval.action_type == action_type and approval.approval_id not in consumed_ids:
            return approval
    return None


def _verification_payload(phase: str, ver: VerificationResult) -> dict[str, Any]:
    """Build deterministic audit payload for a VERIFICATION_COMPLETED event."""
    return {
        "phase": phase,
        "attempt_number": ver.attempt_number,
        "verdict": ver.verdict.value,
        "reason_code": ver.reason_code,
        "evidence_coverage": ver.evidence_coverage,
        "verifier_error": ver.verifier_error,
        "conflicts": [c for res in ver.condition_results for c in res.conflicts],
        "condition_outcomes": {
            res.condition_id: res.outcome.value for res in ver.condition_results
        },
    }


def _compensation_idempotency_key(reserved_key: str | None) -> str | None:
    """Derive a SAFE_ID_RE-compliant compensation idempotency key from primary reserved_key."""
    if reserved_key is None:
        return None
    candidate = f"{reserved_key}:comp"
    if len(candidate) <= 128:
        return candidate
    return f"comp-{compute_sha256_hex(reserved_key)}"


@dataclass(frozen=True, slots=True)
class ExecutionRunResult:
    """Immutable audit summary returned upon completing a guarded runner execution."""

    execution_id: str
    final_state: ExecutionState
    attempts: int
    reverify_count: int
    compensation_attempted: bool
    duplicate_suppressed: bool
    last_observation: ToolObservation | None
    last_verification: VerificationResult | None
    last_decision: RecoveryDecision | None
    transitions: tuple[StateTransitionRecord, ...]
    event_count: int


class ExecutionRunner:
    """Deterministic orchestrator wiring contract, state machine, verifier, policy, and ledger."""

    def __init__(
        self,
        *,
        tool_registry: ToolAdapterRegistry,
        verifier: VerificationEngine,
        policy: RecoveryPolicyEngine,
        ledger: LedgerStore,
        clock: Clock,
        sleeper: Callable[[float], None] | None = None,
    ) -> None:
        """Initialize the runner with explicit injected ports (no hidden clock or sleeper)."""
        self._tool_registry = tool_registry
        self._verifier = verifier
        self._policy = policy
        self._ledger = ledger
        self._clock = clock
        self._sleeper = sleeper

    def _utc_now(self) -> datetime:
        """Read and validate current timezone-aware UTC time from injected Clock."""
        return _require_utc(self._clock.now(), "Clock.now()")

    def run(
        self,
        *,
        execution_id: str,
        contract: TaskContract,
        entity_id: str,
        idempotency_key: str | None = None,
        approvals: Sequence[ApprovalRecord] = (),
        actor: str = "runner",
        compensation_entity_id: str | None = None,
    ) -> ExecutionRunResult:
        """Execute a complete contract-governed workflow run deterministically."""
        if (
            contract.side_effect_class != SideEffectClass.READ_ONLY
            and contract.idempotency_strategy
            in (IdempotencyStrategy.IDEMPOTENCY_KEY, IdempotencyStrategy.NATURAL_UNIQUE_KEY)
            and idempotency_key is None
        ):
            raise ContractValidationError(
                "idempotency_key is required for this contract strategy",
                code="IDEMPOTENCY_KEY_REQUIRED",
            )

        started_at = self._utc_now()
        sm = ExecutionStateMachine(
            execution_id=execution_id,
            contract=contract,
            started_at=started_at,
        )
        self._ledger.register_execution(execution_id, contract, started_at)

        exec_seq = 0
        compensation_attempted = False
        duplicate_suppressed = False
        last_observation: ToolObservation | None = None
        last_verification: VerificationResult | None = None
        last_decision: RecoveryDecision | None = None
        reserved_key: str | None = None

        def append_event(
            event_type: str,
            payload: dict[str, Any],
            *,
            from_state: ExecutionState | None = None,
            to_state: ExecutionState | None = None,
            occurred_at: datetime | None = None,
        ) -> None:
            nonlocal exec_seq
            exec_seq += 1
            event_dt = occurred_at if occurred_at is not None else self._utc_now()
            self._ledger.append_event(
                LedgerEvent(
                    event_id=f"{execution_id}-evt-{exec_seq:04d}",
                    execution_id=execution_id,
                    execution_seq=exec_seq,
                    event_type=event_type,
                    from_state=from_state,
                    to_state=to_state,
                    attempt_number=sm.attempt_count,
                    actor=actor,
                    payload=payload,
                    occurred_at=event_dt,
                )
            )

        def transition_and_log(
            to_state: ExecutionState,
            *,
            event: str,
            reason: str,
            approval: ApprovalRecord | None = None,
        ) -> StateTransitionRecord:
            rec = sm.transition_to(
                to_state,
                event=event,
                actor=actor,
                occurred_at=self._utc_now(),
                reason=reason,
                approval=approval,
            )
            append_event(
                "STATE_TRANSITION",
                {
                    "event": event,
                    "reason": reason,
                    "reverify_count": sm.reverify_count,
                },
                from_state=rec.from_state,
                to_state=rec.to_state,
                occurred_at=rec.occurred_at,
            )
            return rec

        def build_result() -> ExecutionRunResult:
            return ExecutionRunResult(
                execution_id=execution_id,
                final_state=sm.state,
                attempts=sm.attempt_count,
                reverify_count=sm.reverify_count,
                compensation_attempted=compensation_attempted,
                duplicate_suppressed=duplicate_suppressed,
                last_observation=last_observation,
                last_verification=last_verification,
                last_decision=last_decision,
                transitions=sm.history,
                event_count=exec_seq,
            )

        def update_reserved_status(
            status: Literal["DISPATCHED", "VERIFIED", "FAILED", "INDETERMINATE"],
            updated_at: datetime | None = None,
        ) -> None:
            if reserved_key is not None:
                ts = updated_at if updated_at is not None else self._utc_now()
                self._ledger.update_idempotency_outcome(
                    idempotency_key=reserved_key,
                    status=status,
                    updated_at=ts,
                )

        # Enter PRECHECK.
        transition_and_log(
            ExecutionState.PRECHECK,
            event="contract_accepted",
            reason="Contract registered and execution started",
        )

        # Allowlist check before preconditions or external work (T-05).
        try:
            adapter = self._tool_registry.get(contract.tool_name)
        except UnauthorizedActionError as exc:
            append_event("TOOL_REJECTED", {"tool_name": contract.tool_name, "code": exc.code})
            transition_and_log(
                ExecutionState.ABORTED,
                event="tool_not_allowlisted",
                reason=exc.message,
            )
            return build_result()

        # Preconditions check (when contract declares preconditions).
        if contract.preconditions:
            pre_ver = self._verifier.verify_preconditions(
                execution_id=execution_id,
                attempt_number=0,
                contract=contract,
                entity_id=entity_id,
                attempt_started_at=None,
            )
            last_verification = pre_ver
            append_event("VERIFICATION_COMPLETED", _verification_payload("PRECONDITION", pre_ver))
            if pre_ver.verdict == VerificationVerdict.FAILED:
                transition_and_log(
                    ExecutionState.ABORTED,
                    event="precheck_failed",
                    reason=pre_ver.reason_code,
                )
                return build_result()
            if pre_ver.verdict == VerificationVerdict.INDETERMINATE:
                transition_and_log(
                    ExecutionState.ESCALATED,
                    event="precheck_indeterminate",
                    reason=pre_ver.reason_code,
                )
                return build_result()

        # Atomic persistent idempotency reservation prior to dispatch (INV-05, T-06).
        request_fingerprint = compute_target_fingerprint(contract.tool_name, contract.parameters)
        has_valid_idempotency_key = False
        if idempotency_key is not None:
            try:
                reservation = self._ledger.reserve_idempotency_key(
                    idempotency_key=idempotency_key,
                    execution_id=execution_id,
                    tool_name=contract.tool_name,
                    request_fingerprint=request_fingerprint,
                    now=self._utc_now(),
                )
            except IdempotencyConflictError as exc:
                append_event(
                    "IDEMPOTENCY_CONFLICT",
                    {"idempotency_key": idempotency_key, "code": exc.code},
                )
                transition_and_log(
                    ExecutionState.ESCALATED,
                    event="idempotency_conflict",
                    reason=exc.code or "IDEMPOTENCY_CONFLICT",
                )
                return build_result()

            if reservation.outcome == "EXISTING":
                append_event(
                    "IDEMPOTENCY_DUPLICATE_DETECTED",
                    {
                        "idempotency_key": idempotency_key,
                        "existing_execution_id": reservation.execution_id,
                        "existing_status": reservation.status,
                    },
                )
                duplicate_suppressed = True
                transition_and_log(
                    ExecutionState.ESCALATED,
                    event="idempotency_duplicate",
                    reason="IDEMPOTENCY_DUPLICATE_DETECTED",
                )
                return build_result()

            has_valid_idempotency_key = True
            reserved_key = idempotency_key

        # Initial human approval gate (INV-08).
        consumed_ids: set[str] = set()
        if contract.requires_human_approval:
            transition_and_log(
                ExecutionState.AWAITING_APPROVAL,
                event="approval_required",
                reason="Contract requires human dispatch approval",
            )
            apr = _select_approval(approvals, action_type="DISPATCH", consumed_ids=consumed_ids)
            try:
                validated = validate_approval_record(
                    apr,
                    execution_id=execution_id,
                    action_type="DISPATCH",
                    target_fingerprint=request_fingerprint,
                    now=self._utc_now(),
                )
            except UnauthorizedActionError as exc:
                append_event(
                    "APPROVAL_REJECTED",
                    {"action_type": "DISPATCH", "code": exc.code},
                )
                transition_and_log(
                    ExecutionState.ABORTED,
                    event="approval_denied_or_expired",
                    reason=exc.code or "APPROVAL_REJECTED",
                )
                update_reserved_status("FAILED")
                return build_result()

            append_event(
                "APPROVAL_GRANTED",
                {"action_type": "DISPATCH", "approval_id": validated.approval_id},
            )
            try:
                transition_and_log(
                    ExecutionState.DISPATCHING,
                    event="approval_granted",
                    reason=f"Approved by {validated.approver_id}",
                    approval=validated,
                )
            except (InvalidStateTransitionError, UnauthorizedActionError) as exc:
                transition_and_log(
                    ExecutionState.ABORTED,
                    event="approval_denied_or_expired",
                    reason=exc.code or "DISPATCH_REJECTED",
                )
                update_reserved_status("FAILED")
                return build_result()
            consumed_ids.add(validated.approval_id)
        else:
            try:
                transition_and_log(
                    ExecutionState.DISPATCHING,
                    event="precheck_passed_no_approval",
                    reason="Prechecks passed without human approval required",
                )
            except InvalidStateTransitionError as exc:
                transition_and_log(
                    ExecutionState.ESCALATED,
                    event="precheck_indeterminate",
                    reason=exc.code or "PRECHECK_DEADLINE_EXCEEDED",
                )
                update_reserved_status("FAILED")
                return build_result()

        # Outer dispatch loop -> Inner verify-and-recover loop.
        while True:
            attempt_started_at = self._utc_now()
            attempt_id = f"{execution_id}-att-{sm.attempt_count}"
            update_reserved_status("DISPATCHED", attempt_started_at)

            request = ToolInvocationRequest(
                execution_id=execution_id,
                attempt_id=attempt_id,
                tool_name=contract.tool_name,
                idempotency_key=reserved_key,
                parameters=contract.parameters,
            )
            try:
                obs = adapter.execute(request)
            except Exception as exc:
                obs = ToolObservation(
                    attempt_id=attempt_id,
                    tool_name=contract.tool_name,
                    reported_status="ERROR",
                    error_code=type(exc).__name__[:128],
                    started_at=attempt_started_at,
                    ended_at=max(attempt_started_at, self._utc_now()),
                    is_proof=False,
                )
            last_observation = obs
            append_event(
                "TOOL_DISPATCH",
                {
                    "attempt_id": obs.attempt_id,
                    "tool_name": obs.tool_name,
                    "reported_status": obs.reported_status,
                    "error_code": obs.error_code,
                    "is_proof": False,
                },
            )
            transition_and_log(
                ExecutionState.VERIFYING,
                event="tool_returned_or_timed_out",
                reason=f"Tool reported_status={obs.reported_status}",
            )

            while True:
                ver = self._verifier.verify_postconditions(
                    execution_id=execution_id,
                    attempt_number=sm.attempt_count,
                    contract=contract,
                    entity_id=entity_id,
                    attempt_started_at=attempt_started_at,
                )
                last_verification = ver
                append_event(
                    "VERIFICATION_COMPLETED",
                    _verification_payload("POSTCONDITION", ver),
                )

                elapsed = max(0.0, (self._utc_now() - started_at).total_seconds())
                decision = self._policy.decide(
                    RecoveryContext(
                        execution_id=execution_id,
                        contract=contract,
                        current_state=sm.state,
                        attempt_count=sm.attempt_count,
                        reverify_count=sm.reverify_count,
                        elapsed_seconds=elapsed,
                        has_valid_idempotency_key=has_valid_idempotency_key,
                        verification=ver,
                        observation=obs,
                    )
                )
                last_decision = decision
                append_event(
                    "RECOVERY_DECIDED",
                    {
                        "policy_rule_id": decision.policy_rule_id,
                        "action": decision.action.value,
                        "reason_code": decision.reason_code,
                        "next_state": decision.next_state.value,
                        "delay_seconds": decision.delay_seconds,
                        "requires_approval": decision.requires_approval,
                    },
                )

                if decision.action == RecoveryActionType.COMPLETE:
                    update_reserved_status("VERIFIED")
                    transition_and_log(
                        ExecutionState.VERIFIED,
                        event="all_postconditions_true",
                        reason=decision.reason_code,
                    )
                    return build_result()

                if decision.action == RecoveryActionType.FAIL:
                    update_reserved_status("FAILED")
                    transition_and_log(
                        ExecutionState.FAILED,
                        event="postcondition_proven_false_no_recovery",
                        reason=decision.reason_code,
                    )
                    return build_result()

                if decision.action == RecoveryActionType.ESCALATE:
                    esc_status: Literal["FAILED", "INDETERMINATE"] = (
                        "FAILED" if ver.verdict == VerificationVerdict.FAILED else "INDETERMINATE"
                    )
                    update_reserved_status(esc_status)
                    transition_and_log(
                        ExecutionState.ESCALATED,
                        event="policy_escalate",
                        reason=decision.reason_code,
                    )
                    return build_result()

                if decision.action == RecoveryActionType.WAIT_AND_REVERIFY:
                    try:
                        transition_and_log(
                            ExecutionState.WAIT_REVERIFY,
                            event="policy_approved_reverify",
                            reason=decision.reason_code,
                        )
                    except InvalidStateTransitionError as exc:
                        update_reserved_status("INDETERMINATE")
                        transition_and_log(
                            ExecutionState.ESCALATED,
                            event="policy_escalate",
                            reason=exc.code or "REVERIFY_TRANSITION_REJECTED",
                        )
                        return build_result()

                    if self._sleeper is not None and decision.delay_seconds > 0.0:
                        self._sleeper(decision.delay_seconds)

                    try:
                        transition_and_log(
                            ExecutionState.VERIFYING,
                            event="reverify_due",
                            reason="Re-verifying independent system evidence",
                        )
                    except InvalidStateTransitionError as exc:
                        update_reserved_status("INDETERMINATE")
                        transition_and_log(
                            ExecutionState.ESCALATED,
                            event="reverify_budget_exhausted",
                            reason=exc.code or "REVERIFY_RETURN_REJECTED",
                        )
                        return build_result()
                    continue

                if decision.action == RecoveryActionType.RETRY:
                    retry_abort_status: Literal["FAILED", "INDETERMINATE"] = (
                        "FAILED" if ver.verdict == VerificationVerdict.FAILED else "INDETERMINATE"
                    )
                    try:
                        transition_and_log(
                            ExecutionState.RETRY_SCHEDULED,
                            event="policy_approved_retry",
                            reason=decision.reason_code,
                        )
                    except InvalidStateTransitionError as exc:
                        update_reserved_status(retry_abort_status)
                        transition_and_log(
                            ExecutionState.ESCALATED,
                            event="policy_escalate",
                            reason=exc.code or "RETRY_TRANSITION_REJECTED",
                        )
                        return build_result()

                    if self._sleeper is not None and decision.delay_seconds > 0.0:
                        self._sleeper(decision.delay_seconds)

                    if decision.requires_approval:
                        transition_and_log(
                            ExecutionState.AWAITING_APPROVAL,
                            event="retry_needs_approval",
                            reason="Retry requires fresh human approval",
                        )
                        retry_apr = _select_approval(
                            approvals,
                            action_type="RETRY",
                            consumed_ids=consumed_ids,
                        )
                        try:
                            validated_retry = validate_approval_record(
                                retry_apr,
                                execution_id=execution_id,
                                action_type="RETRY",
                                target_fingerprint=request_fingerprint,
                                now=self._utc_now(),
                            )
                        except UnauthorizedActionError as exc:
                            append_event(
                                "APPROVAL_REJECTED",
                                {"action_type": "RETRY", "code": exc.code},
                            )
                            transition_and_log(
                                ExecutionState.ABORTED,
                                event="approval_denied_or_expired",
                                reason=exc.code or "APPROVAL_REJECTED",
                            )
                            update_reserved_status(retry_abort_status)
                            return build_result()

                        append_event(
                            "APPROVAL_GRANTED",
                            {
                                "action_type": "RETRY",
                                "approval_id": validated_retry.approval_id,
                            },
                        )
                        try:
                            transition_and_log(
                                ExecutionState.DISPATCHING,
                                event="approval_granted",
                                reason=f"Retry approved by {validated_retry.approver_id}",
                                approval=validated_retry,
                            )
                        except (InvalidStateTransitionError, UnauthorizedActionError) as exc:
                            transition_and_log(
                                ExecutionState.ABORTED,
                                event="approval_denied_or_expired",
                                reason=exc.code or "RETRY_DISPATCH_REJECTED",
                            )
                            update_reserved_status(retry_abort_status)
                            return build_result()
                        consumed_ids.add(validated_retry.approval_id)
                    else:
                        try:
                            transition_and_log(
                                ExecutionState.DISPATCHING,
                                event="retry_dispatched",
                                reason=decision.reason_code,
                            )
                        except (InvalidStateTransitionError, UnauthorizedActionError) as exc:
                            update_reserved_status(retry_abort_status)
                            transition_and_log(
                                ExecutionState.ESCALATED,
                                event="retry_budget_exhausted",
                                reason=exc.code or "RETRY_DISPATCH_REJECTED",
                            )
                            return build_result()
                    break

                if decision.action == RecoveryActionType.COMPENSATE:
                    comp_tool_name = contract.compensation_tool_name
                    if comp_tool_name is None:
                        append_event(
                            "COMPENSATION_ABORTED",
                            {"reason": "MISSING_COMPENSATION_TOOL"},
                        )
                        update_reserved_status("INDETERMINATE")
                        transition_and_log(
                            ExecutionState.ESCALATED,
                            event="policy_escalate",
                            reason="MISSING_COMPENSATION_TOOL",
                        )
                        return build_result()

                    if decision.requires_approval:
                        comp_fp = compute_target_fingerprint(comp_tool_name, contract.parameters)
                        comp_apr = _select_approval(
                            approvals,
                            action_type="COMPENSATE",
                            consumed_ids=consumed_ids,
                        )
                        try:
                            validated_comp = validate_approval_record(
                                comp_apr,
                                execution_id=execution_id,
                                action_type="COMPENSATE",
                                target_fingerprint=comp_fp,
                                now=self._utc_now(),
                            )
                        except UnauthorizedActionError as exc:
                            append_event(
                                "APPROVAL_REJECTED",
                                {"action_type": "COMPENSATE", "code": exc.code},
                            )
                            update_reserved_status("FAILED")
                            transition_and_log(
                                ExecutionState.ESCALATED,
                                event="policy_escalate",
                                reason=exc.code or "COMPENSATION_APPROVAL_REJECTED",
                            )
                            return build_result()

                        append_event(
                            "APPROVAL_GRANTED",
                            {
                                "action_type": "COMPENSATE",
                                "approval_id": validated_comp.approval_id,
                            },
                        )
                        consumed_ids.add(validated_comp.approval_id)

                    try:
                        comp_adapter = self._tool_registry.get(comp_tool_name)
                    except UnauthorizedActionError as exc:
                        append_event(
                            "COMPENSATION_TOOL_REJECTED",
                            {"tool_name": comp_tool_name, "code": exc.code},
                        )
                        update_reserved_status("FAILED")
                        transition_and_log(
                            ExecutionState.ESCALATED,
                            event="policy_escalate",
                            reason=exc.code or "COMPENSATION_TOOL_REJECTED",
                        )
                        return build_result()

                    transition_and_log(
                        ExecutionState.COMPENSATING,
                        event="policy_approved_compensate",
                        reason=decision.reason_code,
                    )
                    compensation_attempted = True
                    comp_started_at = self._utc_now()
                    comp_attempt_id = f"{execution_id}-comp-1"
                    comp_request = ToolInvocationRequest(
                        execution_id=execution_id,
                        attempt_id=comp_attempt_id,
                        tool_name=comp_tool_name,
                        idempotency_key=_compensation_idempotency_key(reserved_key),
                        parameters=contract.parameters,
                    )
                    try:
                        comp_obs = comp_adapter.execute(comp_request)
                    except Exception as exc:
                        comp_obs = ToolObservation(
                            attempt_id=comp_attempt_id,
                            tool_name=comp_tool_name,
                            reported_status="ERROR",
                            error_code=type(exc).__name__[:128],
                            started_at=comp_started_at,
                            ended_at=max(comp_started_at, self._utc_now()),
                            is_proof=False,
                        )
                    append_event(
                        "COMPENSATION_DISPATCH",
                        {
                            "tool_name": comp_tool_name,
                            "attempt_id": comp_obs.attempt_id,
                            "reported_status": comp_obs.reported_status,
                            "error_code": comp_obs.error_code,
                            "is_proof": False,
                        },
                    )

                    comp_ver = self._verifier.verify_compensation_postconditions(
                        execution_id=execution_id,
                        attempt_number=sm.attempt_count,
                        contract=contract,
                        entity_id=compensation_entity_id or entity_id,
                        attempt_started_at=comp_started_at,
                    )
                    last_verification = comp_ver
                    append_event(
                        "VERIFICATION_COMPLETED",
                        _verification_payload("COMPENSATION_POSTCONDITION", comp_ver),
                    )
                    if comp_ver.verdict == VerificationVerdict.VERIFIED:
                        update_reserved_status("FAILED")
                        transition_and_log(
                            ExecutionState.COMPENSATED,
                            event="compensation_postcondition_verified",
                            reason=comp_ver.reason_code,
                        )
                        return build_result()

                    update_reserved_status("INDETERMINATE")
                    transition_and_log(
                        ExecutionState.ESCALATED,
                        event="compensation_failed_or_indeterminate",
                        reason=comp_ver.reason_code,
                    )
                    return build_result()

                # Defensive fallback for unexpected action types (fail closed).
                update_reserved_status("INDETERMINATE")
                transition_and_log(
                    ExecutionState.ESCALATED,
                    event="policy_escalate",
                    reason=decision.reason_code,
                )
                return build_result()


__all__ = [
    "ExecutionRunResult",
    "ExecutionRunner",
]
