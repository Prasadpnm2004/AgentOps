"""Deterministic recovery policy engine tests (POL-000..005c, invariants, backoff, purity)."""

from __future__ import annotations

import ast
import math
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal, cast

import pytest

from agentops import recovery
from agentops.contracts import (
    ConditionEvaluationResult,
    ConditionKind,
    ConditionSpec,
    ContractValidationError,
    Equals,
    ExecutionState,
    FieldRef,
    IdempotencyStrategy,
    InvalidStateTransitionError,
    LiteralValue,
    RecoveryActionType,
    RecoveryDecision,
    RiskLevel,
    SideEffectClass,
    TaskContract,
    ToolObservation,
    TriBool,
    VerificationResult,
    VerificationVerdict,
)
from agentops.execution import ALLOWED_TRANSITIONS
from agentops.recovery import RecoveryContext, RecoveryPolicyConfig, RecoveryPolicyEngine, policy

_T0 = datetime(2026, 12, 25, 13, 0, 0, tzinfo=UTC)


def _postcondition(condition_id: str = "post_1") -> ConditionSpec:
    return ConditionSpec(
        condition_id=condition_id,
        kind=ConditionKind.POSTCONDITION,
        description="Status settled",
        predicate=Equals(
            left=FieldRef(source_id="ledger", path=("status",)),
            right=LiteralValue(value="SETTLED"),
        ),
    )


def _comp_postcondition() -> ConditionSpec:
    return ConditionSpec(
        condition_id="comp_1",
        kind=ConditionKind.COMPENSATION_POSTCONDITION,
        description="Refund settled",
        predicate=Equals(
            left=FieldRef(source_id="ledger", path=("refunded",)),
            right=LiteralValue(value=True),
        ),
    )


def _contract(
    *,
    side_effect_class: SideEffectClass = SideEffectClass.IDEMPOTENT_WRITE,
    risk_level: RiskLevel = RiskLevel.LOW,
    idempotency_strategy: IdempotencyStrategy = IdempotencyStrategy.IDEMPOTENCY_KEY,
    requires_human_approval: bool = False,
    max_attempts: int = 3,
    max_reverify_attempts: int = 3,
    max_elapsed_seconds: float = 300.0,
) -> TaskContract:
    sources = () if side_effect_class == SideEffectClass.READ_ONLY else ("ledger",)
    posts = () if side_effect_class == SideEffectClass.READ_ONLY else (_postcondition(),)
    comp_tool = (
        "billing.refund" if idempotency_strategy == IdempotencyStrategy.COMPENSATABLE else None
    )
    comp_posts = (
        (_comp_postcondition(),)
        if idempotency_strategy == IdempotencyStrategy.COMPENSATABLE
        else ()
    )
    return TaskContract(
        contract_id="ctr_1",
        task_name="Billing op",
        tool_name="billing.op",
        side_effect_class=side_effect_class,
        risk_level=risk_level,
        idempotency_strategy=idempotency_strategy,
        requires_human_approval=requires_human_approval,
        allowed_evidence_sources=sources,
        required_postconditions=posts,
        compensation_tool_name=comp_tool,
        compensation_postconditions=comp_posts,
        max_attempts=max_attempts,
        max_reverify_attempts=max_reverify_attempts,
        max_elapsed_seconds=max_elapsed_seconds,
    )


def _verification(
    *,
    verdict: VerificationVerdict,
    reason_code: str,
    verifier_error: str | None = None,
    execution_id: str = "exec_1",
    condition_outcome: TriBool | None = None,
) -> VerificationResult:
    if condition_outcome is None:
        if verdict == VerificationVerdict.VERIFIED:
            condition_outcome = TriBool.TRUE
        elif verdict == VerificationVerdict.FAILED:
            condition_outcome = TriBool.FALSE
        else:
            condition_outcome = TriBool.UNKNOWN
    return VerificationResult(
        execution_id=execution_id,
        attempt_number=1,
        verdict=verdict,
        reason_code=reason_code,
        condition_results=(
            ConditionEvaluationResult(
                condition_id="post_1",
                outcome=condition_outcome,
                reason_code=reason_code,
            ),
        ),
        evidence_coverage=1.0 if verdict != VerificationVerdict.INDETERMINATE else 0.0,
        evaluated_at=_T0 + timedelta(seconds=1),
        verifier_error=verifier_error,
    )


def _observation(
    reported_status: Literal[
        "SUCCESS", "FAILURE", "TIMEOUT", "ERROR", "ASYNC_ACCEPTED"
    ] = "SUCCESS",
) -> ToolObservation:
    return ToolObservation(
        attempt_id="att_1",
        tool_name="billing.op",
        reported_status=reported_status,
        started_at=_T0,
        ended_at=_T0 + timedelta(seconds=1),
    )


def _assert_legal(context: RecoveryContext, decision: RecoveryDecision) -> RecoveryDecision:
    assert decision.next_state in ALLOWED_TRANSITIONS[context.current_state]
    return decision


def test_pol001_pol002_and_pol003_precedence_and_exhaustion() -> None:
    """Verify POL-001 complete, POL-002 fail-closed escalation, and POL-003 conflict flow."""
    engine = RecoveryPolicyEngine()
    ctr = _contract(max_attempts=5, max_reverify_attempts=2, max_elapsed_seconds=120.0)

    # POL-001: VERIFIED from VERIFYING -> COMPLETE / VERIFIED.
    ctx_ok = RecoveryContext(
        execution_id="exec_1",
        contract=ctr,
        current_state=ExecutionState.VERIFYING,
        attempt_count=1,
        reverify_count=0,
        elapsed_seconds=5.0,
        has_valid_idempotency_key=True,
        verification=_verification(verdict=VerificationVerdict.VERIFIED, reason_code="ALL_TRUE"),
        observation=_observation("SUCCESS"),
    )
    d_ok = _assert_legal(ctx_ok, engine.decide(ctx_ok))
    assert (d_ok.action, d_ok.next_state, d_ok.policy_rule_id, d_ok.reason_code) == (
        RecoveryActionType.COMPLETE,
        ExecutionState.VERIFIED,
        "POL-001",
        "VERIFIED_SUCCESS",
    )
    assert d_ok.delay_seconds == 0.0
    assert d_ok.requires_approval is False

    # POL-002: VERIFIER_ERROR escalates immediately even with abundant budgets remaining.
    for reason, verr in (("VERIFIER_ERROR", "clock crashed"), ("VERIFIER_ERROR", None)):
        ctx_err = RecoveryContext(
            execution_id="exec_1",
            contract=ctr,
            current_state=ExecutionState.VERIFYING,
            attempt_count=1,
            reverify_count=0,
            elapsed_seconds=1.0,
            has_valid_idempotency_key=True,
            verification=_verification(
                verdict=VerificationVerdict.INDETERMINATE,
                reason_code=reason,
                verifier_error=verr,
            ),
        )
        d_err = _assert_legal(ctx_err, engine.decide(ctx_err))
        assert (d_err.action, d_err.next_state, d_err.policy_rule_id, d_err.reason_code) == (
            RecoveryActionType.ESCALATE,
            ExecutionState.ESCALATED,
            "POL-002",
            "VERIFIER_ERROR_ESCALATED",
        )
        assert d_err.delay_seconds == 0.0
        assert d_err.requires_approval is False

    # POL-003: CONTRADICTORY_EVIDENCE -> WAIT_AND_REVERIFY while budget/deadline remain,
    # then ESCALATE immediately (never auto-retry!).
    ctx_conf_wait = RecoveryContext(
        execution_id="exec_1",
        contract=ctr,
        current_state=ExecutionState.INDETERMINATE,
        attempt_count=1,
        reverify_count=1,
        elapsed_seconds=10.0,
        has_valid_idempotency_key=True,
        verification=_verification(
            verdict=VerificationVerdict.INDETERMINATE,
            reason_code="CONTRADICTORY_EVIDENCE",
        ),
    )
    d_conf_wait = _assert_legal(ctx_conf_wait, engine.decide(ctx_conf_wait))
    assert (
        d_conf_wait.action,
        d_conf_wait.next_state,
        d_conf_wait.policy_rule_id,
        d_conf_wait.reason_code,
        d_conf_wait.delay_seconds,
    ) == (
        RecoveryActionType.WAIT_AND_REVERIFY,
        ExecutionState.WAIT_REVERIFY,
        "POL-003",
        "REVERIFY_CONFLICT",
        2.0,
    )

    for rev_count, elapsed in ((2, 10.0), (0, 121.0)):
        ctx_conf_esc = RecoveryContext(
            execution_id="exec_1",
            contract=ctr,
            current_state=ExecutionState.VERIFYING,
            attempt_count=1,
            reverify_count=rev_count,
            elapsed_seconds=elapsed,
            has_valid_idempotency_key=True,
            verification=_verification(
                verdict=VerificationVerdict.INDETERMINATE,
                reason_code="CONTRADICTORY_EVIDENCE",
            ),
        )
        d_conf_esc = _assert_legal(ctx_conf_esc, engine.decide(ctx_conf_esc))
        assert (
            d_conf_esc.action,
            d_conf_esc.next_state,
            d_conf_esc.policy_rule_id,
            d_conf_esc.reason_code,
        ) == (
            RecoveryActionType.ESCALATE,
            ExecutionState.ESCALATED,
            "POL-003",
            "CONFLICT_ESCALATED",
        )


def test_pol004_indeterminate_reverify_safe_retry_and_escalation_matrix() -> None:
    """Verify POL-004a/b/c, INV-04 non-blind-retry, INV-05 key requirement, and INV-08."""
    engine = RecoveryPolicyEngine()
    ver_unknown = _verification(
        verdict=VerificationVerdict.INDETERMINATE,
        reason_code="MISSING_EVIDENCE",
    )

    # POL-004a: TIMEOUT / ASYNC_ACCEPTED / missing evidence wait-and-reverify first (never retry).
    for status in ("TIMEOUT", "ASYNC_ACCEPTED"):
        ctr = _contract(max_attempts=3, max_reverify_attempts=2)
        ctx = RecoveryContext(
            execution_id="exec_1",
            contract=ctr,
            current_state=ExecutionState.VERIFYING,
            attempt_count=1,
            reverify_count=0,
            elapsed_seconds=2.0,
            has_valid_idempotency_key=True,
            verification=ver_unknown,
            observation=_observation(status),
        )
        d = _assert_legal(ctx, engine.decide(ctx))
        assert (d.action, d.next_state, d.policy_rule_id, d.reason_code, d.delay_seconds) == (
            RecoveryActionType.WAIT_AND_REVERIFY,
            ExecutionState.WAIT_REVERIFY,
            "POL-004a",
            "INDETERMINATE_WAIT_REVERIFY",
            1.0,
        )

    # Reverify exhausted -> RETRY permitted ONLY for READ_ONLY or keyed IDEMPOTENT/NATURAL_UNIQUE.
    for se, strat, risk, human, has_key in (
        (
            SideEffectClass.READ_ONLY,
            IdempotencyStrategy.NOT_APPLICABLE,
            RiskLevel.LOW,
            False,
            False,
        ),
        (
            SideEffectClass.IDEMPOTENT_WRITE,
            IdempotencyStrategy.IDEMPOTENCY_KEY,
            RiskLevel.LOW,
            False,
            True,
        ),
        (
            SideEffectClass.IDEMPOTENT_WRITE,
            IdempotencyStrategy.NATURAL_UNIQUE_KEY,
            RiskLevel.HIGH,
            True,
            True,
        ),
    ):
        ctr = _contract(
            side_effect_class=se,
            risk_level=risk,
            idempotency_strategy=strat,
            requires_human_approval=human,
            max_attempts=3,
            max_reverify_attempts=1,
        )
        ctx = RecoveryContext(
            execution_id="exec_1",
            contract=ctr,
            current_state=ExecutionState.INDETERMINATE,
            attempt_count=1,
            reverify_count=1,
            elapsed_seconds=5.0,
            has_valid_idempotency_key=has_key,
            verification=ver_unknown,
        )
        d = _assert_legal(ctx, engine.decide(ctx))
        assert (d.action, d.next_state, d.policy_rule_id, d.reason_code, d.delay_seconds) == (
            RecoveryActionType.RETRY,
            ExecutionState.RETRY_SCHEDULED,
            "POL-004b",
            "INDETERMINATE_IDEMPOTENT_RETRY",
            1.0,
        )
        assert d.requires_approval is human

    # Reverify exhausted -> ESCALATE when unkeyed, COMPENSATABLE, NONE_REQUIRES_APPROVAL,
    # NON_IDEMPOTENT_WRITE, or EXTERNAL_IRREVERSIBLE.
    unsafe_cases = [
        (
            SideEffectClass.IDEMPOTENT_WRITE,
            IdempotencyStrategy.IDEMPOTENCY_KEY,
            RiskLevel.LOW,
            False,
            False,  # missing key -> INV-04 / INV-05
        ),
        (
            SideEffectClass.NON_IDEMPOTENT_WRITE,
            IdempotencyStrategy.COMPENSATABLE,
            RiskLevel.LOW,
            False,
            True,
        ),
        (
            SideEffectClass.NON_IDEMPOTENT_WRITE,
            IdempotencyStrategy.NONE_REQUIRES_APPROVAL,
            RiskLevel.MEDIUM,
            True,
            True,
        ),
        (
            SideEffectClass.EXTERNAL_IRREVERSIBLE,
            IdempotencyStrategy.IDEMPOTENCY_KEY,
            RiskLevel.CRITICAL,
            True,
            True,  # EXTERNAL_IRREVERSIBLE NEVER auto-retries!
        ),
        (
            SideEffectClass.EXTERNAL_IRREVERSIBLE,
            IdempotencyStrategy.COMPENSATABLE,
            RiskLevel.HIGH,
            True,
            True,
        ),
    ]
    for se, strat, risk, human, has_key in unsafe_cases:
        ctr = _contract(
            side_effect_class=se,
            risk_level=risk,
            idempotency_strategy=strat,
            requires_human_approval=human,
            max_attempts=3,
            max_reverify_attempts=1,
        )
        ctx = RecoveryContext(
            execution_id="exec_1",
            contract=ctr,
            current_state=ExecutionState.VERIFYING,
            attempt_count=1,
            reverify_count=1,
            elapsed_seconds=5.0,
            has_valid_idempotency_key=has_key,
            verification=ver_unknown,
        )
        d = _assert_legal(ctx, engine.decide(ctx))
        assert (d.action, d.next_state, d.policy_rule_id, d.reason_code) == (
            RecoveryActionType.ESCALATE,
            ExecutionState.ESCALATED,
            "POL-004c",
            "INDETERMINATE_UNSAFE_TO_RETRY",
        )

    # Attempts exhausted or deadline exceeded -> POL-004c ESCALATE.
    ctr_safe = _contract(max_attempts=2, max_reverify_attempts=1, max_elapsed_seconds=10.0)
    for att, rev, elapsed in ((2, 1, 5.0), (1, 0, 10.1)):
        ctx_done = RecoveryContext(
            execution_id="exec_1",
            contract=ctr_safe,
            current_state=ExecutionState.INDETERMINATE,
            attempt_count=att,
            reverify_count=rev,
            elapsed_seconds=elapsed,
            has_valid_idempotency_key=True,
            verification=ver_unknown,
        )
        d_done = _assert_legal(ctx_done, engine.decide(ctx_done))
        assert d_done.action == RecoveryActionType.ESCALATE
        assert d_done.policy_rule_id == "POL-004c"


def test_pol005_failed_compensation_retry_and_terminal_fail_matrix() -> None:
    """Verify POL-005a (KI-017 approval), POL-005b safe retry + false-success, and POL-005c FAIL."""
    engine = RecoveryPolicyEngine()
    ver_failed = _verification(verdict=VerificationVerdict.FAILED, reason_code="EQ_FALSE")

    # POL-005a: COMPENSATABLE sets requires_approval=contract.requires_human_approval (KI-017).
    for risk, human in ((RiskLevel.LOW, False), (RiskLevel.HIGH, True)):
        ctr_comp = _contract(
            side_effect_class=SideEffectClass.NON_IDEMPOTENT_WRITE,
            risk_level=risk,
            idempotency_strategy=IdempotencyStrategy.COMPENSATABLE,
            requires_human_approval=human,
        )
        ctx_comp = RecoveryContext(
            execution_id="exec_1",
            contract=ctr_comp,
            current_state=ExecutionState.VERIFYING,
            attempt_count=1,
            reverify_count=0,
            elapsed_seconds=15.0,
            has_valid_idempotency_key=False,
            verification=ver_failed,
        )
        d_comp = _assert_legal(ctx_comp, engine.decide(ctx_comp))
        assert (
            d_comp.action,
            d_comp.next_state,
            d_comp.policy_rule_id,
            d_comp.reason_code,
            d_comp.requires_approval,
        ) == (
            RecoveryActionType.COMPENSATE,
            ExecutionState.COMPENSATING,
            "POL-005a",
            "FAILED_COMPENSATE",
            human,
        )

    # False success: tool reported_status="SUCCESS" with verdict=FAILED still obeys policy.
    ctr_safe = _contract(
        side_effect_class=SideEffectClass.IDEMPOTENT_WRITE,
        idempotency_strategy=IdempotencyStrategy.IDEMPOTENCY_KEY,
        max_attempts=3,
    )
    ctx_retry = RecoveryContext(
        execution_id="exec_1",
        contract=ctr_safe,
        current_state=ExecutionState.VERIFYING,
        attempt_count=1,
        reverify_count=0,
        elapsed_seconds=4.0,
        has_valid_idempotency_key=True,
        verification=ver_failed,
        observation=_observation("SUCCESS"),
    )
    d_retry = _assert_legal(ctx_retry, engine.decide(ctx_retry))
    assert (d_retry.action, d_retry.next_state, d_retry.policy_rule_id, d_retry.reason_code) == (
        RecoveryActionType.RETRY,
        ExecutionState.RETRY_SCHEDULED,
        "POL-005b",
        "FAILED_SAFE_RETRY",
    )

    # POL-005c: EXTERNAL_IRREVERSIBLE, NONE_REQUIRES_APPROVAL, missing key, or exhausted -> FAIL.
    fail_cases = [
        (
            _contract(
                side_effect_class=SideEffectClass.EXTERNAL_IRREVERSIBLE,
                risk_level=RiskLevel.CRITICAL,
                idempotency_strategy=IdempotencyStrategy.IDEMPOTENCY_KEY,
                requires_human_approval=True,
                max_attempts=3,
            ),
            1,
            5.0,
            True,
        ),
        (
            _contract(
                side_effect_class=SideEffectClass.NON_IDEMPOTENT_WRITE,
                risk_level=RiskLevel.MEDIUM,
                idempotency_strategy=IdempotencyStrategy.NONE_REQUIRES_APPROVAL,
                requires_human_approval=True,
                max_attempts=3,
            ),
            1,
            5.0,
            True,
        ),
        (_contract(max_attempts=3), 1, 5.0, False),  # missing idempotency key
        (_contract(max_attempts=2), 2, 5.0, True),  # attempts exhausted
        (_contract(max_attempts=3, max_elapsed_seconds=10.0), 1, 10.5, True),  # past deadline
    ]
    for ctr_fail, att, elapsed, has_key in fail_cases:
        ctx_fail = RecoveryContext(
            execution_id="exec_1",
            contract=ctr_fail,
            current_state=ExecutionState.VERIFYING,
            attempt_count=att,
            reverify_count=0,
            elapsed_seconds=elapsed,
            has_valid_idempotency_key=has_key,
            verification=ver_failed,
            observation=_observation("SUCCESS"),
        )
        d_fail = _assert_legal(ctx_fail, engine.decide(ctx_fail))
        assert (d_fail.action, d_fail.next_state, d_fail.policy_rule_id, d_fail.reason_code) == (
            RecoveryActionType.FAIL,
            ExecutionState.FAILED,
            "POL-005c",
            "FAILED_NO_RECOVERY",
        )


def test_pol000_indeterminate_state_mismatched_verdicts_and_allow_reverify_ablation() -> None:
    """Verify POL-000 blocks illegal INDETERMINATE->VERIFIED/FAILED and allow_reverify=False."""
    engine = RecoveryPolicyEngine()
    ctr = _contract(max_attempts=3, max_reverify_attempts=3)

    for bad_verdict, expected_reason in (
        (VerificationVerdict.VERIFIED, "INVALID_STATE_FOR_VERIFIED"),
        (VerificationVerdict.FAILED, "INVALID_STATE_FOR_FAILED"),
    ):
        ctx = RecoveryContext(
            execution_id="exec_1",
            contract=ctr,
            current_state=ExecutionState.INDETERMINATE,
            attempt_count=1,
            reverify_count=0,
            elapsed_seconds=2.0,
            has_valid_idempotency_key=True,
            verification=_verification(verdict=bad_verdict, reason_code="TEST"),
        )
        d = _assert_legal(ctx, engine.decide(ctx))
        assert (d.action, d.next_state, d.policy_rule_id, d.reason_code) == (
            RecoveryActionType.ESCALATE,
            ExecutionState.ESCALATED,
            "POL-000",
            expected_reason,
        )

    # Ablation flag allow_reverify=False skips POL-003/POL-004a reverify waits cleanly.
    no_rev_engine = RecoveryPolicyEngine(RecoveryPolicyConfig(allow_reverify=False))
    ctx_conf = RecoveryContext(
        execution_id="exec_1",
        contract=ctr,
        current_state=ExecutionState.VERIFYING,
        attempt_count=1,
        reverify_count=0,
        elapsed_seconds=1.0,
        has_valid_idempotency_key=True,
        verification=_verification(
            verdict=VerificationVerdict.INDETERMINATE,
            reason_code="CONTRADICTORY_EVIDENCE",
        ),
    )
    d_conf = _assert_legal(ctx_conf, no_rev_engine.decide(ctx_conf))
    assert (d_conf.policy_rule_id, d_conf.action) == ("POL-003", RecoveryActionType.ESCALATE)

    ctx_ind = RecoveryContext(
        execution_id="exec_1",
        contract=ctr,
        current_state=ExecutionState.VERIFYING,
        attempt_count=1,
        reverify_count=0,
        elapsed_seconds=1.0,
        has_valid_idempotency_key=True,
        verification=_verification(
            verdict=VerificationVerdict.INDETERMINATE,
            reason_code="MISSING_EVIDENCE",
        ),
    )
    d_ind = _assert_legal(ctx_ind, no_rev_engine.decide(ctx_ind))
    assert (d_ind.policy_rule_id, d_ind.action) == ("POL-004b", RecoveryActionType.RETRY)


def test_exponential_backoff_overflow_guard_and_deadline_clamping() -> None:
    """Verify backoff progression, overflow protection at count=1000, and deadline clamp."""
    cfg = RecoveryPolicyConfig(
        base_reverify_delay_seconds=2.0,
        max_reverify_delay_seconds=10.0,
        base_retry_delay_seconds=3.0,
        max_retry_delay_seconds=20.0,
    )
    engine = RecoveryPolicyEngine(cfg)
    assert engine.config == cfg

    ctr = _contract(max_attempts=5, max_reverify_attempts=10, max_elapsed_seconds=100.0)
    ver_ind = _verification(
        verdict=VerificationVerdict.INDETERMINATE, reason_code="MISSING_EVIDENCE"
    )
    ver_fail = _verification(verdict=VerificationVerdict.FAILED, reason_code="EQ_FALSE")

    # Reverify delays: 2 * 2^0=2, 2 * 2^1=4, 2 * 2^2=8, 2 * 2^3=16 -> capped at 10.
    observed_rev_delays = []
    for rev in range(4):
        d = engine.decide(
            RecoveryContext(
                execution_id="exec_1",
                contract=ctr,
                current_state=ExecutionState.VERIFYING,
                attempt_count=1,
                reverify_count=rev,
                elapsed_seconds=1.0,
                has_valid_idempotency_key=True,
                verification=ver_ind,
            )
        )
        observed_rev_delays.append(d.delay_seconds)
    assert observed_rev_delays == [2.0, 4.0, 8.0, 10.0]

    # Retry delays: attempt_count=1 -> 3*2^0=3, 2 -> 6, 3 -> 12, 4 -> capped at 20.
    observed_retry_delays = []
    for att in range(1, 5):
        d = engine.decide(
            RecoveryContext(
                execution_id="exec_1",
                contract=ctr,
                current_state=ExecutionState.VERIFYING,
                attempt_count=att,
                reverify_count=0,
                elapsed_seconds=1.0,
                has_valid_idempotency_key=True,
                verification=ver_fail,
            )
        )
        observed_retry_delays.append(d.delay_seconds)
    assert observed_retry_delays == [3.0, 6.0, 12.0, 20.0]

    # Deadline clamping near max_elapsed_seconds (including exact boundary elapsed == max).
    d_clamped = engine.decide(
        RecoveryContext(
            execution_id="exec_1",
            contract=ctr,
            current_state=ExecutionState.VERIFYING,
            attempt_count=1,
            reverify_count=2,  # raw 8.0, remaining 1.5
            elapsed_seconds=98.5,
            has_valid_idempotency_key=True,
            verification=ver_ind,
        )
    )
    assert d_clamped.delay_seconds == pytest.approx(1.5)

    d_exact_edge = engine.decide(
        RecoveryContext(
            execution_id="exec_1",
            contract=ctr,
            current_state=ExecutionState.VERIFYING,
            attempt_count=1,
            reverify_count=0,
            elapsed_seconds=100.0,
            has_valid_idempotency_key=True,
            verification=ver_ind,
        )
    )
    assert d_exact_edge.delay_seconds == 0.0

    # Overflow guard: huge reverify_count/attempt_count (1000) never raises OverflowError.
    huge_ctr = TaskContract.model_construct(
        **{**ctr.model_dump(), "max_reverify_attempts": 2000, "max_attempts": 2000}
    )
    d_huge_rev = engine.decide(
        RecoveryContext(
            execution_id="exec_1",
            contract=huge_ctr,
            current_state=ExecutionState.VERIFYING,
            attempt_count=1,
            reverify_count=1000,
            elapsed_seconds=1.0,
            has_valid_idempotency_key=True,
            verification=ver_ind,
        )
    )
    assert d_huge_rev.delay_seconds == 10.0

    d_huge_retry = engine.decide(
        RecoveryContext(
            execution_id="exec_1",
            contract=huge_ctr,
            current_state=ExecutionState.VERIFYING,
            attempt_count=1000,
            reverify_count=0,
            elapsed_seconds=1.0,
            has_valid_idempotency_key=True,
            verification=ver_fail,
        )
    )
    assert d_huge_retry.delay_seconds == 20.0

    # Zero-base / zero-cap fast config works cleanly even with count=1000.
    zero_engine = RecoveryPolicyEngine(
        RecoveryPolicyConfig(base_reverify_delay_seconds=0.0, max_reverify_delay_seconds=5.0)
    )
    d_zero = zero_engine.decide(
        RecoveryContext(
            execution_id="exec_1",
            contract=huge_ctr,
            current_state=ExecutionState.VERIFYING,
            attempt_count=1,
            reverify_count=1000,
            elapsed_seconds=1.0,
            has_valid_idempotency_key=True,
            verification=ver_ind,
        )
    )
    assert d_zero.delay_seconds == 0.0


def test_validation_guards_on_config_states_and_context() -> None:
    """Verify config errors, UNSUPPORTED_POLICY_STATE, and INVALID_RECOVERY_CONTEXT guards."""
    bad_configs: list[dict[str, Any]] = [
        {"base_reverify_delay_seconds": -0.1},
        {"max_reverify_delay_seconds": 0.5, "base_reverify_delay_seconds": 1.0},
        {"base_retry_delay_seconds": math.nan},
        {"max_retry_delay_seconds": math.inf},
        {"base_retry_delay_seconds": True},
        {"allow_reverify": 1},
    ]
    for kwargs in bad_configs:
        with pytest.raises(ContractValidationError) as cfg_exc:
            RecoveryPolicyConfig(**kwargs)
        assert cfg_exc.value.code == "INVALID_POLICY_CONFIG"

    with pytest.raises(ContractValidationError) as eng_exc:
        RecoveryPolicyEngine(cast(Any, "invalid"))
    assert eng_exc.value.code == "INVALID_POLICY_CONFIG"

    engine = RecoveryPolicyEngine()
    ctr = _contract()
    ver = _verification(verdict=VerificationVerdict.VERIFIED, reason_code="OK")

    with pytest.raises(ContractValidationError) as bad_ctx_type:
        engine.decide(cast(Any, "not_a_context"))
    assert bad_ctx_type.value.code == "INVALID_RECOVERY_CONTEXT"

    for bad_state in (
        ExecutionState.PENDING,
        ExecutionState.PRECHECK,
        ExecutionState.AWAITING_APPROVAL,
        ExecutionState.DISPATCHING,
        ExecutionState.VERIFIED,
        ExecutionState.FAILED,
        ExecutionState.RETRY_SCHEDULED,
        ExecutionState.WAIT_REVERIFY,
        ExecutionState.COMPENSATING,
        ExecutionState.COMPENSATED,
        ExecutionState.ESCALATED,
        ExecutionState.ABORTED,
    ):
        with pytest.raises(InvalidStateTransitionError) as state_exc:
            engine.decide(
                RecoveryContext(
                    execution_id="exec_1",
                    contract=ctr,
                    current_state=bad_state,
                    attempt_count=1,
                    reverify_count=0,
                    elapsed_seconds=1.0,
                    has_valid_idempotency_key=True,
                    verification=ver,
                )
            )
        assert state_exc.value.code == "UNSUPPORTED_POLICY_STATE"

    invalid_contexts = [
        RecoveryContext(
            execution_id="exec_1",
            contract=ctr,
            current_state=ExecutionState.VERIFYING,
            attempt_count=1,
            reverify_count=0,
            elapsed_seconds=1.0,
            has_valid_idempotency_key=True,
            verification=_verification(
                verdict=VerificationVerdict.VERIFIED, reason_code="OK", execution_id="exec_other"
            ),
        ),
        RecoveryContext(
            execution_id="__bad",
            contract=ctr,
            current_state=ExecutionState.VERIFYING,
            attempt_count=1,
            reverify_count=0,
            elapsed_seconds=1.0,
            has_valid_idempotency_key=True,
            verification=ver,
        ),
        RecoveryContext(
            execution_id="exec_1",
            contract=cast(Any, "bad"),
            current_state=ExecutionState.VERIFYING,
            attempt_count=1,
            reverify_count=0,
            elapsed_seconds=1.0,
            has_valid_idempotency_key=True,
            verification=ver,
        ),
        RecoveryContext(
            execution_id="exec_1",
            contract=ctr,
            current_state=ExecutionState.VERIFYING,
            attempt_count=1,
            reverify_count=0,
            elapsed_seconds=1.0,
            has_valid_idempotency_key=True,
            verification=cast(Any, "bad"),
        ),
        RecoveryContext(
            execution_id="exec_1",
            contract=ctr,
            current_state=ExecutionState.VERIFYING,
            attempt_count=-1,
            reverify_count=0,
            elapsed_seconds=1.0,
            has_valid_idempotency_key=True,
            verification=ver,
        ),
        RecoveryContext(
            execution_id="exec_1",
            contract=ctr,
            current_state=ExecutionState.VERIFYING,
            attempt_count=cast(Any, True),
            reverify_count=0,
            elapsed_seconds=1.0,
            has_valid_idempotency_key=True,
            verification=ver,
        ),
        RecoveryContext(
            execution_id="exec_1",
            contract=ctr,
            current_state=ExecutionState.VERIFYING,
            attempt_count=1,
            reverify_count=-1,
            elapsed_seconds=1.0,
            has_valid_idempotency_key=True,
            verification=ver,
        ),
        RecoveryContext(
            execution_id="exec_1",
            contract=ctr,
            current_state=ExecutionState.VERIFYING,
            attempt_count=1,
            reverify_count=0,
            elapsed_seconds=-0.1,
            has_valid_idempotency_key=True,
            verification=ver,
        ),
        RecoveryContext(
            execution_id="exec_1",
            contract=ctr,
            current_state=ExecutionState.VERIFYING,
            attempt_count=1,
            reverify_count=0,
            elapsed_seconds=math.nan,
            has_valid_idempotency_key=True,
            verification=ver,
        ),
        RecoveryContext(
            execution_id="exec_1",
            contract=ctr,
            current_state=ExecutionState.VERIFYING,
            attempt_count=1,
            reverify_count=0,
            elapsed_seconds=cast(Any, True),
            has_valid_idempotency_key=True,
            verification=ver,
        ),
        RecoveryContext(
            execution_id="exec_1",
            contract=ctr,
            current_state=ExecutionState.VERIFYING,
            attempt_count=1,
            reverify_count=0,
            elapsed_seconds=1.0,
            has_valid_idempotency_key=cast(Any, "yes"),
            verification=ver,
        ),
        RecoveryContext(
            execution_id="exec_1",
            contract=ctr,
            current_state=ExecutionState.VERIFYING,
            attempt_count=1,
            reverify_count=0,
            elapsed_seconds=1.0,
            has_valid_idempotency_key=True,
            verification=ver,
            observation=cast(Any, "bad_obs"),
        ),
    ]
    for bad_ctx in invalid_contexts:
        with pytest.raises(ContractValidationError) as ctx_exc:
            engine.decide(bad_ctx)
        assert ctx_exc.value.code == "INVALID_RECOVERY_CONTEXT"


def test_determinism_package_purity_and_public_exports() -> None:
    """Verify deterministic repeatability, pure imports, no collapse_unknown, and __all__."""
    expected_policy_exports = {"RecoveryContext", "RecoveryPolicyConfig", "RecoveryPolicyEngine"}
    assert expected_policy_exports.issubset(set(recovery.__all__))
    assert set(policy.__all__) == expected_policy_exports
    assert not hasattr(RecoveryPolicyConfig(), "collapse_unknown")

    engine = RecoveryPolicyEngine()
    ctx = RecoveryContext(
        execution_id="exec_1",
        contract=_contract(max_attempts=3, max_reverify_attempts=2),
        current_state=ExecutionState.VERIFYING,
        attempt_count=1,
        reverify_count=1,
        elapsed_seconds=4.5,
        has_valid_idempotency_key=True,
        verification=_verification(
            verdict=VerificationVerdict.INDETERMINATE, reason_code="STALE_EVIDENCE"
        ),
        observation=_observation("TIMEOUT"),
    )
    first = engine.decide(ctx)
    second = engine.decide(ctx)
    assert first == second

    allowed_stdlib = {"__future__", "dataclasses", "math"}
    forbidden_names = {"eval", "exec", "open", "compile"}
    pkg_dir = Path(__file__).resolve().parent.parent / "src" / "agentops" / "recovery"
    for py_file in (pkg_dir / "policy.py",):
        source = py_file.read_text(encoding="utf-8")
        assert "collapse_unknown" not in source
        assert "pydantic.v1" not in source
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name in allowed_stdlib
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                root = node.module.split(".", 1)[0]
                if root == "agentops":
                    assert node.module in (
                        "agentops.contracts",
                        "agentops.execution",
                        "agentops.recovery.policy",
                    )
                else:
                    assert node.module in allowed_stdlib
            elif isinstance(node, ast.Name) and node.id in forbidden_names:
                raise AssertionError(f"Forbidden builtin {node.id!r} in {py_file}")
