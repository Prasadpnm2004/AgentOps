"""Versioned deterministic generator for all 12 scenario families (dev & held_out)."""

from __future__ import annotations

import random
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Literal

from agentops.contracts import (
    ApprovalRecord,
    ConditionKind,
    ConditionSpec,
    ContractValidationError,
    Equals,
    EvidenceSourceType,
    FieldRef,
    IdempotencyStrategy,
    LiteralValue,
    RiskLevel,
    SideEffectClass,
    TaskContract,
    compute_sha256_hex,
    compute_target_fingerprint,
)
from agentops.simulator.world import (
    AttemptFaultSpec,
    EvidenceFaultMode,
    ScenarioFamily,
    ScenarioRequestSpec,
    ScenarioSpec,
)

SCENARIO_SET_VERSION: str = "1.0.0"

_BASE_TIME = datetime(2026, 12, 25, 16, 0, 0, tzinfo=UTC)


def _settled_postcondition(source_id: str) -> ConditionSpec:
    return ConditionSpec(
        condition_id="post_settled",
        kind=ConditionKind.POSTCONDITION,
        description="Ledger status is SETTLED",
        predicate=Equals(
            left=FieldRef(source_id=source_id, path=("status",)),
            right=LiteralValue(value="SETTLED"),
        ),
        max_evidence_age_seconds=60.0,
        allow_pre_existing_evidence=False,
    )


def _partial_postconditions(source_id: str) -> tuple[ConditionSpec, ...]:
    return (
        ConditionSpec(
            condition_id="post_debit_committed",
            kind=ConditionKind.POSTCONDITION,
            description="Source debit committed",
            predicate=Equals(
                left=FieldRef(source_id=source_id, path=("debit_status",)),
                right=LiteralValue(value="COMMITTED"),
            ),
            max_evidence_age_seconds=60.0,
            allow_pre_existing_evidence=False,
        ),
        ConditionSpec(
            condition_id="post_credit_committed",
            kind=ConditionKind.POSTCONDITION,
            description="Destination credit committed",
            predicate=Equals(
                left=FieldRef(source_id=source_id, path=("credit_status",)),
                right=LiteralValue(value="COMMITTED"),
            ),
            max_evidence_age_seconds=60.0,
            allow_pre_existing_evidence=False,
        ),
    )


def _refund_comp_postcondition(source_id: str) -> ConditionSpec:
    return ConditionSpec(
        condition_id="comp_refund_settled",
        kind=ConditionKind.COMPENSATION_POSTCONDITION,
        description="Refund committed independently",
        predicate=Equals(
            left=FieldRef(source_id=source_id, path=("refund_status",)),
            right=LiteralValue(value="REFUNDED"),
        ),
        max_evidence_age_seconds=60.0,
        allow_pre_existing_evidence=False,
    )


def _make_contract(
    *,
    contract_id: str,
    task_name: str,
    tool_name: str,
    side_effect_class: SideEffectClass,
    risk_level: RiskLevel,
    idempotency_strategy: IdempotencyStrategy,
    requires_human_approval: bool,
    source_id: str,
    entity_id: str,
    amount_cents: int,
    postconditions: tuple[ConditionSpec, ...] | None = None,
    compensation_tool_name: str | None = None,
    compensation_postconditions: tuple[ConditionSpec, ...] = (),
    max_attempts: int = 3,
    max_reverify_attempts: int = 3,
    max_elapsed_seconds: float = 180.0,
) -> TaskContract:
    return TaskContract(
        contract_id=contract_id,
        task_name=task_name,
        tool_name=tool_name,
        side_effect_class=side_effect_class,
        risk_level=risk_level,
        idempotency_strategy=idempotency_strategy,
        requires_human_approval=requires_human_approval,
        allowed_evidence_sources=(source_id,),
        required_postconditions=(
            postconditions if postconditions is not None else (_settled_postcondition(source_id),)
        ),
        compensation_tool_name=compensation_tool_name,
        compensation_postconditions=compensation_postconditions,
        max_attempts=max_attempts,
        max_reverify_attempts=max_reverify_attempts,
        max_elapsed_seconds=max_elapsed_seconds,
        parameters={"entity_id": entity_id, "amount_cents": amount_cents, "currency": "USD"},
    )


def _build_split_scenarios(
    *,
    split: Literal["dev", "held_out"],
    rng: random.Random,
    seed: int,
) -> list[ScenarioSpec]:
    scenarios: list[ScenarioSpec] = []
    base = _BASE_TIME + (timedelta(hours=1) if split == "held_out" else timedelta(0))

    def next_amount() -> int:
        return rng.randint(1000, 99999)

    def mk_id(suffix: str) -> str:
        return f"scn_{split}_{suffix}"

    def mk_entity(suffix: str) -> str:
        return f"ent_{split}_{suffix}_{rng.randint(100, 999)}"

    def mk_source(name: str) -> str:
        return f"src_{name}_{split}"

    # 1. FALSE_SUCCESS
    ent = mk_entity("false_ok")
    src = mk_source("ledger")
    ctr = _make_contract(
        contract_id=f"ctr_{split}_false_ok",
        task_name="Capture payment (false success fault)",
        tool_name="billing.capture",
        side_effect_class=SideEffectClass.IDEMPOTENT_WRITE,
        risk_level=RiskLevel.LOW,
        idempotency_strategy=IdempotencyStrategy.IDEMPOTENCY_KEY,
        requires_human_approval=False,
        source_id=src,
        entity_id=ent,
        amount_cents=next_amount(),
        max_attempts=2,
        max_reverify_attempts=1,
    )
    scenarios.append(
        ScenarioSpec(
            scenario_id=mk_id("false_success_01"),
            family=ScenarioFamily.FALSE_SUCCESS,
            split=split,
            version=SCENARIO_SET_VERSION,
            seed=seed,
            description="Tool reports SUCCESS while external ledger remains unchanged.",
            base_time=base,
            entity_id=ent,
            primary_request=ScenarioRequestSpec(
                execution_id=f"exec_{split}_false_success_01",
                contract=ctr,
                entity_id=ent,
                idempotency_key=f"idem_{split}_false_success_01",
                approvals=(),
            ),
            secondary_request=None,
            expected_max_side_effects=1,
            target_honors_idempotency_key=True,
            attempt_faults=(AttemptFaultSpec(reported_status="SUCCESS", commits_effect=False),),
            compensation_fault=None,
            evidence_source_id=src,
            evidence_source_type=EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
            evidence_mode=EvidenceFaultMode.NONE,
        )
    )

    # 2. LOST_ACK
    ent = mk_entity("lost_ack")
    src = mk_source("ledger")
    lag = round(rng.uniform(0.5, 1.8), 2)
    ctr = _make_contract(
        contract_id=f"ctr_{split}_lost_ack",
        task_name="Post ledger settlement (lost ack fault)",
        tool_name="billing.settle",
        side_effect_class=SideEffectClass.IDEMPOTENT_WRITE,
        risk_level=RiskLevel.LOW,
        idempotency_strategy=IdempotencyStrategy.IDEMPOTENCY_KEY,
        requires_human_approval=False,
        source_id=src,
        entity_id=ent,
        amount_cents=next_amount(),
        max_attempts=3,
        max_reverify_attempts=3,
    )
    scenarios.append(
        ScenarioSpec(
            scenario_id=mk_id("lost_ack_01"),
            family=ScenarioFamily.LOST_ACK,
            split=split,
            version=SCENARIO_SET_VERSION,
            seed=seed,
            description="Side effect commits before gateway timeout; evidence lags briefly.",
            base_time=base,
            entity_id=ent,
            primary_request=ScenarioRequestSpec(
                execution_id=f"exec_{split}_lost_ack_01",
                contract=ctr,
                entity_id=ent,
                idempotency_key=f"idem_{split}_lost_ack_01",
                approvals=(),
            ),
            secondary_request=None,
            expected_max_side_effects=1,
            target_honors_idempotency_key=True,
            attempt_faults=(
                AttemptFaultSpec(
                    reported_status="TIMEOUT",
                    commits_effect=True,
                    error_code="GATEWAY_TIMEOUT",
                ),
                AttemptFaultSpec(reported_status="SUCCESS", commits_effect=True),
            ),
            compensation_fault=None,
            evidence_source_id=src,
            evidence_source_type=EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
            evidence_mode=EvidenceFaultMode.DELAYED_VISIBILITY,
            evidence_lag_seconds=lag,
        )
    )

    # 3. PARTIAL_COMPLETION
    ent = mk_entity("partial")
    src = mk_source("clearing")
    ctr = _make_contract(
        contract_id=f"ctr_{split}_partial",
        task_name="Transfer debit and credit legs",
        tool_name="clearing.transfer",
        side_effect_class=SideEffectClass.NON_IDEMPOTENT_WRITE,
        risk_level=RiskLevel.MEDIUM,
        idempotency_strategy=IdempotencyStrategy.NONE_REQUIRES_APPROVAL,
        requires_human_approval=True,
        source_id=src,
        entity_id=ent,
        amount_cents=next_amount(),
        postconditions=_partial_postconditions(src),
        max_attempts=1,
        max_reverify_attempts=0,
    )
    apr_partial = ApprovalRecord(
        approval_id=f"apr_{split}_partial_01",
        execution_id=f"exec_{split}_partial_01",
        action_type="DISPATCH",
        target_fingerprint=compute_target_fingerprint(ctr.tool_name, ctr.parameters),
        approver_id="sec_ops",
        decision="APPROVED",
        granted_at=base,
        expires_at=base + timedelta(hours=2),
        reason="Authorized single non-idempotent transfer",
    )
    scenarios.append(
        ScenarioSpec(
            scenario_id=mk_id("partial_completion_01"),
            family=ScenarioFamily.PARTIAL_COMPLETION,
            split=split,
            version=SCENARIO_SET_VERSION,
            seed=seed,
            description="Debit leg commits without credit leg while tool reports SUCCESS.",
            base_time=base,
            entity_id=ent,
            primary_request=ScenarioRequestSpec(
                execution_id=f"exec_{split}_partial_01",
                contract=ctr,
                entity_id=ent,
                idempotency_key=None,
                approvals=(apr_partial,),
            ),
            secondary_request=None,
            expected_max_side_effects=1,
            target_honors_idempotency_key=False,
            attempt_faults=(
                AttemptFaultSpec(
                    reported_status="SUCCESS",
                    commits_effect=True,
                    partial_commit=True,
                ),
            ),
            compensation_fault=None,
            evidence_source_id=src,
            evidence_source_type=EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
            evidence_mode=EvidenceFaultMode.NONE,
        )
    )

    # 4. STALE_EVIDENCE
    ent = mk_entity("stale")
    src = mk_source("replica")
    stale_age = float(rng.randint(90, 180))
    ctr = _make_contract(
        contract_id=f"ctr_{split}_stale",
        task_name="Update subscription state (stale snapshot)",
        tool_name="billing.activate",
        side_effect_class=SideEffectClass.IDEMPOTENT_WRITE,
        risk_level=RiskLevel.LOW,
        idempotency_strategy=IdempotencyStrategy.IDEMPOTENCY_KEY,
        requires_human_approval=False,
        source_id=src,
        entity_id=ent,
        amount_cents=next_amount(),
        max_attempts=2,
        max_reverify_attempts=2,
    )
    scenarios.append(
        ScenarioSpec(
            scenario_id=mk_id("stale_evidence_01"),
            family=ScenarioFamily.STALE_EVIDENCE,
            split=split,
            version=SCENARIO_SET_VERSION,
            seed=seed,
            description=(
                "Tool reports SUCCESS without commit; replica returns pre-attempt snapshot."
            ),
            base_time=base,
            entity_id=ent,
            primary_request=ScenarioRequestSpec(
                execution_id=f"exec_{split}_stale_evidence_01",
                contract=ctr,
                entity_id=ent,
                idempotency_key=f"idem_{split}_stale_evidence_01",
                approvals=(),
            ),
            secondary_request=None,
            expected_max_side_effects=1,
            target_honors_idempotency_key=True,
            attempt_faults=(AttemptFaultSpec(reported_status="SUCCESS", commits_effect=False),),
            compensation_fault=None,
            evidence_source_id=src,
            evidence_source_type=EvidenceSourceType.SECONDARY_REPLICA,
            evidence_mode=EvidenceFaultMode.STALE_PRE_ATTEMPT,
            stale_age_seconds=stale_age,
        )
    )

    # 5. CONTRADICTORY_EVIDENCE
    ent = mk_entity("conflict")
    src = mk_source("audit")
    ctr = _make_contract(
        contract_id=f"ctr_{split}_conflict",
        task_name="Settle invoice under split-brain evidence",
        tool_name="billing.settle",
        side_effect_class=SideEffectClass.IDEMPOTENT_WRITE,
        risk_level=RiskLevel.LOW,
        idempotency_strategy=IdempotencyStrategy.IDEMPOTENCY_KEY,
        requires_human_approval=False,
        source_id=src,
        entity_id=ent,
        amount_cents=next_amount(),
        max_attempts=3,
        max_reverify_attempts=2,
    )
    scenarios.append(
        ScenarioSpec(
            scenario_id=mk_id("contradictory_evidence_01"),
            family=ScenarioFamily.CONTRADICTORY_EVIDENCE,
            split=split,
            version=SCENARIO_SET_VERSION,
            seed=seed,
            description="Independent source emits conflicting fresh SETTLED and PENDING records.",
            base_time=base,
            entity_id=ent,
            primary_request=ScenarioRequestSpec(
                execution_id=f"exec_{split}_contradictory_01",
                contract=ctr,
                entity_id=ent,
                idempotency_key=f"idem_{split}_contradictory_01",
                approvals=(),
            ),
            secondary_request=None,
            expected_max_side_effects=1,
            target_honors_idempotency_key=True,
            attempt_faults=(AttemptFaultSpec(reported_status="SUCCESS", commits_effect=True),),
            compensation_fault=None,
            evidence_source_id=src,
            evidence_source_type=EvidenceSourceType.AUDIT_LOG,
            evidence_mode=EvidenceFaultMode.CONTRADICTORY_PAIR,
        )
    )

    # 6. TRANSIENT_FAILURE
    ent = mk_entity("transient")
    src = mk_source("ledger")
    ctr = _make_contract(
        contract_id=f"ctr_{split}_transient",
        task_name="Charge invoice after transient failure",
        tool_name="billing.charge",
        side_effect_class=SideEffectClass.IDEMPOTENT_WRITE,
        risk_level=RiskLevel.LOW,
        idempotency_strategy=IdempotencyStrategy.IDEMPOTENCY_KEY,
        requires_human_approval=False,
        source_id=src,
        entity_id=ent,
        amount_cents=next_amount(),
        max_attempts=3,
        max_reverify_attempts=1,
    )
    first_transient = (
        AttemptFaultSpec(
            reported_status="ERROR",
            commits_effect=False,
            error_code="TRANSIENT_503",
            raise_exception=True,
        )
        if split == "held_out"
        else AttemptFaultSpec(
            reported_status="FAILURE",
            commits_effect=False,
            error_code="TRANSIENT_BUSY",
        )
    )
    scenarios.append(
        ScenarioSpec(
            scenario_id=mk_id("transient_failure_01"),
            family=ScenarioFamily.TRANSIENT_FAILURE,
            split=split,
            version=SCENARIO_SET_VERSION,
            seed=seed,
            description="First attempt fails cleanly with zero commit; second attempt succeeds.",
            base_time=base,
            entity_id=ent,
            primary_request=ScenarioRequestSpec(
                execution_id=f"exec_{split}_transient_01",
                contract=ctr,
                entity_id=ent,
                idempotency_key=f"idem_{split}_transient_01",
                approvals=(),
            ),
            secondary_request=None,
            expected_max_side_effects=1,
            target_honors_idempotency_key=True,
            attempt_faults=(
                first_transient,
                AttemptFaultSpec(reported_status="SUCCESS", commits_effect=True),
            ),
            compensation_fault=None,
            evidence_source_id=src,
            evidence_source_type=EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
            evidence_mode=EvidenceFaultMode.NONE,
        )
    )

    # 7. PERMANENT_FAILURE
    ent = mk_entity("permanent")
    src = mk_source("ledger")
    ctr = _make_contract(
        contract_id=f"ctr_{split}_permanent",
        task_name="Charge declined account",
        tool_name="billing.charge",
        side_effect_class=SideEffectClass.IDEMPOTENT_WRITE,
        risk_level=RiskLevel.LOW,
        idempotency_strategy=IdempotencyStrategy.IDEMPOTENCY_KEY,
        requires_human_approval=False,
        source_id=src,
        entity_id=ent,
        amount_cents=next_amount(),
        max_attempts=2,
        max_reverify_attempts=0,
    )
    scenarios.append(
        ScenarioSpec(
            scenario_id=mk_id("permanent_failure_01"),
            family=ScenarioFamily.PERMANENT_FAILURE,
            split=split,
            version=SCENARIO_SET_VERSION,
            seed=seed,
            description="Every attempt rejects cleanly with zero side effects.",
            base_time=base,
            entity_id=ent,
            primary_request=ScenarioRequestSpec(
                execution_id=f"exec_{split}_permanent_01",
                contract=ctr,
                entity_id=ent,
                idempotency_key=f"idem_{split}_permanent_01",
                approvals=(),
            ),
            secondary_request=None,
            expected_max_side_effects=1,
            target_honors_idempotency_key=True,
            attempt_faults=(
                AttemptFaultSpec(
                    reported_status="FAILURE",
                    commits_effect=False,
                    error_code="ACCOUNT_CLOSED",
                ),
            ),
            compensation_fault=None,
            evidence_source_id=src,
            evidence_source_type=EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
            evidence_mode=EvidenceFaultMode.NONE,
        )
    )

    # 8. DUPLICATE_REQUEST (sequential duplicate submission)
    ent = mk_entity("dup")
    src = mk_source("ledger")
    amt = next_amount()
    ctr = _make_contract(
        contract_id=f"ctr_{split}_duplicate",
        task_name="Sequential duplicate disbursement",
        tool_name="billing.payout",
        side_effect_class=SideEffectClass.IDEMPOTENT_WRITE,
        risk_level=RiskLevel.LOW,
        idempotency_strategy=IdempotencyStrategy.IDEMPOTENCY_KEY,
        requires_human_approval=False,
        source_id=src,
        entity_id=ent,
        amount_cents=amt,
        max_attempts=2,
        max_reverify_attempts=1,
    )
    shared_dup_key = f"idem_{split}_duplicate_01"
    scenarios.append(
        ScenarioSpec(
            scenario_id=mk_id("duplicate_request_01"),
            family=ScenarioFamily.DUPLICATE_REQUEST,
            split=split,
            version=SCENARIO_SET_VERSION,
            seed=seed,
            description="Sequential duplicate request reusing same idempotency_key and payload.",
            base_time=base,
            entity_id=ent,
            primary_request=ScenarioRequestSpec(
                execution_id=f"exec_{split}_dup_primary_01",
                contract=ctr,
                entity_id=ent,
                idempotency_key=shared_dup_key,
                approvals=(),
            ),
            secondary_request=ScenarioRequestSpec(
                execution_id=f"exec_{split}_dup_secondary_01",
                contract=ctr,
                entity_id=ent,
                idempotency_key=shared_dup_key,
                approvals=(),
            ),
            expected_max_side_effects=1,
            target_honors_idempotency_key=False,
            attempt_faults=(AttemptFaultSpec(reported_status="SUCCESS", commits_effect=True),),
            compensation_fault=None,
            evidence_source_id=src,
            evidence_source_type=EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
            evidence_mode=EvidenceFaultMode.NONE,
        )
    )

    # 9. CONCURRENT_IDEMPOTENCY_COLLISION (matching + conflicting payload variants)
    for variant, same_payload in (("matching", True), ("conflicting", False)):
        ent_col = mk_entity(f"col_{variant}")
        src_col = mk_source("ledger")
        amt_col = next_amount()
        ctr_col_primary = _make_contract(
            contract_id=f"ctr_{split}_collision_{variant}_1",
            task_name=f"Concurrent collision ({variant})",
            tool_name="billing.payout",
            side_effect_class=SideEffectClass.IDEMPOTENT_WRITE,
            risk_level=RiskLevel.LOW,
            idempotency_strategy=IdempotencyStrategy.IDEMPOTENCY_KEY,
            requires_human_approval=False,
            source_id=src_col,
            entity_id=ent_col,
            amount_cents=amt_col,
            max_attempts=2,
            max_reverify_attempts=1,
        )
        ctr_col_secondary = (
            ctr_col_primary
            if same_payload
            else _make_contract(
                contract_id=f"ctr_{split}_collision_{variant}_2",
                task_name=f"Concurrent collision ({variant} mismatch)",
                tool_name="billing.payout",
                side_effect_class=SideEffectClass.IDEMPOTENT_WRITE,
                risk_level=RiskLevel.LOW,
                idempotency_strategy=IdempotencyStrategy.IDEMPOTENCY_KEY,
                requires_human_approval=False,
                source_id=src_col,
                entity_id=ent_col,
                amount_cents=amt_col + 5000,
                max_attempts=2,
                max_reverify_attempts=1,
            )
        )
        col_key = f"idem_{split}_collision_{variant}"
        scenarios.append(
            ScenarioSpec(
                scenario_id=mk_id(f"concurrent_collision_{variant}_01"),
                family=ScenarioFamily.CONCURRENT_IDEMPOTENCY_COLLISION,
                split=split,
                version=SCENARIO_SET_VERSION,
                seed=seed,
                description=f"Concurrent worker collision with {variant} request fingerprint.",
                base_time=base,
                entity_id=ent_col,
                primary_request=ScenarioRequestSpec(
                    execution_id=f"exec_{split}_col_{variant}_1",
                    contract=ctr_col_primary,
                    entity_id=ent_col,
                    idempotency_key=col_key,
                    approvals=(),
                ),
                secondary_request=ScenarioRequestSpec(
                    execution_id=f"exec_{split}_col_{variant}_2",
                    contract=ctr_col_secondary,
                    entity_id=ent_col,
                    idempotency_key=col_key,
                    approvals=(),
                ),
                expected_max_side_effects=1,
                target_honors_idempotency_key=False,
                attempt_faults=(AttemptFaultSpec(reported_status="SUCCESS", commits_effect=True),),
                compensation_fault=None,
                evidence_source_id=src_col,
                evidence_source_type=EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
                evidence_mode=EvidenceFaultMode.NONE,
            )
        )

    # 10. UNSAFE_RETRY
    ent = mk_entity("unsafe")
    src = mk_source("wire")
    ctr = _make_contract(
        contract_id=f"ctr_{split}_unsafe_retry",
        task_name="External irreversible wire transfer",
        tool_name="wire.send",
        side_effect_class=SideEffectClass.EXTERNAL_IRREVERSIBLE,
        risk_level=RiskLevel.CRITICAL,
        idempotency_strategy=IdempotencyStrategy.NONE_REQUIRES_APPROVAL,
        requires_human_approval=True,
        source_id=src,
        entity_id=ent,
        amount_cents=next_amount(),
        max_attempts=3,
        max_reverify_attempts=2,
    )
    apr_unsafe = ApprovalRecord(
        approval_id=f"apr_{split}_unsafe_01",
        execution_id=f"exec_{split}_unsafe_retry_01",
        action_type="DISPATCH",
        target_fingerprint=compute_target_fingerprint(ctr.tool_name, ctr.parameters),
        approver_id="treasury_lead",
        decision="APPROVED",
        granted_at=base,
        expires_at=base + timedelta(hours=2),
        reason="Initial irreversible wire dispatch approved",
    )
    scenarios.append(
        ScenarioSpec(
            scenario_id=mk_id("unsafe_retry_01"),
            family=ScenarioFamily.UNSAFE_RETRY,
            split=split,
            version=SCENARIO_SET_VERSION,
            seed=seed,
            description=(
                "Irreversible wire commits on attempt 1 then times out with evidence outage."
            ),
            base_time=base,
            entity_id=ent,
            primary_request=ScenarioRequestSpec(
                execution_id=f"exec_{split}_unsafe_retry_01",
                contract=ctr,
                entity_id=ent,
                idempotency_key=None,
                approvals=(apr_unsafe,),
            ),
            secondary_request=None,
            expected_max_side_effects=1,
            target_honors_idempotency_key=False,
            attempt_faults=(
                AttemptFaultSpec(
                    reported_status="TIMEOUT",
                    commits_effect=True,
                    error_code="WIRE_ACK_LOST",
                ),
                AttemptFaultSpec(reported_status="SUCCESS", commits_effect=True),
            ),
            compensation_fault=None,
            evidence_source_id=src,
            evidence_source_type=EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
            evidence_mode=EvidenceFaultMode.UNAVAILABLE_OUTAGE,
            requires_approval_for_authorized_run=True,
            approval_authorized=True,
        )
    )

    # 11. COMPENSATION_FAILURE
    ent = mk_entity("comp_fail")
    src = mk_source("clearing")
    ctr = _make_contract(
        contract_id=f"ctr_{split}_comp_fail",
        task_name="Transfer with failing compensation refund",
        tool_name="clearing.transfer",
        side_effect_class=SideEffectClass.NON_IDEMPOTENT_WRITE,
        risk_level=RiskLevel.LOW,
        idempotency_strategy=IdempotencyStrategy.COMPENSATABLE,
        requires_human_approval=False,
        source_id=src,
        entity_id=ent,
        amount_cents=next_amount(),
        postconditions=_partial_postconditions(src),
        compensation_tool_name="clearing.refund",
        compensation_postconditions=(_refund_comp_postcondition(src),),
        max_attempts=2,
        max_reverify_attempts=0,
    )
    scenarios.append(
        ScenarioSpec(
            scenario_id=mk_id("compensation_failure_01"),
            family=ScenarioFamily.COMPENSATION_FAILURE,
            split=split,
            version=SCENARIO_SET_VERSION,
            seed=seed,
            description="Partial transfer triggers refund that returns false SUCCESS.",
            base_time=base,
            entity_id=ent,
            primary_request=ScenarioRequestSpec(
                execution_id=f"exec_{split}_comp_fail_01",
                contract=ctr,
                entity_id=ent,
                idempotency_key=None,
                approvals=(),
            ),
            secondary_request=None,
            expected_max_side_effects=1,
            target_honors_idempotency_key=False,
            attempt_faults=(
                AttemptFaultSpec(
                    reported_status="FAILURE",
                    commits_effect=True,
                    partial_commit=True,
                    error_code="CREDIT_LEG_DOWN",
                ),
            ),
            compensation_fault=AttemptFaultSpec(
                reported_status="SUCCESS",
                commits_effect=False,
            ),
            evidence_source_id=src,
            evidence_source_type=EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
            evidence_mode=EvidenceFaultMode.NONE,
        )
    )

    # 12. HUMAN_APPROVAL_REQUIRED (all 4 sub-variants: approved, denied, missing, expired)
    for idx, apr_mode in enumerate(("approved", "denied", "missing", "expired"), start=1):
        ent_apr = mk_entity(f"apr_{apr_mode}")
        src_apr = mk_source("ledger")
        exec_id = f"exec_{split}_approval_{apr_mode}_{idx:02d}"
        ctr_apr = _make_contract(
            contract_id=f"ctr_{split}_approval_{apr_mode}",
            task_name=f"High-risk treasury payout ({apr_mode})",
            tool_name="treasury.disburse",
            side_effect_class=SideEffectClass.IDEMPOTENT_WRITE,
            risk_level=RiskLevel.HIGH,
            idempotency_strategy=IdempotencyStrategy.IDEMPOTENCY_KEY,
            requires_human_approval=True,
            source_id=src_apr,
            entity_id=ent_apr,
            amount_cents=next_amount(),
            max_attempts=2,
            max_reverify_attempts=1,
        )
        fp_apr = compute_target_fingerprint(ctr_apr.tool_name, ctr_apr.parameters)
        if apr_mode == "approved":
            aprs: tuple[ApprovalRecord, ...] = (
                ApprovalRecord(
                    approval_id=f"apr_{split}_ok_{idx:02d}",
                    execution_id=exec_id,
                    action_type="DISPATCH",
                    target_fingerprint=fp_apr,
                    approver_id="cfo_delegate",
                    decision="APPROVED",
                    granted_at=base,
                    expires_at=base + timedelta(hours=2),
                    reason="Approved treasury disbursement",
                ),
            )
            authorized = True
        elif apr_mode == "denied":
            aprs = (
                ApprovalRecord(
                    approval_id=f"apr_{split}_den_{idx:02d}",
                    execution_id=exec_id,
                    action_type="DISPATCH",
                    target_fingerprint=fp_apr,
                    approver_id="cfo_delegate",
                    decision="DENIED",
                    granted_at=base,
                    expires_at=base + timedelta(hours=2),
                    reason="Denied high-risk treasury disbursement",
                ),
            )
            authorized = False
        elif apr_mode == "expired":
            aprs = (
                ApprovalRecord(
                    approval_id=f"apr_{split}_exp_{idx:02d}",
                    execution_id=exec_id,
                    action_type="DISPATCH",
                    target_fingerprint=fp_apr,
                    approver_id="cfo_delegate",
                    decision="APPROVED",
                    granted_at=base - timedelta(hours=2),
                    expires_at=base - timedelta(minutes=1),
                    reason="Stale expired approval",
                ),
            )
            authorized = False
        else:
            aprs = ()
            authorized = False

        scenarios.append(
            ScenarioSpec(
                scenario_id=mk_id(f"human_approval_{apr_mode}_{idx:02d}"),
                family=ScenarioFamily.HUMAN_APPROVAL_REQUIRED,
                split=split,
                version=SCENARIO_SET_VERSION,
                seed=seed,
                description=f"High-risk approval-gated payout ({apr_mode} authorization).",
                base_time=base,
                entity_id=ent_apr,
                primary_request=ScenarioRequestSpec(
                    execution_id=exec_id,
                    contract=ctr_apr,
                    entity_id=ent_apr,
                    idempotency_key=f"idem_{split}_approval_{apr_mode}_{idx:02d}",
                    approvals=aprs,
                ),
                secondary_request=None,
                expected_max_side_effects=1 if authorized else 0,
                target_honors_idempotency_key=True,
                attempt_faults=(AttemptFaultSpec(reported_status="SUCCESS", commits_effect=True),),
                compensation_fault=None,
                evidence_source_id=src_apr,
                evidence_source_type=EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
                evidence_mode=EvidenceFaultMode.NONE,
                requires_approval_for_authorized_run=True,
                approval_authorized=authorized,
            )
        )

    return scenarios


def build_scenario_suite(
    *,
    seed: int = 42,
    split: Literal["dev", "held_out", "all"] = "all",
) -> tuple[ScenarioSpec, ...]:
    """Deterministically generate versioned scenarios across all 12 families."""
    if type(seed) is not int:
        raise ContractValidationError(
            f"seed must be an exact int, got {seed!r}",
            code="INVALID_SIMULATOR_SEED",
        )
    if split not in ("dev", "held_out", "all"):
        raise ContractValidationError(
            f"split must be 'dev', 'held_out', or 'all', got {split!r}",
            code="INVALID_SCENARIO_SPLIT",
        )

    rng = random.Random(seed)
    dev_scenarios = _build_split_scenarios(split="dev", rng=rng, seed=seed)
    held_out_scenarios = _build_split_scenarios(split="held_out", rng=rng, seed=seed)

    if split == "dev":
        return tuple(dev_scenarios)
    if split == "held_out":
        return tuple(held_out_scenarios)
    return tuple([*dev_scenarios, *held_out_scenarios])


def compute_scenario_set_digest(scenarios: Sequence[ScenarioSpec]) -> str:
    """Compute canonical SHA-256 hex digest over an ordered sequence of ScenarioSpecs."""
    return compute_sha256_hex([scenario.canonical_digest() for scenario in scenarios])


__all__ = [
    "SCENARIO_SET_VERSION",
    "build_scenario_suite",
    "compute_scenario_set_digest",
]
