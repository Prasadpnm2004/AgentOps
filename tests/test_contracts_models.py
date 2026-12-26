"""Unit and adversarial tests for AgentOps core domain contract models."""

from __future__ import annotations

from collections import OrderedDict
from datetime import UTC, datetime, timedelta, timezone
from types import MappingProxyType
from typing import Any

import pytest
from pydantic import ValidationError

from agentops import contracts
from agentops.contracts import (
    MAX_ATTEMPTS_CAP,
    MAX_ELAPSED_SECONDS_CAP,
    MAX_PAYLOAD_BYTES,
    MAX_PAYLOAD_DEPTH,
    MAX_REVERIFY_ATTEMPTS_CAP,
    ApprovalRecord,
    ConditionEvaluationResult,
    ConditionKind,
    ConditionSpec,
    Equals,
    EvidenceRecord,
    EvidenceSourceType,
    ExecutionState,
    Exists,
    FieldRef,
    IdempotencyStrategy,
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
    canonical_json_dumps,
    compute_sha256_hex,
    compute_target_fingerprint,
    models,
)

_T0 = datetime(2026, 12, 24, 12, 0, 0, tzinfo=UTC)
_T1 = datetime(2026, 12, 24, 12, 5, 0, tzinfo=UTC)


def _cond(
    condition_id: str = "cond_1",
    kind: ConditionKind = ConditionKind.POSTCONDITION,
) -> ConditionSpec:
    return ConditionSpec(
        condition_id=condition_id,
        kind=kind,
        description="Verify status in independent ledger",
        predicate=Equals(
            left=FieldRef(source_id="ledger", path=("status",)),
            right=LiteralValue(value="SETTLED"),
        ),
    )


def _base_contract(**overrides: Any) -> TaskContract:
    kwargs: dict[str, Any] = {
        "contract_id": "ctr_1",
        "task_name": "Charge customer invoice",
        "tool_name": "billing.charge",
        "side_effect_class": SideEffectClass.IDEMPOTENT_WRITE,
        "risk_level": RiskLevel.LOW,
        "idempotency_strategy": IdempotencyStrategy.IDEMPOTENCY_KEY,
        "requires_human_approval": False,
        "allowed_evidence_sources": ("ledger",),
        "required_postconditions": (_cond("post_1", ConditionKind.POSTCONDITION),),
        "parameters": {"invoice_id": "inv_100", "amount_cents": 2500},
    }
    kwargs.update(overrides)
    return TaskContract(**kwargs)


def test_all_models_valid_construction_and_json_round_trip() -> None:
    """Verify all 8 domain models construct cleanly and round-trip through strict JSON."""
    pre = _cond("pre_1", ConditionKind.PRECONDITION)
    post = _cond("post_1", ConditionKind.POSTCONDITION)
    comp = _cond("comp_1", ConditionKind.COMPENSATION_POSTCONDITION)

    contract = _base_contract(
        side_effect_class=SideEffectClass.NON_IDEMPOTENT_WRITE,
        risk_level=RiskLevel.HIGH,
        idempotency_strategy=IdempotencyStrategy.COMPENSATABLE,
        requires_human_approval=True,
        preconditions=(pre,),
        required_postconditions=(post,),
        compensation_tool_name="billing.refund",
        compensation_postconditions=(comp,),
    )

    payload: dict[str, Any] = {"status": "SETTLED", "amount": 1.5, "nested": [1, True, None, "ok"]}
    digest = compute_sha256_hex(payload)
    evidence = EvidenceRecord(
        evidence_id="ev_1",
        execution_id="exec_1",
        source_id="ledger",
        source_type=EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
        entity_id="inv_100",
        observed_at=_T0,
        fetched_at=_T1,
        payload=payload,
        payload_digest=digest,
    )

    fp = compute_target_fingerprint(contract.tool_name, contract.parameters)
    approval = ApprovalRecord(
        approval_id="apr_1",
        execution_id="exec_1",
        action_type="DISPATCH",
        target_fingerprint=fp,
        approver_id="alice",
        decision="APPROVED",
        granted_at=_T0,
        expires_at=_T1,
        reason="Reviewed amount and account",
    )

    observation = ToolObservation(
        attempt_id="att_1",
        tool_name="billing.charge",
        reported_status="SUCCESS",
        raw_summary={"http_status": 200},
        started_at=_T0,
        ended_at=_T1,
    )
    assert observation.is_proof is False

    cond_res = ConditionEvaluationResult(
        condition_id="post_1",
        outcome=TriBool.TRUE,
        reason_code="ALL_TRUE",
        evidence_ids=("ev_1",),
        trace=("eq -> TRUE",),
    )

    ver_res = VerificationResult(
        execution_id="exec_1",
        attempt_number=1,
        verdict=VerificationVerdict.VERIFIED,
        reason_code="ALL_POSTCONDITIONS_VERIFIED",
        condition_results=(cond_res,),
        evidence_coverage=1.0,
        evaluated_at=_T1,
    )

    recovery = RecoveryDecision(
        execution_id="exec_1",
        action=RecoveryActionType.COMPLETE,
        reason_code="VERIFIED_SUCCESS",
        policy_rule_id="rule_complete",
        delay_seconds=0.0,
        requires_approval=False,
        next_state=ExecutionState.VERIFIED,
        explanation="All postconditions verified by independent system of record.",
    )

    model_cls_pairs: tuple[tuple[type[Any], Any], ...] = (
        (ConditionSpec, post),
        (TaskContract, contract),
        (EvidenceRecord, evidence),
        (ApprovalRecord, approval),
        (ToolObservation, observation),
        (ConditionEvaluationResult, cond_res),
        (VerificationResult, ver_res),
        (RecoveryDecision, recovery),
    )

    for model_cls, instance in model_cls_pairs:
        dumped = instance.model_dump_json()
        restored = model_cls.model_validate_json(dumped)
        assert restored == instance

    # Verify both Z and +00:00 ISO-8601 representations parse cleanly in strict JSON mode.
    obs_plus_zero = observation.model_dump_json().replace("Z", "+00:00")
    assert ToolObservation.model_validate_json(obs_plus_zero) == observation


def test_canonical_json_and_hashing_helpers() -> None:
    """Verify deterministic canonical JSON, key-order invariance, and target fingerprint."""
    a = {"b": [2, 1], "a": {"z": True, "m": "caf\u00e9"}}
    b = {"a": {"m": "caf\u00e9", "z": True}, "b": [2, 1]}

    assert canonical_json_dumps(a) == canonical_json_dumps(b)
    assert canonical_json_dumps(a) == '{"a":{"m":"caf\\u00e9","z":true},"b":[2,1]}'
    assert compute_sha256_hex(a) == compute_sha256_hex(b)
    assert len(compute_sha256_hex(a)) == 64

    with pytest.raises(ValueError):
        canonical_json_dumps({"x": float("nan")})

    fp1 = compute_target_fingerprint("tool.a", {"x": 1, "y": 2})
    fp2 = compute_target_fingerprint("tool.a", MappingProxyType({"y": 2, "x": 1}))
    fp3 = compute_target_fingerprint("tool.b", {"x": 1, "y": 2})
    fp4 = compute_target_fingerprint("tool.a", {"x": 1, "y": 3})

    assert fp1 == fp2
    assert fp1 != fp3
    assert fp1 != fp4


def test_task_contract_cross_field_invariants() -> None:
    """Verify valid contract variants and every cross-field invariant rejection."""
    ro = _base_contract(
        side_effect_class=SideEffectClass.READ_ONLY,
        idempotency_strategy=IdempotencyStrategy.NOT_APPLICABLE,
        allowed_evidence_sources=(),
        required_postconditions=(),
    )
    assert ro.side_effect_class == SideEffectClass.READ_ONLY

    # READ_ONLY with non-NOT_APPLICABLE strategy fails.
    with pytest.raises(ValidationError):
        _base_contract(
            side_effect_class=SideEffectClass.READ_ONLY,
            idempotency_strategy=IdempotencyStrategy.IDEMPOTENCY_KEY,
        )

    # Non-READ_ONLY with NOT_APPLICABLE strategy fails.
    with pytest.raises(ValidationError):
        _base_contract(idempotency_strategy=IdempotencyStrategy.NOT_APPLICABLE)

    # Non-READ_ONLY with empty or duplicate allowed_evidence_sources fails.
    with pytest.raises(ValidationError):
        _base_contract(allowed_evidence_sources=())
    with pytest.raises(ValidationError):
        _base_contract(allowed_evidence_sources=("ledger", "ledger"))

    # Vacuous-truth guard (INV-02): non-READ_ONLY with zero required_postconditions fails.
    with pytest.raises(ValidationError):
        _base_contract(required_postconditions=())

    # Approval coupling (INV-08): HIGH / CRITICAL / NONE_REQUIRES_APPROVAL require approval=True.
    for risk in (RiskLevel.HIGH, RiskLevel.CRITICAL):
        with pytest.raises(ValidationError):
            _base_contract(risk_level=risk, requires_human_approval=False)
        approved = _base_contract(risk_level=risk, requires_human_approval=True)
        assert approved.requires_human_approval is True

    with pytest.raises(ValidationError):
        _base_contract(
            side_effect_class=SideEffectClass.EXTERNAL_IRREVERSIBLE,
            idempotency_strategy=IdempotencyStrategy.NONE_REQUIRES_APPROVAL,
            requires_human_approval=False,
        )
    assert (
        _base_contract(
            side_effect_class=SideEffectClass.EXTERNAL_IRREVERSIBLE,
            idempotency_strategy=IdempotencyStrategy.NONE_REQUIRES_APPROVAL,
            requires_human_approval=True,
        ).requires_human_approval
        is True
    )

    # Compensation coupling.
    comp_cond = _cond("comp_1", ConditionKind.COMPENSATION_POSTCONDITION)
    with pytest.raises(ValidationError):
        _base_contract(
            idempotency_strategy=IdempotencyStrategy.COMPENSATABLE,
            compensation_tool_name=None,
            compensation_postconditions=(comp_cond,),
        )
    with pytest.raises(ValidationError):
        _base_contract(
            idempotency_strategy=IdempotencyStrategy.COMPENSATABLE,
            compensation_tool_name="billing.refund",
            compensation_postconditions=(),
        )
    with pytest.raises(ValidationError):
        _base_contract(
            idempotency_strategy=IdempotencyStrategy.IDEMPOTENCY_KEY,
            compensation_tool_name="billing.refund",
            compensation_postconditions=(),
        )
    with pytest.raises(ValidationError):
        _base_contract(
            idempotency_strategy=IdempotencyStrategy.IDEMPOTENCY_KEY,
            compensation_tool_name=None,
            compensation_postconditions=(comp_cond,),
        )

    # ConditionKind mismatches and duplicate condition_id inside each tuple fail.
    with pytest.raises(ValidationError):
        _base_contract(preconditions=(_cond("p1", ConditionKind.POSTCONDITION),))
    with pytest.raises(ValidationError):
        _base_contract(required_postconditions=(_cond("p1", ConditionKind.PRECONDITION),))
    with pytest.raises(ValidationError):
        _base_contract(
            idempotency_strategy=IdempotencyStrategy.COMPENSATABLE,
            compensation_tool_name="billing.refund",
            compensation_postconditions=(_cond("c1", ConditionKind.POSTCONDITION),),
        )
    with pytest.raises(ValidationError):
        _base_contract(
            required_postconditions=(
                _cond("dup", ConditionKind.POSTCONDITION),
                _cond("dup", ConditionKind.POSTCONDITION),
            )
        )

    # Retry/reverify/elapsed bounds and bool rejection.
    for bad_attempts in (0, MAX_ATTEMPTS_CAP + 1, True):
        with pytest.raises(ValidationError):
            _base_contract(max_attempts=bad_attempts)
    for bad_reverify in (-1, MAX_REVERIFY_ATTEMPTS_CAP + 1, False):
        with pytest.raises(ValidationError):
            _base_contract(max_reverify_attempts=bad_reverify)
    for bad_elapsed in (0.0, MAX_ELAPSED_SECONDS_CAP + 1.0, float("nan"), float("inf"), True):
        with pytest.raises(ValidationError):
            _base_contract(max_elapsed_seconds=bad_elapsed)

    # Unsafe identifier rejection.
    for bad_id in ("", "__sys", "a..b", "bad/id", "bad\n"):
        with pytest.raises(ValidationError):
            _base_contract(contract_id=bad_id)
        with pytest.raises(ValidationError):
            _base_contract(tool_name=bad_id)
        with pytest.raises(ValidationError):
            _base_contract(allowed_evidence_sources=(bad_id,))
        with pytest.raises(ValidationError):
            _base_contract(
                idempotency_strategy=IdempotencyStrategy.COMPENSATABLE,
                compensation_tool_name=bad_id,
                compensation_postconditions=(comp_cond,),
            )
        with pytest.raises(ValidationError):
            _cond(condition_id=bad_id)

    # ConditionSpec max_evidence_age_seconds rejects negative/nan/bool.
    for bad_age in (-0.1, float("nan"), float("inf"), True):
        with pytest.raises(ValidationError):
            ConditionSpec(
                condition_id="c1",
                kind=ConditionKind.POSTCONDITION,
                description="Check",
                predicate=Exists(ref=FieldRef(source_id="ledger", path=("id",))),
                max_evidence_age_seconds=bad_age,
            )


def test_evidence_approval_observation_verification_and_recovery_invariants() -> None:
    """Verify domain invariants across EvidenceRecord, ApprovalRecord, ToolObservation, etc."""
    payload = {"ok": True}
    digest = compute_sha256_hex(payload)

    # EvidenceRecord digest checks.
    with pytest.raises(ValidationError):
        EvidenceRecord(
            evidence_id="ev_1",
            execution_id="exec_1",
            source_id="ledger",
            source_type=EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
            entity_id="ent_1",
            observed_at=_T0,
            fetched_at=_T1,
            payload=payload,
            payload_digest=digest.upper(),
        )
    with pytest.raises(ValidationError):
        EvidenceRecord(
            evidence_id="ev_1",
            execution_id="exec_1",
            source_id="ledger",
            source_type=EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
            entity_id="ent_1",
            observed_at=_T0,
            fetched_at=_T1,
            payload={"ok": False},
            payload_digest=digest,
        )
    with pytest.raises(ValidationError):
        EvidenceRecord(
            evidence_id="ev_1",
            execution_id="exec_1",
            source_id="ledger",
            source_type=EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
            entity_id="ent_1",
            observed_at=_T0,
            fetched_at=_T1,
            payload=payload,
            payload_digest="abcd",
        )

    # ApprovalRecord expiry order and target fingerprint checks.
    valid_denial = ApprovalRecord(
        approval_id="apr_2",
        execution_id="exec_1",
        action_type="DISPATCH",
        target_fingerprint=digest,
        approver_id="alice",
        decision="DENIED",
        granted_at=_T0,
        expires_at=_T1,
        reason="Rejected by policy owner",
    )
    assert valid_denial.decision == "DENIED"

    for bad_exp in (_T0, _T0 - timedelta(seconds=1)):
        with pytest.raises(ValidationError):
            ApprovalRecord(
                approval_id="apr_bad",
                execution_id="exec_1",
                action_type="DISPATCH",
                target_fingerprint=digest,
                approver_id="alice",
                decision="APPROVED",
                granted_at=_T0,
                expires_at=bad_exp,
                reason="Check",
            )
    with pytest.raises(ValidationError):
        ApprovalRecord(
            approval_id="apr_bad_fp",
            execution_id="exec_1",
            action_type="DISPATCH",
            target_fingerprint="not-a-sha256",
            approver_id="alice",
            decision="APPROVED",
            granted_at=_T0,
            expires_at=_T1,
            reason="Check",
        )

    # ToolObservation non-proof & timestamp ordering checks.
    same_ts_obs = ToolObservation(
        attempt_id="att_1",
        tool_name="billing.charge",
        reported_status="TIMEOUT",
        started_at=_T0,
        ended_at=_T0,
    )
    assert same_ts_obs.is_proof is False

    with pytest.raises(ValidationError):
        ToolObservation(
            attempt_id="att_1",
            tool_name="billing.charge",
            reported_status="SUCCESS",
            started_at=_T0,
            ended_at=_T0,
            is_proof=True,  # type: ignore[arg-type]
        )
    obs_json_true_proof = same_ts_obs.model_dump_json().replace(
        '"is_proof":false', '"is_proof":true'
    )
    with pytest.raises(ValidationError):
        ToolObservation.model_validate_json(obs_json_true_proof)

    with pytest.raises(ValidationError):
        ToolObservation(
            attempt_id="att_1",
            tool_name="billing.charge",
            reported_status="FAILURE",
            started_at=_T1,
            ended_at=_T0,
        )

    # VerificationResult fail-closed & coverage bounds checks.
    true_cond = ConditionEvaluationResult(
        condition_id="c1",
        outcome=TriBool.TRUE,
        reason_code="TRUE",
    )
    false_cond = ConditionEvaluationResult(
        condition_id="c1",
        outcome=TriBool.FALSE,
        reason_code="FALSE",
    )
    unknown_cond = ConditionEvaluationResult(
        condition_id="c1",
        outcome=TriBool.UNKNOWN,
        reason_code="STALE",
    )

    indet_err = VerificationResult(
        execution_id="exec_1",
        attempt_number=0,
        verdict=VerificationVerdict.INDETERMINATE,
        reason_code="VERIFIER_ERROR",
        condition_results=(),
        evidence_coverage=0.0,
        evaluated_at=_T1,
        verifier_error="boom",
    )
    assert indet_err.verdict == VerificationVerdict.INDETERMINATE

    failed_res = VerificationResult(
        execution_id="exec_1",
        attempt_number=1,
        verdict=VerificationVerdict.FAILED,
        reason_code="POSTCONDITION_FAILED",
        condition_results=(false_cond,),
        evidence_coverage=1.0,
        evaluated_at=_T1,
    )
    assert failed_res.verdict == VerificationVerdict.FAILED

    for bad_verdict in (VerificationVerdict.VERIFIED, VerificationVerdict.FAILED):
        with pytest.raises(ValidationError):
            VerificationResult(
                execution_id="exec_1",
                attempt_number=1,
                verdict=bad_verdict,
                reason_code="VERIFIER_ERROR",
                condition_results=(true_cond,),
                evidence_coverage=1.0,
                evaluated_at=_T1,
                verifier_error="boom",
            )

    for non_true_cond in (false_cond, unknown_cond):
        with pytest.raises(ValidationError):
            VerificationResult(
                execution_id="exec_1",
                attempt_number=1,
                verdict=VerificationVerdict.VERIFIED,
                reason_code="BAD",
                condition_results=(non_true_cond,),
                evidence_coverage=1.0,
                evaluated_at=_T1,
            )

    for bad_cov in (-0.1, 1.1, float("nan"), float("inf"), True):
        with pytest.raises(ValidationError):
            VerificationResult(
                execution_id="exec_1",
                attempt_number=1,
                verdict=VerificationVerdict.INDETERMINATE,
                reason_code="X",
                condition_results=(),
                evidence_coverage=bad_cov,
                evaluated_at=_T1,
            )
    with pytest.raises(ValidationError):
        VerificationResult(
            execution_id="exec_1",
            attempt_number=-1,
            verdict=VerificationVerdict.INDETERMINATE,
            reason_code="X",
            condition_results=(),
            evidence_coverage=0.5,
            evaluated_at=_T1,
        )

    # RecoveryDecision delay_seconds bounds & bool rejection.
    valid_rec = RecoveryDecision(
        execution_id="exec_1",
        action=RecoveryActionType.WAIT_AND_REVERIFY,
        reason_code="RETRY_DELAY",
        policy_rule_id="rule_wait",
        delay_seconds=5.5,
        next_state=ExecutionState.WAIT_REVERIFY,
        explanation="Wait for eventual consistency",
    )
    assert valid_rec.delay_seconds == 5.5

    for bad_delay in (-1.0, float("inf"), float("nan"), True):
        with pytest.raises(ValidationError):
            RecoveryDecision(
                execution_id="exec_1",
                action=RecoveryActionType.WAIT_AND_REVERIFY,
                reason_code="RETRY_DELAY",
                policy_rule_id="rule_wait",
                delay_seconds=bad_delay,
                next_state=ExecutionState.WAIT_REVERIFY,
                explanation="Wait",
            )


def test_strict_utc_datetime_rejection() -> None:
    """Reject naive datetimes, non-UTC offsets, and non-datetime JSON/Python types."""
    naive = datetime(2026, 12, 24, 12, 0, 0)
    ist = datetime(2026, 12, 24, 17, 30, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))

    for bad_dt in (naive, ist, "2026-12-24T12:00:00Z"):
        with pytest.raises(ValidationError):
            ToolObservation(
                attempt_id="att_1",
                tool_name="billing.charge",
                reported_status="SUCCESS",
                started_at=bad_dt,  # type: ignore[arg-type]
                ended_at=_T1,
            )

    valid_obs_json = ToolObservation(
        attempt_id="att_1",
        tool_name="billing.charge",
        reported_status="SUCCESS",
        started_at=_T0,
        ended_at=_T1,
    ).model_dump_json()

    for bad_json_dt in ('"2026-12-24T12:00:00"', '"2026-12-24T17:30:00+05:30"', "1700000000"):
        mutated = valid_obs_json.replace('"2026-12-24T12:00:00Z"', bad_json_dt)
        with pytest.raises(ValidationError):
            ToolObservation.model_validate_json(mutated)


def test_payload_dos_depth_bytes_and_type_validation() -> None:
    """Enforce iterative payload depth <= 10, canonical bytes <= 64 KiB, and strict JSON types."""
    # Exact depth == 10 passes (root=1 -> ... -> depth 10 holding scalar).
    d10: dict[str, Any] = {"leaf": "ok"}
    for _ in range(MAX_PAYLOAD_DEPTH - 1):
        d10 = {"next": d10}
    assert _base_contract(parameters=d10).parameters == d10

    # Depth == 11 (dict) and depth == 11 (list inside depth-10 dict) fail.
    d11_dict = {"next": d10}
    d11_list: dict[str, Any] = {"leaf": [1, 2]}
    for _ in range(MAX_PAYLOAD_DEPTH - 1):
        d11_list = {"next": d11_list}

    for bad_nested in (d11_dict, d11_list):
        with pytest.raises(ValidationError):
            _base_contract(parameters=bad_nested)

    # 500-level deep dict must fail cleanly with ValidationError, NEVER RecursionError.
    d500: dict[str, Any] = {"x": 1}
    for _ in range(500):
        d500 = {"k": d500}
    with pytest.raises(ValidationError):
        _base_contract(parameters=d500)

    # Canonical JSON byte size > MAX_PAYLOAD_BYTES (65536) fails.
    oversized = {"blob": "a" * MAX_PAYLOAD_BYTES}
    with pytest.raises(ValidationError):
        _base_contract(parameters=oversized)

    # Excessive >4300-digit int in payload triggers canonical_json_dumps ValueError.
    huge_int = 10**5000
    with pytest.raises(ValidationError):
        _base_contract(parameters={"big": huge_int})

    # Non-JSON types, NaN/inf, non-dict mapping, nested OrderedDict, and non-str keys fail.
    bad_payloads: tuple[Any, ...] = (
        {"x": float("nan")},
        {"x": float("inf")},
        {"list_nan": [float("nan")]},
        {1: "non_str_key"},
        {"nested": {1: "non_str_key"}},
        {"tup": (1, 2)},
        {"st": {1, 2}},
        {"enum": RiskLevel.LOW},
        {"obj": object()},
        {"nested": OrderedDict([("a", 1)])},
        MappingProxyType({"a": 1}),
    )
    for bad in bad_payloads:
        with pytest.raises(ValidationError):
            _base_contract(parameters=bad)

    # JSON NaN string check as well.
    bad_json_contract = (
        _base_contract().model_dump_json().replace('"amount_cents":2500', '"amount_cents":NaN')
    )
    with pytest.raises(ValidationError):
        TaskContract.model_validate_json(bad_json_contract)


def test_models_immutability_extra_forbid_and_public_exports() -> None:
    """Verify frozen=True, extra='forbid', and re-export of all models symbols."""
    contract = _base_contract()
    with pytest.raises(ValidationError):
        contract.task_name = "mutated"

    with pytest.raises(ValidationError):
        _base_contract(unexpected_field="boom")

    raw_extra = contract.model_dump_json()[:-1] + ',"unexpected_field":1}'
    with pytest.raises(ValidationError):
        TaskContract.model_validate_json(raw_extra)

    expected_model_symbols = {
        "MAX_PAYLOAD_DEPTH",
        "MAX_PAYLOAD_BYTES",
        "SHA256_HEX_RE",
        "SAFE_ID_RE",
        "MAX_ATTEMPTS_CAP",
        "MAX_REVERIFY_ATTEMPTS_CAP",
        "MAX_ELAPSED_SECONDS_CAP",
        "canonical_json_dumps",
        "compute_sha256_hex",
        "compute_target_fingerprint",
        "parse_contract_json",
        "ConditionSpec",
        "TaskContract",
        "EvidenceRecord",
        "ApprovalRecord",
        "ToolObservation",
        "ConditionEvaluationResult",
        "VerificationResult",
        "RecoveryDecision",
    }

    assert expected_model_symbols == set(models.__all__)
    assert expected_model_symbols <= set(contracts.__all__)
    for name in expected_model_symbols:
        assert getattr(contracts, name) is getattr(models, name)
