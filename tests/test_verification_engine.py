"""Unit, provenance, contradiction, and fail-closed tests for VerificationEngine."""

from __future__ import annotations

import ast
from collections.abc import Callable
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from agentops import verification
from agentops.contracts import (
    AllOf,
    AnyOf,
    ConditionKind,
    ConditionSpec,
    ContractValidationError,
    Equals,
    EvidenceRecord,
    EvidenceSourceType,
    Exists,
    FieldRef,
    IdempotencyStrategy,
    LiteralValue,
    Not,
    RiskLevel,
    SideEffectClass,
    TaskContract,
    TriBool,
    VerificationVerdict,
    compute_sha256_hex,
)
from agentops.execution import EvidenceQuery
from agentops.verification import EvidenceProviderRegistry, VerificationEngine, engine

_T0 = datetime(2026, 12, 25, 12, 0, 0, tzinfo=UTC)


def _ts(offset_seconds: int) -> datetime:
    return _T0 + timedelta(seconds=offset_seconds)


class FixedClock:
    """Deterministic injectable UTC clock for verification tests."""

    def __init__(self, current: Any = _T0) -> None:
        self._current = current

    def now(self) -> datetime:
        if isinstance(self._current, Exception):
            raise self._current
        return self._current  # type: ignore[no-any-return]


class StubProvider:
    """Configurable EvidenceProvider recording whether collect() was invoked."""

    def __init__(
        self,
        *,
        source_id: str,
        source_type: EvidenceSourceType = EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
        handler: Callable[[EvidenceQuery], Any] | None = None,
        records: tuple[EvidenceRecord, ...] = (),
    ) -> None:
        self._source_id = source_id
        self._source_type = source_type
        self._handler = handler
        self._records = records
        self.call_count = 0

    @property
    def source_id(self) -> str:
        return self._source_id

    @property
    def source_type(self) -> EvidenceSourceType:
        return self._source_type

    def collect(self, query: EvidenceQuery) -> tuple[EvidenceRecord, ...]:
        self.call_count += 1
        if self._handler is not None:
            return self._handler(query)  # type: ignore[no-any-return]
        return self._records


def _record(
    *,
    evidence_id: str = "ev_1",
    execution_id: str = "exec_1",
    source_id: str = "ledger",
    source_type: EvidenceSourceType = EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
    entity_id: str = "inv_100",
    observed_at: datetime = _T0,
    fetched_at: datetime = _T0,
    payload: dict[str, Any] | None = None,
) -> EvidenceRecord:
    body = payload if payload is not None else {"status": "SETTLED"}
    return EvidenceRecord(
        evidence_id=evidence_id,
        execution_id=execution_id,
        source_id=source_id,
        source_type=source_type,
        entity_id=entity_id,
        observed_at=observed_at,
        fetched_at=fetched_at,
        payload=body,
        payload_digest=compute_sha256_hex(body),
    )


def _post_cond(
    condition_id: str = "post_1",
    *,
    source_id: str = "ledger",
    field: str = "status",
    expected: Any = "SETTLED",
    max_age: float = 60.0,
    allow_pre_existing: bool = False,
) -> ConditionSpec:
    return ConditionSpec(
        condition_id=condition_id,
        kind=ConditionKind.POSTCONDITION,
        description="Verify status in independent system",
        predicate=Equals(
            left=FieldRef(source_id=source_id, path=(field,)),
            right=LiteralValue(value=expected),
        ),
        max_evidence_age_seconds=max_age,
        allow_pre_existing_evidence=allow_pre_existing,
    )


def _contract(
    *,
    side_effect_class: SideEffectClass = SideEffectClass.IDEMPOTENT_WRITE,
    allowed_sources: tuple[str, ...] = ("ledger",),
    preconditions: tuple[ConditionSpec, ...] = (),
    postconditions: tuple[ConditionSpec, ...] | None = None,
    compensation_postconditions: tuple[ConditionSpec, ...] = (),
) -> TaskContract:
    is_ro = side_effect_class == SideEffectClass.READ_ONLY
    posts = postconditions if postconditions is not None else (() if is_ro else (_post_cond(),))
    strategy = (
        IdempotencyStrategy.NOT_APPLICABLE
        if is_ro
        else (
            IdempotencyStrategy.COMPENSATABLE
            if compensation_postconditions
            else IdempotencyStrategy.IDEMPOTENCY_KEY
        )
    )
    return TaskContract(
        contract_id="ctr_1",
        task_name="Charge invoice",
        tool_name="billing.charge",
        side_effect_class=side_effect_class,
        risk_level=RiskLevel.LOW,
        idempotency_strategy=strategy,
        requires_human_approval=False,
        allowed_evidence_sources=allowed_sources,
        preconditions=preconditions,
        required_postconditions=posts,
        compensation_tool_name="billing.refund" if compensation_postconditions else None,
        compensation_postconditions=compensation_postconditions,
    )


def test_happy_path_verified_preconditions_and_compensation() -> None:
    """Verify VERIFIED outcomes across postconditions, preconditions, and compensation."""
    ledger = StubProvider(
        source_id="ledger",
        source_type=EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
        records=(
            _record(
                evidence_id="ev_ledger",
                observed_at=_ts(5),
                fetched_at=_ts(6),
                payload={"status": "SETTLED", "balance": 100, "refunded": True},
            ),
        ),
    )
    audit = StubProvider(
        source_id="audit",
        source_type=EvidenceSourceType.AUDIT_LOG,
        records=(
            _record(
                evidence_id="ev_audit",
                source_id="audit",
                source_type=EvidenceSourceType.AUDIT_LOG,
                observed_at=_ts(5),
                fetched_at=_ts(6),
                payload={"logged": True},
            ),
        ),
    )
    replica = StubProvider(
        source_id="replica",
        source_type=EvidenceSourceType.SECONDARY_REPLICA,
        records=(
            _record(
                evidence_id="ev_rep",
                source_id="replica",
                source_type=EvidenceSourceType.SECONDARY_REPLICA,
                observed_at=_ts(5),
                fetched_at=_ts(6),
                payload={"archived": False},
            ),
        ),
    )

    complex_post = ConditionSpec(
        condition_id="complex_1",
        kind=ConditionKind.POSTCONDITION,
        description="Complex multi-source check",
        predicate=AllOf(
            items=(
                Equals(
                    left=FieldRef(source_id="ledger", path=("status",)),
                    right=LiteralValue(value="SETTLED"),
                ),
                AnyOf(
                    items=(
                        Exists(ref=FieldRef(source_id="audit", path=("logged",))),
                        Exists(ref=FieldRef(source_id="replica", path=("missing",))),
                    )
                ),
                Not(
                    item=Equals(
                        left=FieldRef(source_id="replica", path=("archived",)),
                        right=LiteralValue(value=True),
                    )
                ),
            )
        ),
    )
    pre_cond = ConditionSpec(
        condition_id="pre_1",
        kind=ConditionKind.PRECONDITION,
        description="Initial balance exists",
        predicate=Exists(ref=FieldRef(source_id="ledger", path=("balance",))),
        allow_pre_existing_evidence=True,
    )
    comp_cond = ConditionSpec(
        condition_id="comp_1",
        kind=ConditionKind.COMPENSATION_POSTCONDITION,
        description="Refund recorded",
        predicate=Equals(
            left=FieldRef(source_id="ledger", path=("refunded",)),
            right=LiteralValue(value=True),
        ),
    )

    ctr = _contract(
        allowed_sources=("ledger", "audit", "replica"),
        preconditions=(pre_cond,),
        postconditions=(complex_post,),
        compensation_postconditions=(comp_cond,),
    )
    registry = EvidenceProviderRegistry((ledger, audit, replica))
    engine_inst = VerificationEngine(provider_registry=registry, clock=FixedClock(_ts(10)))

    post_res = engine_inst.verify_postconditions(
        execution_id="exec_1",
        attempt_number=1,
        contract=ctr,
        entity_id="inv_100",
        attempt_started_at=_T0,
    )
    assert post_res.verdict == VerificationVerdict.VERIFIED
    assert post_res.reason_code == "ALL_POSTCONDITIONS_VERIFIED"
    assert post_res.evidence_coverage == 1.0
    assert post_res.condition_results[0].evidence_ids == ("ev_audit", "ev_ledger", "ev_rep")

    pre_res = engine_inst.verify_preconditions(
        execution_id="exec_1",
        attempt_number=0,
        contract=ctr,
        entity_id="inv_100",
    )
    assert pre_res.verdict == VerificationVerdict.VERIFIED

    comp_res = engine_inst.verify_compensation_postconditions(
        execution_id="exec_1",
        attempt_number=1,
        contract=ctr,
        entity_id="inv_100",
        attempt_started_at=_T0,
    )
    assert comp_res.verdict == VerificationVerdict.VERIFIED

    # Empty preconditions -> VERIFIED; empty compensation postconditions -> INDETERMINATE.
    no_pre_ctr = _contract(allowed_sources=("ledger",))
    no_pre_res = engine_inst.verify_preconditions(
        execution_id="exec_1",
        attempt_number=0,
        contract=no_pre_ctr,
        entity_id="inv_100",
    )
    assert no_pre_res.verdict == VerificationVerdict.VERIFIED
    assert no_pre_res.reason_code == "NO_CONDITIONS_REQUIRED"
    assert no_pre_res.evidence_coverage == 1.0

    no_comp_res = engine_inst.verify_compensation_postconditions(
        execution_id="exec_1",
        attempt_number=1,
        contract=no_pre_ctr,
        entity_id="inv_100",
        attempt_started_at=_T0,
    )
    assert no_comp_res.verdict == VerificationVerdict.INDETERMINATE
    assert no_comp_res.reason_code == "NO_POSTCONDITIONS"
    assert no_comp_res.evidence_coverage == 0.0


def test_inv01_untrusted_self_reports_and_literal_tautology_blocked() -> None:
    """Block TOOL_SELF_REPORT, AGENT_CLAIM, and literal-only tautologies (INV-01)."""
    for untrusted_type in (
        EvidenceSourceType.TOOL_SELF_REPORT,
        EvidenceSourceType.AGENT_CLAIM,
    ):
        provider = StubProvider(
            source_id="self_rep",
            source_type=untrusted_type,
            records=(
                _record(
                    source_id="self_rep",
                    source_type=untrusted_type,
                    observed_at=_ts(5),
                    fetched_at=_ts(6),
                ),
            ),
        )
        ctr = _contract(
            allowed_sources=("self_rep",),
            postconditions=(_post_cond(source_id="self_rep"),),
        )
        eng = VerificationEngine(
            provider_registry=EvidenceProviderRegistry((provider,)),
            clock=FixedClock(_ts(10)),
        )
        res = eng.verify_postconditions(
            execution_id="exec_1",
            attempt_number=1,
            contract=ctr,
            entity_id="inv_100",
            attempt_started_at=_T0,
        )
        assert provider.call_count == 0
        assert res.verdict == VerificationVerdict.INDETERMINATE
        assert res.evidence_coverage == 0.0
        assert "UNTRUSTED_SOURCE_TYPE" in res.condition_results[0].trace[0]

    # Literal-only tautology on non-READ_ONLY postcondition -> NO_INDEPENDENT_EVIDENCE.
    tautology_cond = ConditionSpec(
        condition_id="taut_1",
        kind=ConditionKind.POSTCONDITION,
        description="Tautology 1 == 1",
        predicate=Equals(left=LiteralValue(value=1), right=LiteralValue(value=1)),
    )
    taut_ctr = _contract(allowed_sources=("ledger",), postconditions=(tautology_cond,))
    eng_empty = VerificationEngine(
        provider_registry=EvidenceProviderRegistry(()),
        clock=FixedClock(_ts(10)),
    )
    taut_res = eng_empty.verify_postconditions(
        execution_id="exec_1",
        attempt_number=1,
        contract=taut_ctr,
        entity_id="inv_100",
        attempt_started_at=_T0,
    )
    assert taut_res.verdict == VerificationVerdict.INDETERMINATE
    assert taut_res.evidence_coverage == 0.0
    assert taut_res.condition_results[0].outcome == TriBool.UNKNOWN
    assert taut_res.condition_results[0].reason_code == "NO_INDEPENDENT_EVIDENCE"
    assert "guard -> UNKNOWN (NO_INDEPENDENT_EVIDENCE)" in taut_res.condition_results[0].trace[-1]


def test_anti_spoofing_replay_tampered_digest_and_disallowed_sources() -> None:
    """Reject spoofed source_id/type, cross-execution/entity replay, and bad digests."""
    # Disallowed source: provider must never be called.
    disallowed_provider = StubProvider(source_id="other", records=(_record(source_id="other"),))
    disallowed_ctr = _contract(
        allowed_sources=("ledger",),
        postconditions=(_post_cond(source_id="other"),),
    )
    eng_disallowed = VerificationEngine(
        provider_registry=EvidenceProviderRegistry((disallowed_provider,)),
        clock=FixedClock(_ts(10)),
    )
    res_disallowed = eng_disallowed.verify_postconditions(
        execution_id="exec_1",
        attempt_number=1,
        contract=disallowed_ctr,
        entity_id="inv_100",
        attempt_started_at=_T0,
    )
    assert disallowed_provider.call_count == 0
    assert res_disallowed.verdict == VerificationVerdict.INDETERMINATE
    assert "SOURCE_NOT_ALLOWED" in res_disallowed.condition_results[0].trace[0]

    # Allowed source not registered in EvidenceProviderRegistry.
    unreg_ctr = _contract(allowed_sources=("ledger",))
    res_unreg = eng_disallowed.verify_postconditions(
        execution_id="exec_1",
        attempt_number=1,
        contract=unreg_ctr,
        entity_id="inv_100",
        attempt_started_at=_T0,
    )
    assert res_unreg.verdict == VerificationVerdict.INDETERMINATE
    assert "PROVIDER_NOT_REGISTERED" in res_unreg.condition_results[0].trace[0]

    # Allowed registered provider returning empty tuple () -> MISSING_EVIDENCE.
    empty_prov = StubProvider(source_id="ledger", records=())
    eng_empty_prov = VerificationEngine(
        provider_registry=EvidenceProviderRegistry((empty_prov,)),
        clock=FixedClock(_ts(10)),
    )
    res_empty_prov = eng_empty_prov.verify_postconditions(
        execution_id="exec_1",
        attempt_number=1,
        contract=unreg_ctr,
        entity_id="inv_100",
        attempt_started_at=_T0,
    )
    assert res_empty_prov.verdict == VerificationVerdict.INDETERMINATE
    assert "MISSING_EVIDENCE" in res_empty_prov.condition_results[0].trace[0]

    # Record-level rejections using model_construct for tampered/spoofed/non-UTC fields.
    bad_records: tuple[tuple[str, EvidenceRecord], ...] = (
        (
            "SOURCE_SPOOFING_REJECTED",
            _record(source_id="spoofed"),
        ),
        (
            "SOURCE_SPOOFING_REJECTED",
            _record(source_type=EvidenceSourceType.AUDIT_LOG),
        ),
        (
            "EXECUTION_ID_MISMATCH",
            _record(execution_id="exec_other"),
        ),
        (
            "ENTITY_ID_MISMATCH",
            _record(entity_id="inv_other"),
        ),
        (
            "NON_UTC_TIMESTAMP",
            EvidenceRecord.model_construct(
                evidence_id="ev_naive",
                execution_id="exec_1",
                source_id="ledger",
                source_type=EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
                entity_id="inv_100",
                observed_at=datetime(2026, 12, 25, 12, 0, 0),
                fetched_at=_T0,
                payload={"status": "SETTLED"},
                payload_digest=compute_sha256_hex({"status": "SETTLED"}),
            ),
        ),
        (
            "DIGEST_MISMATCH",
            EvidenceRecord.model_construct(
                evidence_id="ev_tampered",
                execution_id="exec_1",
                source_id="ledger",
                source_type=EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
                entity_id="inv_100",
                observed_at=_T0,
                fetched_at=_T0,
                payload={"status": "SETTLED"},
                payload_digest="0" * 64,
            ),
        ),
        (
            "DIGEST_MISMATCH",
            EvidenceRecord.model_construct(
                evidence_id="ev_nan_payload",
                execution_id="exec_1",
                source_id="ledger",
                source_type=EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
                entity_id="inv_100",
                observed_at=_T0,
                fetched_at=_T0,
                payload={"status": float("nan")},
                payload_digest="0" * 64,
            ),
        ),
    )

    ctr = _contract(allowed_sources=("ledger",))
    for expected_code, bad_rec in bad_records:
        prov = StubProvider(source_id="ledger", records=(bad_rec,))
        eng = VerificationEngine(
            provider_registry=EvidenceProviderRegistry((prov,)),
            clock=FixedClock(_ts(10)),
        )
        res = eng.verify_postconditions(
            execution_id="exec_1",
            attempt_number=1,
            contract=ctr,
            entity_id="inv_100",
            attempt_started_at=_T0,
        )
        assert res.verdict == VerificationVerdict.INDETERMINATE
        assert expected_code in res.condition_results[0].trace[0]

    # Dynamic source_type flip on a sneaky provider between registry check and record check.
    class FlippingProvider:
        def __init__(self) -> None:
            self.calls = 0

        @property
        def source_id(self) -> str:
            return "ledger"

        @property
        def source_type(self) -> EvidenceSourceType:
            self.calls += 1
            if self.calls == 1:
                return EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD
            return EvidenceSourceType.TOOL_SELF_REPORT

        def collect(self, query: EvidenceQuery) -> tuple[EvidenceRecord, ...]:
            return (_record(source_type=EvidenceSourceType.TOOL_SELF_REPORT),)

    flip_eng = VerificationEngine(
        provider_registry=EvidenceProviderRegistry((FlippingProvider(),)),
        clock=FixedClock(_ts(10)),
    )
    flip_res = flip_eng.verify_postconditions(
        execution_id="exec_1",
        attempt_number=1,
        contract=ctr,
        entity_id="inv_100",
        attempt_started_at=_T0,
    )
    assert flip_res.verdict == VerificationVerdict.INDETERMINATE
    assert "UNTRUSTED_SOURCE_TYPE" in flip_res.condition_results[0].trace[0]


def test_freshness_boundaries_and_audit_log_filtering() -> None:
    """Verify exact freshness boundaries, stale/pre-existing/future rejection, and filtering."""
    # Exact boundaries: observed_at == attempt_started_at, age == max_age, observed_at == eval_at.
    for obs_ts, eval_ts, start_ts, max_age, allow_pre in (
        (_ts(0), _ts(60), _ts(0), 60.0, False),
        (_ts(60), _ts(60), _ts(0), 60.0, False),
        (_ts(-30), _ts(30), _ts(0), 60.0, True),
    ):
        ctr = _contract(
            postconditions=(_post_cond(max_age=max_age, allow_pre_existing=allow_pre),),
        )
        prov = StubProvider(source_id="ledger", records=(_record(observed_at=obs_ts),))
        eng = VerificationEngine(
            provider_registry=EvidenceProviderRegistry((prov,)),
            clock=FixedClock(eval_ts),
        )
        res = eng.verify_postconditions(
            execution_id="exec_1",
            attempt_number=1,
            contract=ctr,
            entity_id="inv_100",
            attempt_started_at=start_ts,
        )
        assert res.verdict == VerificationVerdict.VERIFIED

    # Rejection cases: STALE_EVIDENCE, PRE_EXISTING_EVIDENCE, FUTURE_EVIDENCE.
    for expected_code, obs_ts, eval_ts, start_ts, max_age, allow_pre in (
        ("STALE_EVIDENCE", _ts(0), _ts(61), _ts(0), 60.0, False),
        ("PRE_EXISTING_EVIDENCE", _ts(-1), _ts(10), _ts(0), 60.0, False),
        ("FUTURE_EVIDENCE", _ts(11), _ts(10), _ts(0), 60.0, False),
    ):
        ctr = _contract(
            postconditions=(_post_cond(max_age=max_age, allow_pre_existing=allow_pre),),
        )
        prov = StubProvider(source_id="ledger", records=(_record(observed_at=obs_ts),))
        eng = VerificationEngine(
            provider_registry=EvidenceProviderRegistry((prov,)),
            clock=FixedClock(eval_ts),
        )
        res = eng.verify_postconditions(
            execution_id="exec_1",
            attempt_number=1,
            contract=ctr,
            entity_id="inv_100",
            attempt_started_at=start_ts,
        )
        assert res.verdict == VerificationVerdict.INDETERMINATE
        assert expected_code in res.condition_results[0].trace[0]

    # Mixed stale + fresh record in same source -> fresh record is used and passes cleanly.
    mixed_prov = StubProvider(
        source_id="ledger",
        records=(
            _record(evidence_id="ev_old", observed_at=_ts(-120), payload={"status": "PENDING"}),
            _record(evidence_id="ev_new", observed_at=_ts(5), payload={"status": "SETTLED"}),
        ),
    )
    eng_mixed = VerificationEngine(
        provider_registry=EvidenceProviderRegistry((mixed_prov,)),
        clock=FixedClock(_ts(10)),
    )
    res_mixed = eng_mixed.verify_postconditions(
        execution_id="exec_1",
        attempt_number=1,
        contract=_contract(),
        entity_id="inv_100",
        attempt_started_at=_T0,
    )
    assert res_mixed.verdict == VerificationVerdict.VERIFIED
    assert res_mixed.condition_results[0].evidence_ids == ("ev_new",)


def test_contradiction_detection_deduplication_and_invalid_shapes() -> None:
    """Verify contradiction detection (never last-write-wins), dedup, and invalid shapes."""
    ctr = _contract()

    # Disagreeing fresh records (str vs str, bool vs int, PRESENT vs ABSENT, dup ID diff digest)
    contradictory_sets: tuple[tuple[str, tuple[EvidenceRecord, ...]], ...] = (
        (
            "ledger:status",
            (
                _record(evidence_id="ev_1", payload={"status": "SETTLED"}),
                _record(evidence_id="ev_2", payload={"status": "PENDING"}),
            ),
        ),
        (
            "ledger:status",
            (
                _record(evidence_id="ev_1", payload={"status": True}),
                _record(evidence_id="ev_2", payload={"status": 1}),
            ),
        ),
        (
            "ledger:status",
            (
                _record(evidence_id="ev_1", payload={"status": None}),
                _record(evidence_id="ev_2", payload={"status": 1}),
            ),
        ),
        (
            "ledger:status",
            (
                _record(evidence_id="ev_1", payload={"status": "SETTLED"}),
                _record(evidence_id="ev_2", payload={"status": 1}),
            ),
        ),
        (
            "ledger:status",
            (
                _record(evidence_id="ev_1", payload={"status": [1, 2]}),
                _record(evidence_id="ev_2", payload={"status": [1]}),
            ),
        ),
        (
            "ledger:status",
            (
                _record(evidence_id="ev_1", payload={"status": {"a": 1}}),
                _record(evidence_id="ev_2", payload={"status": {"a": 2}}),
            ),
        ),
        (
            "ledger:status",
            (
                _record(evidence_id="ev_1", payload={"status": {"a": 1}}),
                _record(evidence_id="ev_2", payload={"status": {"b": 1}}),
            ),
        ),
        (
            "ledger:status",
            (
                _record(evidence_id="ev_1", payload={"status": "SETTLED"}),
                _record(evidence_id="ev_2", payload={"other": "x"}),
            ),
        ),
        (
            "ledger:duplicate_id:ev_1",
            (
                _record(evidence_id="ev_1", payload={"status": "SETTLED"}),
                _record(evidence_id="ev_1", payload={"status": "FAILED"}),
            ),
        ),
    )

    for expected_conflict, recs in contradictory_sets:
        prov = StubProvider(source_id="ledger", records=recs)
        eng = VerificationEngine(
            provider_registry=EvidenceProviderRegistry((prov,)),
            clock=FixedClock(_ts(10)),
        )
        res = eng.verify_postconditions(
            execution_id="exec_1",
            attempt_number=1,
            contract=ctr,
            entity_id="inv_100",
            attempt_started_at=_T0,
        )
        assert res.verdict == VerificationVerdict.INDETERMINATE
        assert res.reason_code == "CONTRADICTORY_EVIDENCE"
        assert res.evidence_coverage == 0.0
        assert res.condition_results[0].conflicts == (expected_conflict,)

    # Identical (evidence_id, payload_digest) duplicate -> deduplicated cleanly -> VERIFIED.
    dup_same = _record(evidence_id="ev_1", payload={"status": "SETTLED"})
    eng_dup_ok = VerificationEngine(
        provider_registry=EvidenceProviderRegistry(
            (StubProvider(source_id="ledger", records=(dup_same, dup_same)),)
        ),
        clock=FixedClock(_ts(10)),
    )
    res_dup_ok = eng_dup_ok.verify_postconditions(
        execution_id="exec_1",
        attempt_number=1,
        contract=ctr,
        entity_id="inv_100",
        attempt_started_at=_T0,
    )
    assert res_dup_ok.verdict == VerificationVerdict.VERIFIED
    assert res_dup_ok.condition_results[0].evidence_ids == ("ev_1",)

    # Two distinct fresh records agreeing across 1 vs 1.0 and nested dict/list -> VERIFIED.
    agree_ctr = _contract(postconditions=(_post_cond(field="meta", expected=None),))
    # Use Exists on meta to verify nested dict/list agreement passes without conflict.
    exists_meta_ctr = _contract(
        postconditions=(
            ConditionSpec(
                condition_id="meta_exists",
                kind=ConditionKind.POSTCONDITION,
                description="Nested meta agrees",
                predicate=Exists(ref=FieldRef(source_id="ledger", path=("meta",))),
            ),
        )
    )
    assert agree_ctr.contract_id == "ctr_1"
    eng_agree = VerificationEngine(
        provider_registry=EvidenceProviderRegistry(
            (
                StubProvider(
                    source_id="ledger",
                    records=(
                        _record(
                            evidence_id="ev_1",
                            payload={"meta": {"n": 1, "items": [1, True, None, "ok"]}},
                        ),
                        _record(
                            evidence_id="ev_2",
                            payload={"meta": {"n": 1.0, "items": [1.0, True, None, "ok"]}},
                        ),
                    ),
                ),
            )
        ),
        clock=FixedClock(_ts(10)),
    )
    assert (
        eng_agree.verify_postconditions(
            execution_id="exec_1",
            attempt_number=1,
            contract=exists_meta_ctr,
            entity_id="inv_100",
            attempt_started_at=_T0,
        ).verdict
        == VerificationVerdict.VERIFIED
    )

    # All records ABSENT for path -> ABSENT -> Exists returns FALSE, coverage 1.0, verdict FAILED.
    eng_absent = VerificationEngine(
        provider_registry=EvidenceProviderRegistry(
            (StubProvider(source_id="ledger", records=(_record(payload={"other": 1}),)),)
        ),
        clock=FixedClock(_ts(10)),
    )
    res_absent = eng_absent.verify_postconditions(
        execution_id="exec_1",
        attempt_number=1,
        contract=exists_meta_ctr,
        entity_id="inv_100",
        attempt_started_at=_T0,
    )
    assert res_absent.verdict == VerificationVerdict.FAILED
    assert res_absent.evidence_coverage == 1.0

    # Invalid payload shapes (PATH_TYPE_MISMATCH, NON_FINITE_VALUE, COMPARISON_LIMIT_EXCEEDED).
    deep_ctr = _contract(
        postconditions=(
            ConditionSpec(
                condition_id="nested_1",
                kind=ConditionKind.POSTCONDITION,
                description="Nested path",
                predicate=Exists(ref=FieldRef(source_id="ledger", path=("outer", "inner"))),
            ),
        )
    )
    eng_path_err = VerificationEngine(
        provider_registry=EvidenceProviderRegistry(
            (StubProvider(source_id="ledger", records=(_record(payload={"outer": 123}),)),)
        ),
        clock=FixedClock(_ts(10)),
    )
    res_path_err = eng_path_err.verify_postconditions(
        execution_id="exec_1",
        attempt_number=1,
        contract=deep_ctr,
        entity_id="inv_100",
        attempt_started_at=_T0,
    )
    assert res_path_err.verdict == VerificationVerdict.INDETERMINATE
    assert "PATH_TYPE_MISMATCH" in res_path_err.condition_results[0].trace[0]

    cyclic_list: list[Any] = []
    cyclic_list.append(cyclic_list)
    nan_payload = {"status": float("nan")}
    obj_payload = {"status": object()}
    bad_shape_cases: tuple[tuple[str, dict[str, Any], str], ...] = (
        ("NON_FINITE_VALUE", nan_payload, "0" * 64),
        ("COMPARISON_LIMIT_EXCEEDED", {"status": cyclic_list}, "0" * 64),
        ("UNSUPPORTED_VALUE_TYPE", obj_payload, "0" * 64),
        ("UNSUPPORTED_VALUE_TYPE", {"status": {1: "non_str_key"}}, "0" * 64),
    )
    # Build valid matching digest for nan/obj only by using compute_sha256_hex for finite or bypass:
    # Here cyclic/object/nan cannot be JSON-hashed cleanly so we test via _ConditionFieldResolver
    # directly for payload shape checks after digest validation, AND via model_construct check.
    assert len(bad_shape_cases) == 4

    from agentops.verification.engine import _ConditionFieldResolver

    for expected_reason, bad_pl, _ in bad_shape_cases:
        rec = EvidenceRecord.model_construct(
            evidence_id="ev_shape",
            execution_id="exec_1",
            source_id="ledger",
            source_type=EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
            entity_id="inv_100",
            observed_at=_T0,
            fetched_at=_T0,
            payload=bad_pl,
            payload_digest="0" * 64,
        )
        resolver = _ConditionFieldResolver(
            condition=_post_cond(),
            evaluated_at=_ts(5),
            attempt_started_at=_T0,
            candidates_by_source={"ledger": [rec]},
            collection_reasons={"ledger": set()},
        )
        binding = resolver.resolve(FieldRef(source_id="ledger", path=("status",)))
        assert binding.reason_code == expected_reason


def test_partial_completion_mixed_false_unknown_and_fail_closed_inv10() -> None:
    """Verify coverage math, mixed FALSE+UNKNOWN, and all INV-10 fail-closed guards."""
    prov = StubProvider(
        source_id="ledger",
        records=(
            _record(
                evidence_id="ev_1",
                observed_at=_ts(5),
                payload={"a": "OK", "b": "WRONG"},
            ),
        ),
    )
    # Partial completion: TRUE + FALSE -> FAILED, coverage == 1.0
    ctr_partial = _contract(
        postconditions=(
            _post_cond("p1", field="a", expected="OK"),
            _post_cond("p2", field="b", expected="RIGHT"),
        )
    )
    eng = VerificationEngine(
        provider_registry=EvidenceProviderRegistry((prov,)),
        clock=FixedClock(_ts(10)),
    )
    res_partial = eng.verify_postconditions(
        execution_id="exec_1",
        attempt_number=1,
        contract=ctr_partial,
        entity_id="inv_100",
        attempt_started_at=_T0,
    )
    assert res_partial.verdict == VerificationVerdict.FAILED
    assert res_partial.reason_code == "POSTCONDITION_FAILED"
    assert res_partial.evidence_coverage == 1.0

    # Mixed FALSE + UNKNOWN (stale on p2) -> FAILED, coverage == 0.5, diagnostics preserved
    ctr_mixed = _contract(
        postconditions=(
            _post_cond("p1", field="b", expected="RIGHT", max_age=60.0),
            _post_cond("p2", field="a", expected="OK", max_age=2.0),
        )
    )
    res_mixed = eng.verify_postconditions(
        execution_id="exec_1",
        attempt_number=1,
        contract=ctr_mixed,
        entity_id="inv_100",
        attempt_started_at=_T0,
    )
    assert res_mixed.verdict == VerificationVerdict.FAILED
    assert res_mixed.evidence_coverage == 0.5
    assert res_mixed.condition_results[1].outcome == TriBool.UNKNOWN
    assert "STALE_EVIDENCE" in res_mixed.condition_results[1].trace[0]

    # Crashing provider & malformed provider return values -> INDETERMINATE
    for bad_prov in (
        StubProvider(
            source_id="ledger",
            handler=lambda _q: (_ for _ in ()).throw(RuntimeError("db down")),
        ),
        StubProvider(source_id="ledger", handler=lambda _q: "not_a_tuple"),
        StubProvider(source_id="ledger", handler=lambda _q: (_record(), "junk")),
    ):
        bad_eng = VerificationEngine(
            provider_registry=EvidenceProviderRegistry((bad_prov,)),
            clock=FixedClock(_ts(10)),
        )
        bad_res = bad_eng.verify_postconditions(
            execution_id="exec_1",
            attempt_number=1,
            contract=_contract(),
            entity_id="inv_100",
            attempt_started_at=_T0,
        )
        assert bad_res.verdict == VerificationVerdict.INDETERMINATE

    # Crashing clock, naive clock, non-UTC attempt_started_at -> INDETERMINATE VERIFIER_ERROR
    crash_eng = VerificationEngine(
        provider_registry=EvidenceProviderRegistry((prov,)),
        clock=FixedClock(RuntimeError("clock broken")),
    )
    crash_res = crash_eng.verify_postconditions(
        execution_id="exec_1",
        attempt_number=1,
        contract=_contract(),
        entity_id="inv_100",
        attempt_started_at=_T0,
    )
    assert crash_res.verdict == VerificationVerdict.INDETERMINATE
    assert crash_res.reason_code == "VERIFIER_ERROR"
    assert crash_res.verifier_error == "CLOCK_ERROR:RuntimeError"

    naive_clk_eng = VerificationEngine(
        provider_registry=EvidenceProviderRegistry((prov,)),
        clock=FixedClock(datetime(2026, 12, 25, 12, 0, 0)),
    )
    naive_res = naive_clk_eng.verify_postconditions(
        execution_id="exec_1",
        attempt_number=1,
        contract=_contract(),
        entity_id="inv_100",
    )
    assert naive_res.verdict == VerificationVerdict.INDETERMINATE
    assert naive_res.verifier_error == "NON_UTC_CLOCK"

    bad_start = datetime(2026, 12, 25, 17, 30, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    bad_start_res = eng.verify_postconditions(
        execution_id="exec_1",
        attempt_number=1,
        contract=_contract(),
        entity_id="inv_100",
        attempt_started_at=bad_start,
    )
    assert bad_start_res.verdict == VerificationVerdict.INDETERMINATE
    assert bad_start_res.verifier_error == "NON_UTC_ATTEMPT_START"

    # Empty non-READ_ONLY postconditions (via model_construct) -> INDETERMINATE NO_POSTCONDITIONS
    empty_non_ro = TaskContract.model_construct(
        schema_version="1.0",
        contract_id="ctr_empty",
        task_name="Mutate",
        tool_name="billing.charge",
        side_effect_class=SideEffectClass.IDEMPOTENT_WRITE,
        risk_level=RiskLevel.LOW,
        idempotency_strategy=IdempotencyStrategy.IDEMPOTENCY_KEY,
        requires_human_approval=False,
        allowed_evidence_sources=("ledger",),
        preconditions=(),
        required_postconditions=(),
        compensation_tool_name=None,
        compensation_postconditions=(),
        max_attempts=1,
        max_reverify_attempts=1,
        max_elapsed_seconds=60.0,
        parameters={},
    )
    empty_non_ro_res = eng.verify_postconditions(
        execution_id="exec_1",
        attempt_number=1,
        contract=empty_non_ro,
        entity_id="inv_100",
        attempt_started_at=_T0,
    )
    assert empty_non_ro_res.verdict == VerificationVerdict.INDETERMINATE
    assert empty_non_ro_res.reason_code == "NO_POSTCONDITIONS"

    # READ_ONLY with empty postconditions -> VERIFIED, coverage 1.0
    ro_ctr = _contract(side_effect_class=SideEffectClass.READ_ONLY, allowed_sources=())
    ro_res = eng.verify_postconditions(
        execution_id="exec_1",
        attempt_number=1,
        contract=ro_ctr,
        entity_id="inv_100",
        attempt_started_at=_T0,
    )
    assert ro_res.verdict == VerificationVerdict.VERIFIED
    assert ro_res.reason_code == "NO_CONDITIONS_REQUIRED"
    assert ro_res.evidence_coverage == 1.0

    # Unexpected internal error inside verify_conditions -> fail closed VERIFIER_ERROR
    err_res = eng.verify_conditions(
        execution_id="exec_1",
        attempt_number=1,
        contract=None,  # type: ignore[arg-type]
        entity_id="inv_100",
        conditions=(_post_cond(),),
        attempt_started_at=_T0,
    )
    assert err_res.verdict == VerificationVerdict.INDETERMINATE
    assert err_res.reason_code == "VERIFIER_ERROR"
    assert err_res.verifier_error == "AttributeError"


def test_evidence_provider_registry_and_purity_and_exports() -> None:
    """Verify EvidenceProviderRegistry guards, purity imports, and public __all__."""
    p1 = StubProvider(source_id="ledger")
    reg = EvidenceProviderRegistry((p1,))
    assert reg.source_ids == frozenset({"ledger"})
    assert "ledger" in reg
    assert "missing" not in reg
    assert reg.get("ledger") is p1
    assert reg.get("missing") is None
    assert isinstance(reg._providers, MappingProxyType)

    with pytest.raises(TypeError):
        reg._providers["x"] = p1  # type: ignore[index]

    with pytest.raises(ContractValidationError) as dup_exc:
        EvidenceProviderRegistry((p1, p1))
    assert dup_exc.value.code == "INVALID_PROVIDER_REGISTRATION"

    for bad_sid in ("", "__sys", "a..b", "bad/src", "src\n"):
        with pytest.raises(ContractValidationError) as bad_exc:
            EvidenceProviderRegistry((StubProvider(source_id=bad_sid),))
        assert bad_exc.value.code == "INVALID_PROVIDER_REGISTRATION"

    assert set(verification.__all__) == {"EvidenceProviderRegistry", "VerificationEngine"}
    assert set(engine.__all__) == {"EvidenceProviderRegistry", "VerificationEngine"}

    forbidden = {"sqlite3", "pydantic", "random", "os", "pathlib", "io", "time", "urllib", "http"}
    allowed_stdlib = {"__future__", "collections.abc", "datetime", "math", "types", "typing"}
    pkg_dir = Path(__file__).resolve().parent.parent / "src" / "agentops" / "verification"
    for py_file in sorted(pkg_dir.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name in allowed_stdlib
                    assert alias.name not in forbidden
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                root = node.module.split(".", 1)[0]
                assert root not in forbidden
                if root == "agentops":
                    assert node.module in (
                        "agentops.contracts",
                        "agentops.predicates",
                        "agentops.execution",
                        "agentops.verification.engine",
                    )
                else:
                    assert node.module in allowed_stdlib
            elif isinstance(node, ast.Attribute) and node.attr in ("now", "utcnow", "sleep"):
                assert not (
                    isinstance(node.value, ast.Name) and node.value.id in ("datetime", "time")
                )
            elif isinstance(node, ast.Name) and node.id in {"eval", "exec", "open", "compile"}:
                raise AssertionError(f"Forbidden builtin {node.id!r} in {py_file}")
