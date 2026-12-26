"""End-to-end deterministic ExecutionRunner tests against Windows file-backed SQLiteEventLedger."""

from __future__ import annotations

import ast
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import pytest

from agentops import recovery
from agentops.contracts import (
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
    LiteralValue,
    RiskLevel,
    SideEffectClass,
    StrictScalar,
    TaskContract,
    ToolObservation,
    VerificationVerdict,
    compute_sha256_hex,
    compute_target_fingerprint,
)
from agentops.execution import (
    EvidenceQuery,
    IdempotencyReservation,
    LedgerEvent,
    ToolAdapter,
    ToolAdapterRegistry,
    ToolInvocationRequest,
)
from agentops.ledger import ChainVerificationReport, SQLiteEventLedger
from agentops.recovery import (
    ExecutionRunner,
    ExecutionRunResult,
    RecoveryPolicyConfig,
    RecoveryPolicyEngine,
    policy,
    runner,
)
from agentops.verification import EvidenceProviderRegistry, VerificationEngine

_T0 = datetime(2026, 12, 25, 14, 0, 0, tzinfo=UTC)


class FakeClock:
    """Deterministic virtual UTC clock advanced explicitly or via runner sleeper."""

    def __init__(self, initial: datetime = _T0) -> None:
        self._now = initial

    def now(self) -> datetime:
        return self._now

    def advance(self, seconds: float) -> None:
        self._now = self._now + timedelta(seconds=seconds)


class ScriptedToolAdapter:
    """Configurable ToolAdapter recording invocation requests and scripted outcomes."""

    def __init__(
        self,
        tool_name: str,
        *,
        clock: FakeClock,
        handler: Callable[[ToolInvocationRequest, int], ToolObservation] | None = None,
        statuses: tuple[
            Literal["SUCCESS", "FAILURE", "TIMEOUT", "ERROR", "ASYNC_ACCEPTED"], ...
        ] = ("SUCCESS",),
    ) -> None:
        self._tool_name = tool_name
        self._clock = clock
        self._handler = handler
        self._statuses = statuses
        self.requests: list[ToolInvocationRequest] = []

    @property
    def tool_name(self) -> str:
        return self._tool_name

    def execute(self, request: ToolInvocationRequest) -> ToolObservation:
        self.requests.append(request)
        call_idx = len(self.requests)
        if self._handler is not None:
            return self._handler(request, call_idx)
        status = self._statuses[min(call_idx - 1, len(self._statuses) - 1)]
        started = self._clock.now()
        self._clock.advance(0.1)
        ended = self._clock.now()
        return ToolObservation(
            attempt_id=request.attempt_id,
            tool_name=self._tool_name,
            reported_status=status,
            started_at=started,
            ended_at=ended,
        )


class ScriptedEvidenceProvider:
    """Independent EvidenceProvider returning scripted payloads per collect call."""

    def __init__(
        self,
        source_id: str,
        *,
        clock: FakeClock,
        responder: Callable[[EvidenceQuery, int, FakeClock], tuple[dict[str, Any], ...]],
        source_type: EvidenceSourceType = EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
    ) -> None:
        self._source_id = source_id
        self._source_type = source_type
        self._clock = clock
        self._responder = responder
        self.queries: list[EvidenceQuery] = []

    @property
    def source_id(self) -> str:
        return self._source_id

    @property
    def source_type(self) -> EvidenceSourceType:
        return self._source_type

    def collect(self, query: EvidenceQuery) -> tuple[EvidenceRecord, ...]:
        self.queries.append(query)
        idx = len(self.queries)
        payloads = self._responder(query, idx, self._clock)
        now = self._clock.now()
        records: list[EvidenceRecord] = []
        for pos, payload in enumerate(payloads):
            records.append(
                EvidenceRecord(
                    evidence_id=f"{self._source_id}-rec-{idx}-{pos}",
                    execution_id=query.execution_id,
                    source_id=self._source_id,
                    source_type=self._source_type,
                    entity_id=query.entity_id,
                    observed_at=now,
                    fetched_at=now,
                    payload=payload,
                    payload_digest=compute_sha256_hex(payload),
                )
            )
        return tuple(records)


def _postcondition(field_name: str = "status", expected: StrictScalar = "SETTLED") -> ConditionSpec:
    return ConditionSpec(
        condition_id=f"post_{field_name}",
        kind=ConditionKind.POSTCONDITION,
        description=f"Check {field_name}",
        predicate=Equals(
            left=FieldRef(source_id="ledger_api", path=(field_name,)),
            right=LiteralValue(value=expected),
        ),
    )


def _precondition() -> ConditionSpec:
    return ConditionSpec(
        condition_id="pre_active",
        kind=ConditionKind.PRECONDITION,
        description="Account active",
        predicate=Equals(
            left=FieldRef(source_id="ledger_api", path=("active",)),
            right=LiteralValue(value=True),
        ),
        allow_pre_existing_evidence=True,
    )


def _comp_postcondition() -> ConditionSpec:
    return ConditionSpec(
        condition_id="comp_refunded",
        kind=ConditionKind.COMPENSATION_POSTCONDITION,
        description="Refund committed",
        predicate=Equals(
            left=FieldRef(source_id="ledger_api", path=("refunded",)),
            right=LiteralValue(value=True),
        ),
    )


def _contract(
    *,
    tool_name: str = "billing.charge",
    side_effect_class: SideEffectClass = SideEffectClass.IDEMPOTENT_WRITE,
    risk_level: RiskLevel = RiskLevel.LOW,
    idempotency_strategy: IdempotencyStrategy = IdempotencyStrategy.IDEMPOTENCY_KEY,
    requires_human_approval: bool = False,
    with_precondition: bool = False,
    compensation_tool_name: str | None = None,
    max_attempts: int = 3,
    max_reverify_attempts: int = 3,
    max_elapsed_seconds: float = 300.0,
) -> TaskContract:
    comp_posts = (
        (_comp_postcondition(),)
        if idempotency_strategy == IdempotencyStrategy.COMPENSATABLE
        else ()
    )
    comp_tool = (
        compensation_tool_name or "billing.refund"
        if idempotency_strategy == IdempotencyStrategy.COMPENSATABLE
        else None
    )
    return TaskContract(
        contract_id="ctr_1",
        task_name="Guarded charge",
        tool_name=tool_name,
        side_effect_class=side_effect_class,
        risk_level=risk_level,
        idempotency_strategy=idempotency_strategy,
        requires_human_approval=requires_human_approval,
        allowed_evidence_sources=("ledger_api",),
        preconditions=(_precondition(),) if with_precondition else (),
        required_postconditions=(_postcondition(),),
        compensation_tool_name=comp_tool,
        compensation_postconditions=comp_posts,
        max_attempts=max_attempts,
        max_reverify_attempts=max_reverify_attempts,
        max_elapsed_seconds=max_elapsed_seconds,
        parameters={"invoice_id": "inv_100", "amount_cents": 2500},
    )


def _approval(
    *,
    approval_id: str,
    execution_id: str,
    action_type: str,
    tool_name: str,
    parameters: dict[str, Any],
    decision: Literal["APPROVED", "DENIED"] = "APPROVED",
    granted_at: datetime = _T0,
    expires_at: datetime | None = None,
) -> ApprovalRecord:
    return ApprovalRecord(
        approval_id=approval_id,
        execution_id=execution_id,
        action_type=action_type,
        target_fingerprint=compute_target_fingerprint(tool_name, parameters),
        approver_id="alice",
        decision=decision,
        granted_at=granted_at,
        expires_at=expires_at or (_T0 + timedelta(hours=1)),
        reason=f"Authorized {action_type}",
    )


def _make_runner(
    *,
    store: SQLiteEventLedger,
    clock: FakeClock,
    adapters: tuple[ToolAdapter, ...],
    providers: tuple[ScriptedEvidenceProvider, ...],
    policy_config: RecoveryPolicyConfig | None = None,
) -> ExecutionRunner:
    return ExecutionRunner(
        tool_registry=ToolAdapterRegistry(adapters),
        verifier=VerificationEngine(
            provider_registry=EvidenceProviderRegistry(providers),
            clock=clock,
        ),
        policy=RecoveryPolicyEngine(policy_config),
        ledger=store,
        clock=clock,
        sleeper=clock.advance,
    )


def test_happy_path_verified_with_preconditions_and_ledger_integrity(tmp_path: Path) -> None:
    """Scenario 1: preconditions + dispatch + postconditions -> VERIFIED with valid chain."""
    db_file = tmp_path / "happy.db"
    clock = FakeClock()
    adapter = ScriptedToolAdapter("billing.charge", clock=clock)
    provider = ScriptedEvidenceProvider(
        "ledger_api",
        clock=clock,
        responder=lambda _q, idx, _c: ({"active": True},) if idx == 1 else ({"status": "SETTLED"},),
    )
    ctr = _contract(with_precondition=True)

    with SQLiteEventLedger(db_file, clock=clock) as store:
        run_obj = _make_runner(store=store, clock=clock, adapters=(adapter,), providers=(provider,))
        res = run_obj.run(
            execution_id="exec_happy",
            contract=ctr,
            entity_id="inv_100",
            idempotency_key="idem_happy_1",
        )
        assert isinstance(res, ExecutionRunResult)
        assert res.final_state == ExecutionState.VERIFIED
        assert res.attempts == 1
        assert res.reverify_count == 0
        assert res.compensation_attempted is False
        assert res.duplicate_suppressed is False
        assert res.last_verification is not None
        assert res.last_verification.verdict == VerificationVerdict.VERIFIED
        assert len(adapter.requests) == 1
        assert adapter.requests[0].idempotency_key == "idem_happy_1"
        assert res.event_count == len(store.get_events("exec_happy"))
        assert store.verify_chain() == ChainVerificationReport(
            valid=True, checked_events=res.event_count
        )
        idem_status = store._conn.execute(
            "SELECT status FROM idempotency_keys WHERE idempotency_key = ?;",
            ("idem_happy_1",),
        ).fetchone()[0]
        assert idem_status == "VERIFIED"


def test_false_success_bounded_safe_retry_then_failed(tmp_path: Path) -> None:
    """Scenario 2: tool claims SUCCESS while evidence stays PENDING -> retry -> FAILED."""
    db_file = tmp_path / "false_success.db"
    clock = FakeClock()
    adapter = ScriptedToolAdapter("billing.charge", clock=clock, statuses=("SUCCESS", "SUCCESS"))
    provider = ScriptedEvidenceProvider(
        "ledger_api",
        clock=clock,
        responder=lambda _q, _idx, _c: ({"status": "PENDING"},),
    )
    ctr = _contract(max_attempts=2)

    with SQLiteEventLedger(db_file, clock=clock) as store:
        run_obj = _make_runner(store=store, clock=clock, adapters=(adapter,), providers=(provider,))
        res = run_obj.run(
            execution_id="exec_false_ok",
            contract=ctr,
            entity_id="inv_100",
            idempotency_key="idem_false_ok",
        )
        assert res.final_state == ExecutionState.FAILED
        assert res.attempts == 2
        assert res.last_observation is not None
        assert res.last_observation.reported_status == "SUCCESS"
        assert store.verify_chain().valid is True
        idem_status = store._conn.execute(
            "SELECT status FROM idempotency_keys WHERE idempotency_key = ?;",
            ("idem_false_ok",),
        ).fetchone()[0]
        assert idem_status == "FAILED"


def test_lost_ack_timeout_reverify_succeeds_without_duplicate_dispatch(tmp_path: Path) -> None:
    """Scenario 3: TIMEOUT + missing evidence -> WAIT_AND_REVERIFY -> VERIFIED (1 dispatch)."""
    db_file = tmp_path / "lost_ack.db"
    clock = FakeClock()
    adapter = ScriptedToolAdapter("billing.charge", clock=clock, statuses=("TIMEOUT",))
    provider = ScriptedEvidenceProvider(
        "ledger_api",
        clock=clock,
        responder=lambda _q, idx, _c: () if idx == 1 else ({"status": "SETTLED"},),
    )
    ctr = _contract(max_attempts=3, max_reverify_attempts=2)

    with SQLiteEventLedger(db_file, clock=clock) as store:
        run_obj = _make_runner(store=store, clock=clock, adapters=(adapter,), providers=(provider,))
        res = run_obj.run(
            execution_id="exec_lost_ack",
            contract=ctr,
            entity_id="inv_100",
            idempotency_key="idem_lost_ack",
        )
        assert res.final_state == ExecutionState.VERIFIED
        assert res.attempts == 1
        assert res.reverify_count == 1
        assert len(adapter.requests) == 1
        assert store.verify_chain().valid is True


def test_transient_failure_recovers_on_second_attempt(tmp_path: Path) -> None:
    """Scenario 4: attempt 1 fails -> bounded safe retry -> attempt 2 VERIFIED."""
    db_file = tmp_path / "transient.db"
    clock = FakeClock()
    adapter = ScriptedToolAdapter("billing.charge", clock=clock, statuses=("FAILURE", "SUCCESS"))
    provider = ScriptedEvidenceProvider(
        "ledger_api",
        clock=clock,
        responder=lambda _q, idx, _c: (
            ({"status": "FAILED"},) if idx == 1 else ({"status": "SETTLED"},)
        ),
    )
    ctr = _contract(max_attempts=2)

    with SQLiteEventLedger(db_file, clock=clock) as store:
        run_obj = _make_runner(store=store, clock=clock, adapters=(adapter,), providers=(provider,))
        res = run_obj.run(
            execution_id="exec_transient",
            contract=ctr,
            entity_id="inv_100",
            idempotency_key="idem_transient",
        )
        assert res.final_state == ExecutionState.VERIFIED
        assert res.attempts == 2
        assert store.verify_chain().valid is True


def test_duplicate_request_suppressed_and_conflicting_fingerprint_escalated(tmp_path: Path) -> None:
    """Scenario 5: duplicate idempotency_key suppresses dispatch; fingerprint conflict escalates."""
    db_file = tmp_path / "duplicates.db"
    clock = FakeClock()
    adapter = ScriptedToolAdapter("billing.charge", clock=clock)
    provider = ScriptedEvidenceProvider(
        "ledger_api",
        clock=clock,
        responder=lambda _q, _idx, _c: ({"status": "SETTLED"},),
    )
    ctr1 = _contract()
    ctr_conflict = ctr1.model_copy(
        update={"parameters": {"invoice_id": "inv_999", "amount_cents": 1}}
    )

    with SQLiteEventLedger(db_file, clock=clock) as store:
        run_obj = _make_runner(store=store, clock=clock, adapters=(adapter,), providers=(provider,))
        first = run_obj.run(
            execution_id="exec_orig",
            contract=ctr1,
            entity_id="inv_100",
            idempotency_key="idem_shared",
        )
        assert first.final_state == ExecutionState.VERIFIED
        assert first.attempts == 1

        dup = run_obj.run(
            execution_id="exec_dup",
            contract=ctr1,
            entity_id="inv_100",
            idempotency_key="idem_shared",
        )
        assert dup.final_state == ExecutionState.ESCALATED
        assert dup.attempts == 0
        assert dup.duplicate_suppressed is True

        conflict = run_obj.run(
            execution_id="exec_conflict",
            contract=ctr_conflict,
            entity_id="inv_999",
            idempotency_key="idem_shared",
        )
        assert conflict.final_state == ExecutionState.ESCALATED
        assert conflict.attempts == 0
        assert conflict.duplicate_suppressed is False
        assert any(
            e.event_type == "IDEMPOTENCY_CONFLICT" for e in store.get_events("exec_conflict")
        )
        assert len(adapter.requests) == 1
        assert store.verify_chain().valid is True


def test_unsafe_non_idempotent_or_irreversible_timeout_never_retries(tmp_path: Path) -> None:
    """Scenario 6: non-idempotent/irreversible TIMEOUT reverifies then ESCALATE (1 attempt)."""
    db_file = tmp_path / "unsafe_timeout.db"
    clock = FakeClock()
    provider = ScriptedEvidenceProvider(
        "ledger_api",
        clock=clock,
        responder=lambda _q, _idx, _c: (),
    )

    with SQLiteEventLedger(db_file, clock=clock) as store:
        # 6a. EXTERNAL_IRREVERSIBLE with TIMEOUT
        adapter = ScriptedToolAdapter("wire.send", clock=clock, statuses=("TIMEOUT",))
        ctr_irr = _contract(
            tool_name="wire.send",
            side_effect_class=SideEffectClass.EXTERNAL_IRREVERSIBLE,
            risk_level=RiskLevel.CRITICAL,
            idempotency_strategy=IdempotencyStrategy.IDEMPOTENCY_KEY,
            requires_human_approval=True,
            max_attempts=3,
            max_reverify_attempts=2,
        )
        run_obj = _make_runner(store=store, clock=clock, adapters=(adapter,), providers=(provider,))
        apr = _approval(
            approval_id="apr_wire",
            execution_id="exec_irr",
            action_type="DISPATCH",
            tool_name="wire.send",
            parameters=ctr_irr.parameters,
            granted_at=clock.now(),
            expires_at=clock.now() + timedelta(hours=1),
        )
        res_irr = run_obj.run(
            execution_id="exec_irr",
            contract=ctr_irr,
            entity_id="wire_1",
            idempotency_key="idem_wire",
            approvals=(apr,),
        )
        assert res_irr.final_state == ExecutionState.ESCALATED
        assert res_irr.attempts == 1
        assert res_irr.reverify_count == 2

        # 6b. NON_IDEMPOTENT_WRITE (COMPENSATABLE) with TIMEOUT
        comp_adapter = ScriptedToolAdapter("billing.refund", clock=clock)
        charge_adapter = ScriptedToolAdapter("billing.charge", clock=clock, statuses=("TIMEOUT",))
        ctr_non_idem = _contract(
            side_effect_class=SideEffectClass.NON_IDEMPOTENT_WRITE,
            idempotency_strategy=IdempotencyStrategy.COMPENSATABLE,
            max_attempts=3,
            max_reverify_attempts=2,
        )
        run_obj2 = _make_runner(
            store=store,
            clock=clock,
            adapters=(charge_adapter, comp_adapter),
            providers=(provider,),
        )
        res_non_idem = run_obj2.run(
            execution_id="exec_non_idem",
            contract=ctr_non_idem,
            entity_id="inv_100",
        )
        assert res_non_idem.final_state == ExecutionState.ESCALATED
        assert res_non_idem.attempts == 1
        assert res_non_idem.reverify_count == 2
        assert res_non_idem.compensation_attempted is False
        assert store.verify_chain().valid is True


def test_adapter_exception_synthesizes_non_proof_observation_and_recovers(tmp_path: Path) -> None:
    """Scenario 7: adapter raising RuntimeError synthesizes ERROR observation (is_proof=False)."""
    db_file = tmp_path / "adapter_exc.db"
    clock = FakeClock()

    def flaky_handler(req: ToolInvocationRequest, call_idx: int) -> ToolObservation:
        if call_idx == 1:
            raise RuntimeError("socket reset during dispatch")
        started = clock.now()
        clock.advance(0.1)
        return ToolObservation(
            attempt_id=req.attempt_id,
            tool_name=req.tool_name,
            reported_status="SUCCESS",
            started_at=started,
            ended_at=clock.now(),
        )

    adapter = ScriptedToolAdapter("billing.charge", clock=clock, handler=flaky_handler)
    provider = ScriptedEvidenceProvider(
        "ledger_api",
        clock=clock,
        responder=lambda _q, idx, _c: (
            ({"status": "FAILED"},) if idx == 1 else ({"status": "SETTLED"},)
        ),
    )
    ctr = _contract(max_attempts=2)

    with SQLiteEventLedger(db_file, clock=clock) as store:
        run_obj = _make_runner(store=store, clock=clock, adapters=(adapter,), providers=(provider,))
        res = run_obj.run(
            execution_id="exec_exc",
            contract=ctr,
            entity_id="inv_100",
            idempotency_key="idem_exc",
        )
        assert res.final_state == ExecutionState.VERIFIED
        assert res.attempts == 2
        dispatch_events = [
            e for e in store.get_events("exec_exc") if e.event_type == "TOOL_DISPATCH"
        ]
        assert dispatch_events[0].payload["reported_status"] == "ERROR"
        assert dispatch_events[0].payload["error_code"] == "RuntimeError"
        assert dispatch_events[0].payload["is_proof"] is False
        assert store.verify_chain().valid is True


def test_preconditions_allowlist_idempotency_required_and_clock_errors(tmp_path: Path) -> None:
    """Scenario 8: precondition FAIL/INDET, unallowlisted tool, missing key, non-UTC clock."""
    db_file = tmp_path / "prechecks.db"
    clock = FakeClock()
    adapter = ScriptedToolAdapter("billing.charge", clock=clock)

    with SQLiteEventLedger(db_file, clock=clock) as store:
        # Missing idempotency_key on keyed contract rejects before DB registration.
        provider_ok = ScriptedEvidenceProvider(
            "ledger_api", clock=clock, responder=lambda _q, _i, _c: ({"active": True},)
        )
        run_obj = _make_runner(
            store=store, clock=clock, adapters=(adapter,), providers=(provider_ok,)
        )
        with pytest.raises(ContractValidationError) as key_exc:
            run_obj.run(execution_id="exec_no_key", contract=_contract(), entity_id="inv_1")
        assert key_exc.value.code == "IDEMPOTENCY_KEY_REQUIRED"
        assert store.get_events("exec_no_key") == ()

        # Unallowlisted primary tool -> ABORTED, attempts=0.
        run_no_tool = _make_runner(store=store, clock=clock, adapters=(), providers=(provider_ok,))
        res_tool = run_no_tool.run(
            execution_id="exec_no_tool",
            contract=_contract(),
            entity_id="inv_1",
            idempotency_key="idem_no_tool",
        )
        assert res_tool.final_state == ExecutionState.ABORTED
        assert res_tool.attempts == 0

        # Precondition FAILED -> ABORTED, attempts=0.
        provider_pre_fail = ScriptedEvidenceProvider(
            "ledger_api", clock=clock, responder=lambda _q, _i, _c: ({"active": False},)
        )
        run_pre_fail = _make_runner(
            store=store, clock=clock, adapters=(adapter,), providers=(provider_pre_fail,)
        )
        res_pre_fail = run_pre_fail.run(
            execution_id="exec_pre_fail",
            contract=_contract(with_precondition=True),
            entity_id="inv_1",
            idempotency_key="idem_pre_fail",
        )
        assert res_pre_fail.final_state == ExecutionState.ABORTED
        assert res_pre_fail.attempts == 0

        # Precondition INDETERMINATE -> ESCALATED, attempts=0.
        provider_pre_missing = ScriptedEvidenceProvider(
            "ledger_api", clock=clock, responder=lambda _q, _i, _c: ()
        )
        run_pre_ind = _make_runner(
            store=store, clock=clock, adapters=(adapter,), providers=(provider_pre_missing,)
        )
        res_pre_ind = run_pre_ind.run(
            execution_id="exec_pre_ind",
            contract=_contract(with_precondition=True),
            entity_id="inv_1",
            idempotency_key="idem_pre_ind",
        )
        assert res_pre_ind.final_state == ExecutionState.ESCALATED
        assert res_pre_ind.attempts == 0
        assert store.verify_chain().valid is True

        # Non-UTC clock -> ContractValidationError.
        class NaiveClock:
            def now(self) -> datetime:
                return datetime(2026, 12, 25, 14, 0, 0)

        bad_runner = ExecutionRunner(
            tool_registry=ToolAdapterRegistry((adapter,)),
            verifier=VerificationEngine(
                provider_registry=EvidenceProviderRegistry((provider_ok,)),
                clock=clock,
            ),
            policy=RecoveryPolicyEngine(),
            ledger=store,
            clock=NaiveClock(),
        )
        with pytest.raises(ContractValidationError) as clk_exc:
            bad_runner.run(
                execution_id="exec_bad_clk",
                contract=_contract(),
                entity_id="inv_1",
                idempotency_key="idem_bad_clk",
            )
        assert clk_exc.value.code == "NON_UTC_TIMESTAMP"


def test_compensation_verified_failed_unallowlisted_and_ki017_high_risk_approval(
    tmp_path: Path,
) -> None:
    """Scenario 9: compensation lifecycle + KI-017 approval binding + comp key length."""
    db_file = tmp_path / "compensation.db"
    clock = FakeClock()

    with SQLiteEventLedger(db_file, clock=clock) as store:
        # 9a. LOW-risk compensation verified + 128-char primary key -> SAFE_ID_RE comp key.
        charge_ok = ScriptedToolAdapter("billing.charge", clock=clock, statuses=("FAILURE",))
        refund_ok = ScriptedToolAdapter("billing.refund", clock=clock, statuses=("SUCCESS",))
        provider_comp_ok = ScriptedEvidenceProvider(
            "ledger_api",
            clock=clock,
            responder=lambda q, _i, _c: (
                ({"refunded": True},) if q.entity_id == "refund_ent_1" else ({"status": "FAILED"},)
            ),
        )
        ctr_low = _contract(
            side_effect_class=SideEffectClass.NON_IDEMPOTENT_WRITE,
            idempotency_strategy=IdempotencyStrategy.COMPENSATABLE,
        )
        run_low = _make_runner(
            store=store,
            clock=clock,
            adapters=(charge_ok, refund_ok),
            providers=(provider_comp_ok,),
        )
        res_low = run_low.run(
            execution_id="exec_comp_low",
            contract=ctr_low,
            entity_id="charge_ent_1",
            compensation_entity_id="refund_ent_1",
            idempotency_key="k_short",
        )
        assert res_low.final_state == ExecutionState.COMPENSATED
        assert res_low.compensation_attempted is True
        assert refund_ok.requests[0].idempotency_key == "k_short:comp"

        # 128-char primary idempotency key derives SAFE_ID_RE-compliant <=128 char comp key.
        long_key = "k" * 128
        res_long_key = run_low.run(
            execution_id="exec_comp_longkey",
            contract=ctr_low,
            entity_id="charge_ent_1",
            compensation_entity_id="refund_ent_1",
            idempotency_key=long_key,
        )
        assert res_long_key.final_state == ExecutionState.COMPENSATED
        comp_key_sent = refund_ok.requests[1].idempotency_key
        assert comp_key_sent is not None
        assert comp_key_sent.startswith("comp-")
        assert len(comp_key_sent) <= 128

        # 9b. Compensation false-success (evidence refunded=False) -> ESCALATED.
        provider_comp_false = ScriptedEvidenceProvider(
            "ledger_api",
            clock=clock,
            responder=lambda _q, idx, _c: (
                ({"status": "FAILED"},) if idx == 1 else ({"refunded": False},)
            ),
        )
        run_comp_fail = _make_runner(
            store=store,
            clock=clock,
            adapters=(charge_ok, refund_ok),
            providers=(provider_comp_false,),
        )
        res_comp_false = run_comp_fail.run(
            execution_id="exec_comp_false",
            contract=ctr_low,
            entity_id="inv_100",
        )
        assert res_comp_false.final_state == ExecutionState.ESCALATED
        assert res_comp_false.compensation_attempted is True

        # 9c. Unallowlisted compensation tool -> ESCALATED without compensation execution.
        provider_comp_missing_tool = ScriptedEvidenceProvider(
            "ledger_api",
            clock=clock,
            responder=lambda _q, _i, _c: ({"status": "FAILED"},),
        )
        run_no_comp_tool = _make_runner(
            store=store,
            clock=clock,
            adapters=(charge_ok,),
            providers=(provider_comp_missing_tool,),
        )
        res_no_comp_tool = run_no_comp_tool.run(
            execution_id="exec_no_comp_tool",
            contract=ctr_low,
            entity_id="inv_100",
        )
        assert res_no_comp_tool.final_state == ExecutionState.ESCALATED
        assert res_no_comp_tool.compensation_attempted is False
        assert any(
            e.event_type == "COMPENSATION_TOOL_REJECTED"
            for e in store.get_events("exec_no_comp_tool")
        )

        # 9d. KI-017 HIGH-risk comp: missing COMPENSATE apr or wrong DISPATCH apr -> ESCALATED.
        ctr_high = _contract(
            side_effect_class=SideEffectClass.NON_IDEMPOTENT_WRITE,
            risk_level=RiskLevel.HIGH,
            idempotency_strategy=IdempotencyStrategy.COMPENSATABLE,
            requires_human_approval=True,
        )
        refund_high = ScriptedToolAdapter("billing.refund", clock=clock)
        run_high = _make_runner(
            store=store,
            clock=clock,
            adapters=(charge_ok, refund_high),
            providers=(provider_comp_ok,),
        )

        t_now = clock.now()
        apr_dispatch_only = _approval(
            approval_id="apr_disp_1",
            execution_id="exec_high_no_comp",
            action_type="DISPATCH",
            tool_name="billing.charge",
            parameters=ctr_high.parameters,
            granted_at=t_now,
            expires_at=t_now + timedelta(hours=1),
        )
        res_high_blocked = run_high.run(
            execution_id="exec_high_no_comp",
            contract=ctr_high,
            entity_id="charge_ent_1",
            compensation_entity_id="refund_ent_1",
            approvals=(apr_dispatch_only,),
        )
        assert res_high_blocked.final_state == ExecutionState.ESCALATED
        assert res_high_blocked.compensation_attempted is False
        assert len(refund_high.requests) == 0

        # Passing an extra DISPATCH approval disguised as valid does NOT satisfy COMPENSATE either.
        t_now = clock.now()
        apr_disp_2 = _approval(
            approval_id="apr_disp_2",
            execution_id="exec_high_wrong_fp",
            action_type="DISPATCH",
            tool_name="billing.charge",
            parameters=ctr_high.parameters,
            granted_at=t_now,
            expires_at=t_now + timedelta(hours=1),
        )
        apr_comp_wrong_fp = _approval(
            approval_id="apr_comp_bad_fp",
            execution_id="exec_high_wrong_fp",
            action_type="COMPENSATE",
            tool_name="billing.charge",  # bound to charge tool instead of billing.refund!
            parameters=ctr_high.parameters,
            granted_at=t_now,
            expires_at=t_now + timedelta(hours=1),
        )
        res_wrong_fp = run_high.run(
            execution_id="exec_high_wrong_fp",
            contract=ctr_high,
            entity_id="charge_ent_1",
            compensation_entity_id="refund_ent_1",
            approvals=(apr_disp_2, apr_comp_wrong_fp),
        )
        assert res_wrong_fp.final_state == ExecutionState.ESCALATED
        assert res_wrong_fp.compensation_attempted is False

        # Valid DISPATCH + valid COMPENSATE bound to billing.refund -> COMPENSATED!
        t_now = clock.now()
        apr_disp_3 = _approval(
            approval_id="apr_disp_3",
            execution_id="exec_high_ok",
            action_type="DISPATCH",
            tool_name="billing.charge",
            parameters=ctr_high.parameters,
            granted_at=t_now,
            expires_at=t_now + timedelta(hours=1),
        )
        apr_comp_ok = _approval(
            approval_id="apr_comp_ok",
            execution_id="exec_high_ok",
            action_type="COMPENSATE",
            tool_name="billing.refund",
            parameters=ctr_high.parameters,
            granted_at=t_now,
            expires_at=t_now + timedelta(hours=1),
        )
        res_high_ok = run_high.run(
            execution_id="exec_high_ok",
            contract=ctr_high,
            entity_id="charge_ent_1",
            compensation_entity_id="refund_ent_1",
            approvals=(apr_disp_3, apr_comp_ok),
        )
        assert res_high_ok.final_state == ExecutionState.COMPENSATED
        assert res_high_ok.compensation_attempted is True
        assert len(refund_high.requests) == 1
        assert store.verify_chain().valid is True


def test_high_risk_dispatch_and_retry_approval_flows(tmp_path: Path) -> None:
    """Scenario 10: dispatch/retry approvals: missing/denied -> ABORTED; valid -> VERIFIED."""
    db_file = tmp_path / "approvals.db"
    clock = FakeClock()
    adapter = ScriptedToolAdapter("billing.charge", clock=clock, statuses=("FAILURE", "SUCCESS"))
    ctr = _contract(
        risk_level=RiskLevel.HIGH,
        requires_human_approval=True,
        max_attempts=2,
    )

    with SQLiteEventLedger(db_file, clock=clock) as store:
        provider = ScriptedEvidenceProvider(
            "ledger_api",
            clock=clock,
            responder=lambda _q, idx, _c: (
                ({"status": "FAILED"},) if idx == 1 else ({"status": "SETTLED"},)
            ),
        )
        run_obj = _make_runner(store=store, clock=clock, adapters=(adapter,), providers=(provider,))

        # Missing dispatch approval -> ABORTED, attempts=0.
        res_missing = run_obj.run(
            execution_id="exec_apr_missing",
            contract=ctr,
            entity_id="inv_100",
            idempotency_key="idem_apr_1",
            approvals=(),
        )
        assert res_missing.final_state == ExecutionState.ABORTED
        assert res_missing.attempts == 0

        # Denied dispatch approval -> ABORTED, attempts=0.
        t_now = clock.now()
        apr_denied = _approval(
            approval_id="apr_denied",
            execution_id="exec_apr_denied",
            action_type="DISPATCH",
            tool_name="billing.charge",
            parameters=ctr.parameters,
            decision="DENIED",
            granted_at=t_now,
            expires_at=t_now + timedelta(hours=1),
        )
        res_denied = run_obj.run(
            execution_id="exec_apr_denied",
            contract=ctr,
            entity_id="inv_100",
            idempotency_key="idem_apr_2",
            approvals=(apr_denied,),
        )
        assert res_denied.final_state == ExecutionState.ABORTED
        assert res_denied.attempts == 0

        # Valid dispatch approval + missing retry approval -> ABORTED after attempt 1.
        t_now = clock.now()
        apr_disp_only = _approval(
            approval_id="apr_disp_only",
            execution_id="exec_retry_no_apr",
            action_type="DISPATCH",
            tool_name="billing.charge",
            parameters=ctr.parameters,
            granted_at=t_now,
            expires_at=t_now + timedelta(hours=1),
        )
        res_retry_abort = run_obj.run(
            execution_id="exec_retry_no_apr",
            contract=ctr,
            entity_id="inv_100",
            idempotency_key="idem_apr_3",
            approvals=(apr_disp_only,),
        )
        assert res_retry_abort.final_state == ExecutionState.ABORTED
        assert res_retry_abort.attempts == 1

        # Valid dispatch + valid retry approval -> VERIFIED with attempts=2.
        provider_ok2 = ScriptedEvidenceProvider(
            "ledger_api",
            clock=clock,
            responder=lambda _q, idx, _c: (
                ({"status": "FAILED"},) if idx == 1 else ({"status": "SETTLED"},)
            ),
        )
        adapter_ok2 = ScriptedToolAdapter(
            "billing.charge", clock=clock, statuses=("FAILURE", "SUCCESS")
        )
        run_ok2 = _make_runner(
            store=store, clock=clock, adapters=(adapter_ok2,), providers=(provider_ok2,)
        )
        t_now = clock.now()
        apr_disp_ok = _approval(
            approval_id="apr_disp_ok",
            execution_id="exec_retry_ok",
            action_type="DISPATCH",
            tool_name="billing.charge",
            parameters=ctr.parameters,
            granted_at=t_now,
            expires_at=t_now + timedelta(hours=1),
        )
        apr_retry_ok = _approval(
            approval_id="apr_retry_ok",
            execution_id="exec_retry_ok",
            action_type="RETRY",
            tool_name="billing.charge",
            parameters=ctr.parameters,
            granted_at=t_now,
            expires_at=t_now + timedelta(hours=1),
        )
        res_retry_ok = run_ok2.run(
            execution_id="exec_retry_ok",
            contract=ctr,
            entity_id="inv_100",
            idempotency_key="idem_apr_4",
            approvals=(apr_disp_ok, apr_retry_ok),
        )
        assert res_retry_ok.final_state == ExecutionState.VERIFIED
        assert res_retry_ok.attempts == 2
        assert store.verify_chain().valid is True


def test_deadline_overshoot_and_compensation_exception_fail_closed(tmp_path: Path) -> None:
    """Verify deadline overshoot during precheck/retry sleep and crashing comp_adapter."""
    db_file = tmp_path / "edge_paths.db"
    clock = FakeClock()

    with SQLiteEventLedger(db_file, clock=clock) as store:
        # 1. Precondition passes, then clock advances past max_elapsed_seconds -> ESCALATED.
        adapter_ok = ScriptedToolAdapter("billing.charge", clock=clock)
        ctr_short = _contract(with_precondition=True, max_elapsed_seconds=2.0)

        class AdvancingLedger:
            def __init__(self, inner: SQLiteEventLedger) -> None:
                self._inner = inner

            def register_execution(
                self, execution_id: str, contract: TaskContract, created_at: datetime
            ) -> None:
                self._inner.register_execution(execution_id, contract, created_at)

            def append_event(self, event: LedgerEvent) -> int:
                return self._inner.append_event(event)

            def get_events(self, execution_id: str) -> tuple[LedgerEvent, ...]:
                return self._inner.get_events(execution_id)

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
                res = self._inner.reserve_idempotency_key(
                    idempotency_key=idempotency_key,
                    execution_id=execution_id,
                    tool_name=tool_name,
                    request_fingerprint=request_fingerprint,
                    now=now,
                    expires_at=expires_at,
                )
                clock.advance(5.0)
                return res

            def update_idempotency_outcome(
                self,
                *,
                idempotency_key: str,
                status: Literal["DISPATCHED", "VERIFIED", "FAILED", "INDETERMINATE"],
                updated_at: datetime,
            ) -> None:
                self._inner.update_idempotency_outcome(
                    idempotency_key=idempotency_key,
                    status=status,
                    updated_at=updated_at,
                )

        provider_active_only = ScriptedEvidenceProvider(
            "ledger_api",
            clock=clock,
            responder=lambda _q, _i, _c: ({"active": True},),
        )
        run_pre_timeout = ExecutionRunner(
            tool_registry=ToolAdapterRegistry((adapter_ok,)),
            verifier=VerificationEngine(
                provider_registry=EvidenceProviderRegistry((provider_active_only,)),
                clock=clock,
            ),
            policy=RecoveryPolicyEngine(),
            ledger=AdvancingLedger(store),
            clock=clock,
            sleeper=clock.advance,
        )
        res_pre_to = run_pre_timeout.run(
            execution_id="exec_pre_timeout",
            contract=ctr_short,
            entity_id="inv_100",
            idempotency_key="idem_pre_to",
        )
        assert res_pre_to.final_state == ExecutionState.ESCALATED
        assert res_pre_to.attempts == 0

        # 2. Slow retry sleeper overshoots max_elapsed_seconds before 2nd dispatch -> ESCALATED.
        provider_fail = ScriptedEvidenceProvider(
            "ledger_api",
            clock=clock,
            responder=lambda _q, _i, _c: ({"status": "FAILED"},),
        )
        run_retry_timeout = ExecutionRunner(
            tool_registry=ToolAdapterRegistry((adapter_ok,)),
            verifier=VerificationEngine(
                provider_registry=EvidenceProviderRegistry((provider_fail,)),
                clock=clock,
            ),
            policy=RecoveryPolicyEngine(
                RecoveryPolicyConfig(base_retry_delay_seconds=1.0, max_retry_delay_seconds=2.0)
            ),
            ledger=store,
            clock=clock,
            sleeper=lambda _s: clock.advance(3.0),
        )
        res_retry_to = run_retry_timeout.run(
            execution_id="exec_retry_timeout",
            contract=_contract(max_attempts=3, max_elapsed_seconds=2.0),
            entity_id="inv_100",
            idempotency_key="idem_retry_to",
        )
        assert res_retry_to.final_state == ExecutionState.ESCALATED
        assert res_retry_to.attempts == 1

        # 3. Crashing comp_adapter synthesizes ERROR observation & fails closed.
        def crashing_comp(_req: ToolInvocationRequest, _idx: int) -> ToolObservation:
            raise RuntimeError("refund gateway unreachable")

        charge_fail = ScriptedToolAdapter("billing.charge", clock=clock, statuses=("FAILURE",))
        refund_crash = ScriptedToolAdapter("billing.refund", clock=clock, handler=crashing_comp)
        provider_no_refund = ScriptedEvidenceProvider(
            "ledger_api",
            clock=clock,
            responder=lambda _q, idx, _c: (
                ({"status": "FAILED"},) if idx == 1 else ({"refunded": False},)
            ),
        )
        ctr_comp = _contract(
            side_effect_class=SideEffectClass.NON_IDEMPOTENT_WRITE,
            idempotency_strategy=IdempotencyStrategy.COMPENSATABLE,
        )
        run_comp_crash = _make_runner(
            store=store,
            clock=clock,
            adapters=(charge_fail, refund_crash),
            providers=(provider_no_refund,),
        )
        res_comp_crash = run_comp_crash.run(
            execution_id="exec_comp_crash",
            contract=ctr_comp,
            entity_id="inv_100",
        )
        assert res_comp_crash.final_state == ExecutionState.ESCALATED
        assert res_comp_crash.compensation_attempted is True
        comp_events = [
            e
            for e in store.get_events("exec_comp_crash")
            if e.event_type == "COMPENSATION_DISPATCH"
        ]
        assert len(comp_events) == 1
        assert comp_events[0].payload["reported_status"] == "ERROR"
        assert comp_events[0].payload["error_code"] == "RuntimeError"
        assert comp_events[0].payload["is_proof"] is False
        assert store.verify_chain().valid is True


def test_recovery_package_purity_layering_and_public_exports() -> None:
    """Scenario 11: AST purity scan across src/agentops/recovery and public __all__ check."""
    expected_exports = {
        "ExecutionRunResult",
        "ExecutionRunner",
        "RecoveryContext",
        "RecoveryPolicyConfig",
        "RecoveryPolicyEngine",
    }
    assert set(recovery.__all__) == expected_exports
    assert set(policy.__all__) | set(runner.__all__) == expected_exports

    allowed_stdlib = {
        "__future__",
        "collections.abc",
        "dataclasses",
        "datetime",
        "math",
        "typing",
    }
    forbidden_roots = {"sqlite3", "random", "time", "urllib", "http", "subprocess", "socket"}
    forbidden_names = {"eval", "exec", "open", "compile"}

    pkg_dir = Path(__file__).resolve().parent.parent / "src" / "agentops" / "recovery"
    for py_file in sorted(pkg_dir.glob("*.py")):
        source = py_file.read_text(encoding="utf-8")
        assert "pydantic.v1" not in source
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name in allowed_stdlib
                    assert alias.name.split(".", 1)[0] not in forbidden_roots
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                root = node.module.split(".", 1)[0]
                assert root not in forbidden_roots
                assert not node.module.startswith("agentops.ledger")
                if root == "agentops":
                    assert node.module in (
                        "agentops.contracts",
                        "agentops.execution",
                        "agentops.verification",
                        "agentops.recovery.policy",
                        "agentops.recovery.runner",
                    )
                else:
                    assert node.module in allowed_stdlib
            elif isinstance(node, ast.Name) and node.id in forbidden_names:
                raise AssertionError(f"Forbidden builtin {node.id!r} in {py_file}")
            elif (
                isinstance(node, ast.Attribute)
                and node.attr in ("now", "sleep")
                and isinstance(node.value, ast.Name)
                and node.value.id in ("datetime", "time")
            ):
                raise AssertionError(
                    f"Forbidden wall-clock/sleep call {node.value.id}.{node.attr} in {py_file}"
                )
