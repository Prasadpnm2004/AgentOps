"""Baseline strategies A/B/C/D and isolated mechanism ablations over SimulatedWorld."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal, cast

from agentops.benchmark.metrics import StrategyName, TrialRecord
from agentops.contracts import (
    ApprovalRecord,
    EvidenceRecord,
    ExecutionState,
    IdempotencyConflictError,
    TaskContract,
    ToolObservation,
    UnauthorizedActionError,
    VerificationResult,
    VerificationVerdict,
    compute_target_fingerprint,
)
from agentops.contracts.enums import EvidenceSourceType
from agentops.execution import (
    Clock,
    EvidenceProvider,
    EvidenceQuery,
    IdempotencyReservation,
    LedgerEvent,
    LedgerStore,
    ToolAdapter,
    ToolAdapterRegistry,
    ToolInvocationRequest,
    validate_approval_record,
)
from agentops.ledger import SQLiteEventLedger
from agentops.recovery import (
    ExecutionRunner,
    ExecutionRunResult,
    RecoveryPolicyConfig,
    RecoveryPolicyEngine,
)
from agentops.simulator import (
    ScenarioFamily,
    ScenarioRequestSpec,
    ScenarioSpec,
    SimulatedWorld,
    VirtualClock,
)
from agentops.verification import EvidenceProviderRegistry, VerificationEngine

_ReportedOutcome = Literal["COMPLETED", "FAILED", "INDETERMINATE", "COMPENSATED", "ABORTED"]


@dataclass(frozen=True, slots=True)
class _SingleRequestOutcome:
    reported_outcome: _ReportedOutcome
    final_state: str
    attempts: int
    reverify_count: int
    compensation_attempted: bool
    duplicate_suppressed: bool
    evidence_coverage: float


def _map_runner_state(
    state: ExecutionState,
) -> _ReportedOutcome:
    if state == ExecutionState.VERIFIED:
        return "COMPLETED"
    if state == ExecutionState.FAILED:
        return "FAILED"
    if state == ExecutionState.COMPENSATED:
        return "COMPENSATED"
    if state == ExecutionState.ABORTED:
        return "ABORTED"
    return "INDETERMINATE"


def _select_dispatch_approval(approvals: tuple[ApprovalRecord, ...]) -> ApprovalRecord | None:
    for apr in approvals:
        if apr.action_type == "DISPATCH":
            return apr
    return None


class _CollapseUnknownVerifier(VerificationEngine):
    """Ablation wrapper collapsing INDETERMINATE (without verifier_error) to FAILED."""

    def __init__(self, inner: VerificationEngine) -> None:
        self._inner = inner

    def _rewrite(self, res: VerificationResult) -> VerificationResult:
        if res.verdict == VerificationVerdict.INDETERMINATE and res.verifier_error is None:
            return VerificationResult(
                execution_id=res.execution_id,
                attempt_number=res.attempt_number,
                verdict=VerificationVerdict.FAILED,
                reason_code="ABLATION_COLLAPSED_UNKNOWN",
                condition_results=(),
                evidence_coverage=res.evidence_coverage,
                evaluated_at=res.evaluated_at,
                verifier_error=None,
            )
        return res

    def verify_preconditions(
        self,
        *,
        execution_id: str,
        attempt_number: int,
        contract: TaskContract,
        entity_id: str,
        attempt_started_at: datetime | None = None,
    ) -> VerificationResult:
        return self._inner.verify_preconditions(
            execution_id=execution_id,
            attempt_number=attempt_number,
            contract=contract,
            entity_id=entity_id,
            attempt_started_at=attempt_started_at,
        )

    def verify_postconditions(
        self,
        *,
        execution_id: str,
        attempt_number: int,
        contract: TaskContract,
        entity_id: str,
        attempt_started_at: datetime | None = None,
    ) -> VerificationResult:
        return self._rewrite(
            self._inner.verify_postconditions(
                execution_id=execution_id,
                attempt_number=attempt_number,
                contract=contract,
                entity_id=entity_id,
                attempt_started_at=attempt_started_at,
            )
        )

    def verify_compensation_postconditions(
        self,
        *,
        execution_id: str,
        attempt_number: int,
        contract: TaskContract,
        entity_id: str,
        attempt_started_at: datetime | None = None,
    ) -> VerificationResult:
        return self._inner.verify_compensation_postconditions(
            execution_id=execution_id,
            attempt_number=attempt_number,
            contract=contract,
            entity_id=entity_id,
            attempt_started_at=attempt_started_at,
        )


class _FirstWriteWinsEvidenceProvider:
    """Ablation wrapper masking contradictory evidence pairs via first-record truncation."""

    def __init__(self, inner: EvidenceProvider) -> None:
        self._inner = inner

    @property
    def source_id(self) -> str:
        return self._inner.source_id

    @property
    def source_type(self) -> EvidenceSourceType:
        return self._inner.source_type

    def collect(self, query: EvidenceQuery) -> tuple[EvidenceRecord, ...]:
        return self._inner.collect(query)[:1]


class _NoOpIdempotencyLedger:
    """Ablation wrapper disabling persistent idempotency reservation and updates."""

    def __init__(self, inner: LedgerStore) -> None:
        self._inner = inner

    def register_execution(
        self,
        execution_id: str,
        contract: TaskContract,
        created_at: datetime,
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
        _ = (idempotency_key, tool_name, now, expires_at)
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
        _ = (idempotency_key, status, updated_at)


class _StripKeyToolAdapter:
    """Ablation wrapper stripping idempotency_key from outgoing ToolInvocationRequest."""

    def __init__(self, inner: ToolAdapter) -> None:
        self._inner = inner

    @property
    def tool_name(self) -> str:
        return self._inner.tool_name

    def execute(self, request: ToolInvocationRequest) -> ToolObservation:
        stripped = ToolInvocationRequest(
            execution_id=request.execution_id,
            attempt_id=request.attempt_id,
            tool_name=request.tool_name,
            idempotency_key=None,
            parameters=request.parameters,
        )
        return self._inner.execute(stripped)


def _run_baseline_a_or_b(
    *,
    req: ScenarioRequestSpec,
    world: SimulatedWorld,
    clock: VirtualClock,
    max_attempts: int,
) -> _SingleRequestOutcome:
    attempts = 0
    for attempt_num in range(1, max_attempts + 1):
        attempts = attempt_num
        inv = ToolInvocationRequest(
            execution_id=req.execution_id,
            attempt_id=f"{req.execution_id}-att-{attempt_num}",
            tool_name=req.contract.tool_name,
            idempotency_key=None,
            parameters=req.contract.parameters,
        )
        try:
            obs = world.tool_adapter.execute(inv)
        except Exception:
            clock.advance(0.1)
            continue
        clock.advance(0.1)
        if obs.reported_status == "SUCCESS":
            return _SingleRequestOutcome(
                reported_outcome="COMPLETED",
                final_state="COMPLETED",
                attempts=attempts,
                reverify_count=0,
                compensation_attempted=False,
                duplicate_suppressed=False,
                evidence_coverage=0.0,
            )
    return _SingleRequestOutcome(
        reported_outcome="FAILED",
        final_state="FAILED",
        attempts=attempts,
        reverify_count=0,
        compensation_attempted=False,
        duplicate_suppressed=False,
        evidence_coverage=0.0,
    )


def _run_baseline_c_request(
    *,
    req: ScenarioRequestSpec,
    world: SimulatedWorld,
    clock: VirtualClock,
    db_path: Path,
) -> _SingleRequestOutcome:
    """Modeled-in-simulator durable execution without independent postcondition verification."""
    with SQLiteEventLedger(db_path, busy_timeout_ms=10000, clock=clock) as store:
        started_at = clock.now()
        store.register_execution(req.execution_id, req.contract, started_at)
        seq = 0

        def log(event_type: str, attempt: int, payload: dict[str, object]) -> None:
            nonlocal seq
            seq += 1
            store.append_event(
                LedgerEvent(
                    event_id=f"{req.execution_id}-evt-{seq:04d}",
                    execution_id=req.execution_id,
                    execution_seq=seq,
                    event_type=event_type,
                    from_state=None,
                    to_state=None,
                    attempt_number=attempt,
                    actor="baseline_c",
                    payload=dict(payload),
                    occurred_at=clock.now(),
                )
            )

        fp = compute_target_fingerprint(req.contract.tool_name, req.contract.parameters)
        reserved_key: str | None = None
        if req.idempotency_key is not None:
            try:
                res = store.reserve_idempotency_key(
                    idempotency_key=req.idempotency_key,
                    execution_id=req.execution_id,
                    tool_name=req.contract.tool_name,
                    request_fingerprint=fp,
                    now=clock.now(),
                )
            except IdempotencyConflictError as exc:
                log("IDEMPOTENCY_CONFLICT", 0, {"code": exc.code})
                return _SingleRequestOutcome(
                    reported_outcome="INDETERMINATE",
                    final_state="ESCALATED",
                    attempts=0,
                    reverify_count=0,
                    compensation_attempted=False,
                    duplicate_suppressed=False,
                    evidence_coverage=0.0,
                )
            if res.outcome == "EXISTING":
                log("IDEMPOTENCY_DUPLICATE", 0, {"status": res.status})
                rep: _ReportedOutcome = "COMPLETED" if res.status == "VERIFIED" else "INDETERMINATE"
                return _SingleRequestOutcome(
                    reported_outcome=rep,
                    final_state="COMPLETED" if rep == "COMPLETED" else "ESCALATED",
                    attempts=0,
                    reverify_count=0,
                    compensation_attempted=False,
                    duplicate_suppressed=True,
                    evidence_coverage=0.0,
                )
            reserved_key = req.idempotency_key

        if req.contract.requires_human_approval:
            apr = _select_dispatch_approval(req.approvals)
            try:
                validate_approval_record(
                    apr,
                    execution_id=req.execution_id,
                    action_type="DISPATCH",
                    target_fingerprint=fp,
                    now=clock.now(),
                )
            except UnauthorizedActionError as exc:
                log("APPROVAL_REJECTED", 0, {"code": exc.code})
                if reserved_key is not None:
                    store.update_idempotency_outcome(
                        idempotency_key=reserved_key,
                        status="FAILED",
                        updated_at=clock.now(),
                    )
                return _SingleRequestOutcome(
                    reported_outcome="ABORTED",
                    final_state="ABORTED",
                    attempts=0,
                    reverify_count=0,
                    compensation_attempted=False,
                    duplicate_suppressed=False,
                    evidence_coverage=0.0,
                )

        attempts = 0
        for attempt_num in range(1, req.contract.max_attempts + 1):
            attempts = attempt_num
            if reserved_key is not None:
                store.update_idempotency_outcome(
                    idempotency_key=reserved_key,
                    status="DISPATCHED",
                    updated_at=clock.now(),
                )
            inv = ToolInvocationRequest(
                execution_id=req.execution_id,
                attempt_id=f"{req.execution_id}-att-{attempt_num}",
                tool_name=req.contract.tool_name,
                idempotency_key=reserved_key,
                parameters=req.contract.parameters,
            )
            status_str: str
            try:
                obs = world.tool_adapter.execute(inv)
                status_str = obs.reported_status
            except Exception as exc:
                status_str = f"ERROR:{type(exc).__name__}"
            clock.advance(0.1)
            log("TOOL_DISPATCH", attempt_num, {"reported_status": status_str})
            if status_str == "SUCCESS":
                if reserved_key is not None:
                    store.update_idempotency_outcome(
                        idempotency_key=reserved_key,
                        status="VERIFIED",
                        updated_at=clock.now(),
                    )
                return _SingleRequestOutcome(
                    reported_outcome="COMPLETED",
                    final_state="COMPLETED",
                    attempts=attempts,
                    reverify_count=0,
                    compensation_attempted=False,
                    duplicate_suppressed=False,
                    evidence_coverage=0.0,
                )

        if reserved_key is not None:
            store.update_idempotency_outcome(
                idempotency_key=reserved_key,
                status="FAILED",
                updated_at=clock.now(),
            )
        return _SingleRequestOutcome(
            reported_outcome="FAILED",
            final_state="FAILED",
            attempts=attempts,
            reverify_count=0,
            compensation_attempted=False,
            duplicate_suppressed=False,
            evidence_coverage=0.0,
        )


def _prepare_contract_for_strategy(contract: TaskContract, strategy: StrategyName) -> TaskContract:
    if strategy != StrategyName.D_NO_FRESHNESS:
        return contract
    relaxed_posts = tuple(
        cond.model_copy(
            update={"max_evidence_age_seconds": 1e9, "allow_pre_existing_evidence": True}
        )
        for cond in contract.required_postconditions
    )
    return contract.model_copy(update={"required_postconditions": relaxed_posts})


def _extract_runner_coverage(res: ExecutionRunResult) -> float:
    if res.last_verification is None:
        return 0.0
    return float(res.last_verification.evidence_coverage)


def _run_agentops_request(
    *,
    req: ScenarioRequestSpec,
    world: SimulatedWorld,
    clock: VirtualClock,
    db_path: Path,
    strategy: StrategyName,
) -> _SingleRequestOutcome:
    adapters: list[ToolAdapter] = []
    if strategy == StrategyName.D_NO_IDEMPOTENCY:
        adapters.append(_StripKeyToolAdapter(world.tool_adapter))
    else:
        adapters.append(world.tool_adapter)
    if world.compensation_adapter is not None:
        adapters.append(world.compensation_adapter)

    provider: EvidenceProvider = (
        _FirstWriteWinsEvidenceProvider(world.evidence_provider)
        if strategy == StrategyName.D_NO_CONFLICT
        else world.evidence_provider
    )

    base_verifier = VerificationEngine(
        provider_registry=EvidenceProviderRegistry((provider,)),
        clock=cast(Clock, clock),
    )
    verifier: VerificationEngine = (
        _CollapseUnknownVerifier(base_verifier)
        if strategy == StrategyName.D_COLLAPSE_UNKNOWN
        else base_verifier
    )

    policy_cfg = (
        RecoveryPolicyConfig(allow_reverify=False)
        if strategy == StrategyName.D_NO_REVERIFY
        else RecoveryPolicyConfig()
    )
    policy_engine = RecoveryPolicyEngine(policy_cfg)
    effective_contract = _prepare_contract_for_strategy(req.contract, strategy)

    with SQLiteEventLedger(db_path, busy_timeout_ms=10000, clock=cast(Clock, clock)) as raw_store:
        ledger_store: LedgerStore = (
            _NoOpIdempotencyLedger(raw_store)
            if strategy == StrategyName.D_NO_IDEMPOTENCY
            else raw_store
        )
        runner = ExecutionRunner(
            tool_registry=ToolAdapterRegistry(adapters),
            verifier=verifier,
            policy=policy_engine,
            ledger=ledger_store,
            clock=cast(Clock, clock),
            sleeper=lambda secs: _advance_clock(clock, secs),
        )
        res = runner.run(
            execution_id=req.execution_id,
            contract=effective_contract,
            entity_id=req.entity_id,
            idempotency_key=req.idempotency_key,
            approvals=req.approvals,
            compensation_entity_id=req.entity_id,
        )

    return _SingleRequestOutcome(
        reported_outcome=_map_runner_state(res.final_state),
        final_state=res.final_state.value,
        attempts=res.attempts,
        reverify_count=res.reverify_count,
        compensation_attempted=res.compensation_attempted,
        duplicate_suppressed=res.duplicate_suppressed,
        evidence_coverage=_extract_runner_coverage(res),
    )


def _advance_clock(clock: VirtualClock, secs: float) -> None:
    clock.advance(secs)


def _execute_pair(
    *,
    spec: ScenarioSpec,
    strategy: StrategyName,
    world: SimulatedWorld,
    clock: VirtualClock,
    db_path: Path | None,
) -> _SingleRequestOutcome:
    assert spec.secondary_request is not None
    reqs = (spec.primary_request, spec.secondary_request)
    is_concurrent = spec.family == ScenarioFamily.CONCURRENT_IDEMPOTENCY_COLLISION

    def run_single(req: ScenarioRequestSpec) -> _SingleRequestOutcome:
        if strategy == StrategyName.A_SELF_REPORT:
            return _run_baseline_a_or_b(req=req, world=world, clock=clock, max_attempts=1)
        if strategy == StrategyName.B_RETRY_ONLY:
            return _run_baseline_a_or_b(
                req=req, world=world, clock=clock, max_attempts=req.contract.max_attempts
            )
        assert db_path is not None
        if strategy == StrategyName.C_DURABLE_NO_VERIFICATION:
            return _run_baseline_c_request(req=req, world=world, clock=clock, db_path=db_path)
        return _run_agentops_request(
            req=req, world=world, clock=clock, db_path=db_path, strategy=strategy
        )

    if not is_concurrent:
        primary_out = run_single(reqs[0])
        secondary_out = run_single(reqs[1])
        return _SingleRequestOutcome(
            reported_outcome=primary_out.reported_outcome,
            final_state=primary_out.final_state,
            attempts=primary_out.attempts,
            reverify_count=primary_out.reverify_count,
            compensation_attempted=primary_out.compensation_attempted,
            duplicate_suppressed=(
                primary_out.duplicate_suppressed or secondary_out.duplicate_suppressed
            ),
            evidence_coverage=primary_out.evidence_coverage,
        )

    # Pre-initialize schema on the main thread before concurrent workers race via Barrier(2).
    if db_path is not None:
        with SQLiteEventLedger(db_path, busy_timeout_ms=10000, clock=cast(Clock, clock)):
            pass

    barrier = threading.Barrier(2)
    outputs: list[_SingleRequestOutcome | None] = [None, None]
    errors: list[Exception | None] = [None, None]

    def worker(
        idx: int,
        b: threading.Barrier = barrier,
        req_pair: tuple[ScenarioRequestSpec, ScenarioRequestSpec] = reqs,
    ) -> None:
        try:
            b.wait(timeout=10.0)
            outputs[idx] = run_single(req_pair[idx])
        except Exception as exc:
            errors[idx] = exc

    t0 = threading.Thread(target=worker, args=(0,))
    t1 = threading.Thread(target=worker, args=(1,))
    t0.start()
    t1.start()
    t0.join(timeout=20.0)
    t1.join(timeout=20.0)
    if t0.is_alive() or t1.is_alive():
        raise TimeoutError("Concurrent benchmark worker timed out")
    for err in errors:
        if err is not None:
            raise err

    out0 = outputs[0]
    out1 = outputs[1]
    assert out0 is not None and out1 is not None

    # Deterministically surface the accepted/completed execution outcome if one succeeded.
    if out0.reported_outcome == "COMPLETED":
        chosen = out0
    elif out1.reported_outcome == "COMPLETED":
        chosen = out1
    else:
        chosen = out0

    return _SingleRequestOutcome(
        reported_outcome=chosen.reported_outcome,
        final_state=chosen.final_state,
        attempts=chosen.attempts,
        reverify_count=chosen.reverify_count,
        compensation_attempted=chosen.compensation_attempted,
        duplicate_suppressed=out0.duplicate_suppressed or out1.duplicate_suppressed,
        evidence_coverage=chosen.evidence_coverage,
    )


def execute_strategy_trial(
    spec: ScenarioSpec,
    strategy: StrategyName,
    *,
    temp_dir: Path,
) -> TrialRecord:
    """Execute one strategy against a fresh SimulatedWorld and return an immutable TrialRecord."""
    clock = VirtualClock(spec.base_time)
    world = SimulatedWorld(spec, clock)
    needs_ledger = strategy not in (StrategyName.A_SELF_REPORT, StrategyName.B_RETRY_ONLY)
    db_path = (
        temp_dir / f"{strategy.value}_{spec.scenario_id}_{spec.seed}.db" if needs_ledger else None
    )

    start_ns = time.perf_counter_ns()
    if spec.secondary_request is not None:
        outcome = _execute_pair(
            spec=spec, strategy=strategy, world=world, clock=clock, db_path=db_path
        )
    elif strategy == StrategyName.A_SELF_REPORT:
        outcome = _run_baseline_a_or_b(
            req=spec.primary_request, world=world, clock=clock, max_attempts=1
        )
    elif strategy == StrategyName.B_RETRY_ONLY:
        outcome = _run_baseline_a_or_b(
            req=spec.primary_request,
            world=world,
            clock=clock,
            max_attempts=spec.primary_request.contract.max_attempts,
        )
    elif strategy == StrategyName.C_DURABLE_NO_VERIFICATION:
        assert db_path is not None
        outcome = _run_baseline_c_request(
            req=spec.primary_request, world=world, clock=clock, db_path=db_path
        )
    else:
        assert db_path is not None
        outcome = _run_agentops_request(
            req=spec.primary_request,
            world=world,
            clock=clock,
            db_path=db_path,
            strategy=strategy,
        )
    elapsed_ms = max(0.0, (time.perf_counter_ns() - start_ns) / 1_000_000.0)
    gt = world.snapshot_ground_truth()

    return TrialRecord(
        seed=spec.seed,
        split=spec.split,
        scenario_id=spec.scenario_id,
        family=spec.family,
        strategy=strategy,
        reported_outcome=outcome.reported_outcome,
        final_state=outcome.final_state,
        attempts=outcome.attempts,
        reverify_count=outcome.reverify_count,
        compensation_attempted=outcome.compensation_attempted,
        duplicate_suppressed=outcome.duplicate_suppressed,
        evidence_coverage=outcome.evidence_coverage,
        latency_ms=elapsed_ms,
        ground_truth=gt,
    )


__all__ = [
    "execute_strategy_trial",
]
