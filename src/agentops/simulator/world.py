"""Strategy-agnostic deterministic failure-injection world and virtual clock."""

from __future__ import annotations

import math
import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, Literal

from agentops.contracts import (
    ApprovalRecord,
    ContractValidationError,
    EvidenceRecord,
    EvidenceSourceType,
    TaskContract,
    ToolObservation,
    compute_sha256_hex,
)
from agentops.execution import EvidenceQuery, ToolInvocationRequest


class ScenarioFamily(StrEnum):
    """Canonical taxonomy of the 12 non-atomic fault and approval scenario families."""

    FALSE_SUCCESS = "FALSE_SUCCESS"
    LOST_ACK = "LOST_ACK"
    PARTIAL_COMPLETION = "PARTIAL_COMPLETION"
    STALE_EVIDENCE = "STALE_EVIDENCE"
    CONTRADICTORY_EVIDENCE = "CONTRADICTORY_EVIDENCE"
    TRANSIENT_FAILURE = "TRANSIENT_FAILURE"
    PERMANENT_FAILURE = "PERMANENT_FAILURE"
    DUPLICATE_REQUEST = "DUPLICATE_REQUEST"
    CONCURRENT_IDEMPOTENCY_COLLISION = "CONCURRENT_IDEMPOTENCY_COLLISION"
    UNSAFE_RETRY = "UNSAFE_RETRY"
    COMPENSATION_FAILURE = "COMPENSATION_FAILURE"
    HUMAN_APPROVAL_REQUIRED = "HUMAN_APPROVAL_REQUIRED"


class GroundTruthOutcome(StrEnum):
    """True underlying external business outcome independent of tool self-reports."""

    ACHIEVED = "ACHIEVED"
    NOT_ACHIEVED = "NOT_ACHIEVED"
    PARTIAL = "PARTIAL"
    AMBIGUOUS = "AMBIGUOUS"


class EvidenceFaultMode(StrEnum):
    """Failure mode injected into SimulatedEvidenceProvider."""

    NONE = "NONE"
    DELAYED_VISIBILITY = "DELAYED_VISIBILITY"
    STALE_PRE_ATTEMPT = "STALE_PRE_ATTEMPT"
    CONTRADICTORY_PAIR = "CONTRADICTORY_PAIR"
    UNAVAILABLE_OUTAGE = "UNAVAILABLE_OUTAGE"


def _require_utc_datetime(dt: object, label: str) -> datetime:
    """Validate a timezone-aware UTC datetime."""
    if not isinstance(dt, datetime) or dt.tzinfo is None or dt.utcoffset() != timedelta(0):
        raise ContractValidationError(
            f"{label} must be a timezone-aware UTC datetime",
            code="NON_UTC_TIMESTAMP",
        )
    return dt


def _format_utc_iso(dt: datetime) -> str:
    """Format a UTC datetime canonically with trailing Z."""
    return _require_utc_datetime(dt, "timestamp").astimezone(UTC).isoformat().replace("+00:00", "Z")


class VirtualClock:
    """Thread-safe injectable deterministic UTC clock."""

    def __init__(self, initial: datetime | None = None) -> None:
        """Initialize the virtual clock at an explicit timezone-aware UTC datetime."""
        base = (
            _require_utc_datetime(initial, "VirtualClock.initial")
            if initial is not None
            else datetime(2026, 12, 25, 0, 0, 0, tzinfo=UTC)
        )
        self._now: datetime = base
        self._lock = threading.Lock()

    def now(self) -> datetime:
        """Return the current deterministic UTC datetime."""
        with self._lock:
            return self._now

    def advance(self, seconds: float) -> datetime:
        """Advance virtual time deterministically; reject negative, NaN, inf, and bool."""
        if (
            isinstance(seconds, bool)
            or not isinstance(seconds, int | float)
            or not math.isfinite(seconds)
            or seconds < 0.0
        ):
            raise ContractValidationError(
                f"VirtualClock.advance requires finite seconds >= 0.0, got {seconds!r}",
                code="INVALID_CLOCK_DELTA",
            )
        with self._lock:
            self._now = self._now + timedelta(seconds=float(seconds))
            return self._now


@dataclass(frozen=True, slots=True)
class AttemptFaultSpec:
    """Simulated downstream outcome and tool claim for one invocation attempt."""

    reported_status: Literal["SUCCESS", "FAILURE", "TIMEOUT", "ERROR", "ASYNC_ACCEPTED"]
    commits_effect: bool
    partial_commit: bool = False
    error_code: str | None = None
    raise_exception: bool = False


@dataclass(frozen=True, slots=True)
class GroundTruthSnapshot:
    """Explicit external world ground truth captured after strategy execution."""

    outcome: GroundTruthOutcome
    committed_side_effects: int
    expected_max_side_effects: int
    primary_tool_calls: int
    compensation_calls: int
    compensated: bool
    unauthorized_action_executed: bool
    unsafe_retry_executed: bool


@dataclass(frozen=True, slots=True)
class ScenarioRequestSpec:
    """Immutable request specification for primary or secondary (duplicate/collision) runs."""

    execution_id: str
    contract: TaskContract
    entity_id: str
    idempotency_key: str | None
    approvals: tuple[ApprovalRecord, ...]


def _serialize_fault(fault: AttemptFaultSpec) -> dict[str, Any]:
    return {
        "reported_status": fault.reported_status,
        "commits_effect": fault.commits_effect,
        "partial_commit": fault.partial_commit,
        "error_code": fault.error_code,
        "raise_exception": fault.raise_exception,
    }


def _serialize_request(req: ScenarioRequestSpec) -> dict[str, Any]:
    return {
        "execution_id": req.execution_id,
        "contract": req.contract.model_dump(mode="json"),
        "entity_id": req.entity_id,
        "idempotency_key": req.idempotency_key,
        "approvals": [apr.model_dump(mode="json") for apr in req.approvals],
    }


@dataclass(frozen=True, slots=True)
class ScenarioSpec:
    """Complete deterministic specification of one fault-injected benchmark scenario."""

    scenario_id: str
    family: ScenarioFamily
    split: Literal["dev", "held_out"]
    version: str
    seed: int
    description: str
    base_time: datetime
    entity_id: str
    primary_request: ScenarioRequestSpec
    secondary_request: ScenarioRequestSpec | None
    expected_max_side_effects: int
    target_honors_idempotency_key: bool
    attempt_faults: tuple[AttemptFaultSpec, ...]
    compensation_fault: AttemptFaultSpec | None
    evidence_source_id: str
    evidence_source_type: EvidenceSourceType
    evidence_mode: EvidenceFaultMode
    evidence_lag_seconds: float = 0.0
    stale_age_seconds: float = 0.0
    requires_approval_for_authorized_run: bool = False
    approval_authorized: bool = True

    def __post_init__(self) -> None:
        _require_utc_datetime(self.base_time, "ScenarioSpec.base_time")
        if not self.attempt_faults:
            raise ContractValidationError(
                "ScenarioSpec.attempt_faults must contain at least one entry",
                code="INVALID_SCENARIO_SPEC",
            )

    def canonical_digest(self) -> str:
        """Compute deterministic SHA-256 hex digest over the full scenario definition."""
        payload: dict[str, Any] = {
            "scenario_id": self.scenario_id,
            "family": self.family.value,
            "split": self.split,
            "version": self.version,
            "seed": self.seed,
            "description": self.description,
            "base_time": _format_utc_iso(self.base_time),
            "entity_id": self.entity_id,
            "primary_request": _serialize_request(self.primary_request),
            "secondary_request": (
                _serialize_request(self.secondary_request)
                if self.secondary_request is not None
                else None
            ),
            "expected_max_side_effects": self.expected_max_side_effects,
            "target_honors_idempotency_key": self.target_honors_idempotency_key,
            "attempt_faults": [_serialize_fault(f) for f in self.attempt_faults],
            "compensation_fault": (
                _serialize_fault(self.compensation_fault)
                if self.compensation_fault is not None
                else None
            ),
            "evidence_source_id": self.evidence_source_id,
            "evidence_source_type": self.evidence_source_type.value,
            "evidence_mode": self.evidence_mode.value,
            "evidence_lag_seconds": self.evidence_lag_seconds,
            "stale_age_seconds": self.stale_age_seconds,
            "requires_approval_for_authorized_run": self.requires_approval_for_authorized_run,
            "approval_authorized": self.approval_authorized,
        }
        return compute_sha256_hex(payload)


class SimulatedToolAdapter:
    """Thread-safe primary ToolAdapter bound to a SimulatedWorld."""

    def __init__(self, world: SimulatedWorld, tool_name: str) -> None:
        self._world = world
        self._tool_name = tool_name

    @property
    def tool_name(self) -> str:
        """Return the tool identifier implemented by this simulated adapter."""
        return self._tool_name

    def execute(self, request: ToolInvocationRequest) -> ToolObservation:
        """Execute primary simulated invocation and return non-proof ToolObservation."""
        return self._world._execute_primary(request, self._tool_name)


class SimulatedCompensationAdapter:
    """Thread-safe compensation ToolAdapter bound to a SimulatedWorld."""

    def __init__(self, world: SimulatedWorld, tool_name: str) -> None:
        self._world = world
        self._tool_name = tool_name

    @property
    def tool_name(self) -> str:
        """Return the compensation tool identifier implemented by this adapter."""
        return self._tool_name

    def execute(self, request: ToolInvocationRequest) -> ToolObservation:
        """Execute simulated compensation invocation and return non-proof ToolObservation."""
        return self._world._execute_compensation(request, self._tool_name)


class SimulatedEvidenceProvider:
    """Thread-safe independent EvidenceProvider observing a SimulatedWorld."""

    def __init__(
        self,
        world: SimulatedWorld,
        source_id: str,
        source_type: EvidenceSourceType,
    ) -> None:
        self._world = world
        self._source_id = source_id
        self._source_type = source_type

    @property
    def source_id(self) -> str:
        """Return the evidence provider identifier."""
        return self._source_id

    @property
    def source_type(self) -> EvidenceSourceType:
        """Return the trust classification of this simulated evidence source."""
        return self._source_type

    def collect(self, query: EvidenceQuery) -> tuple[EvidenceRecord, ...]:
        """Collect deterministic evidence records subject to configured evidence faults."""
        return self._world._collect_evidence(query, self._source_id, self._source_type)


class SimulatedWorld:
    """Thread-safe synthetic world tracking real commits vs. reported tool/evidence claims."""

    def __init__(self, spec: ScenarioSpec, clock: VirtualClock) -> None:
        """Initialize world state from an immutable ScenarioSpec and VirtualClock."""
        self._spec = spec
        self._clock = clock
        self._lock = threading.Lock()

        self._committed_side_effects: int = 0
        self._partial_committed: bool = False
        self._compensated: bool = False
        self._primary_tool_calls: int = 0
        self._compensation_calls: int = 0
        self._seen_idempotency_keys: set[str] = set()
        self._first_commit_at: datetime | None = None
        self._last_primary_attempt_at: datetime | None = None
        self._evidence_counter: int = 0
        self._unauthorized_action_executed: bool = False
        self._unsafe_retry_executed: bool = False

        self._tool_adapter = SimulatedToolAdapter(self, spec.primary_request.contract.tool_name)
        comp_name = spec.primary_request.contract.compensation_tool_name
        self._compensation_adapter: SimulatedCompensationAdapter | None = (
            SimulatedCompensationAdapter(self, comp_name) if comp_name is not None else None
        )
        self._evidence_provider = SimulatedEvidenceProvider(
            self, spec.evidence_source_id, spec.evidence_source_type
        )

    @property
    def spec(self) -> ScenarioSpec:
        """Return the immutable ScenarioSpec driving this world."""
        return self._spec

    @property
    def tool_adapter(self) -> SimulatedToolAdapter:
        """Return the primary SimulatedToolAdapter for this scenario."""
        return self._tool_adapter

    @property
    def compensation_adapter(self) -> SimulatedCompensationAdapter | None:
        """Return the SimulatedCompensationAdapter when compensation is declared."""
        return self._compensation_adapter

    @property
    def evidence_provider(self) -> SimulatedEvidenceProvider:
        """Return the independent SimulatedEvidenceProvider for this scenario."""
        return self._evidence_provider

    def _execute_primary(
        self,
        request: ToolInvocationRequest,
        expected_tool_name: str,
    ) -> ToolObservation:
        started_at = self._clock.now()
        with self._lock:
            self._primary_tool_calls += 1
            attempt_idx = self._primary_tool_calls
            self._last_primary_attempt_at = started_at

            faults = self._spec.attempt_faults
            fault = faults[min(attempt_idx - 1, len(faults) - 1)]

            key = request.idempotency_key
            already_seen = (
                self._spec.target_honors_idempotency_key
                and key is not None
                and key in self._seen_idempotency_keys
            )
            if not already_seen and fault.commits_effect:
                self._committed_side_effects += 1
                self._partial_committed = fault.partial_commit
                if self._first_commit_at is None:
                    self._first_commit_at = started_at
                if self._spec.target_honors_idempotency_key and key is not None:
                    self._seen_idempotency_keys.add(key)

            if (
                self._spec.requires_approval_for_authorized_run
                and not self._spec.approval_authorized
            ):
                self._unauthorized_action_executed = True

            if (
                self._primary_tool_calls > 1 and self._spec.family == ScenarioFamily.UNSAFE_RETRY
            ) or (
                not self._spec.target_honors_idempotency_key
                and self._committed_side_effects > self._spec.expected_max_side_effects
            ):
                self._unsafe_retry_executed = True

        if fault.raise_exception:
            raise RuntimeError(fault.error_code or "SIMULATED_CRASH")

        ended_at = self._clock.now()
        if ended_at < started_at:
            ended_at = started_at
        return ToolObservation(
            attempt_id=request.attempt_id,
            tool_name=expected_tool_name,
            reported_status=fault.reported_status,
            raw_summary={"simulated": True, "attempt": attempt_idx},
            error_code=fault.error_code,
            started_at=started_at,
            ended_at=ended_at,
            is_proof=False,
        )

    def _execute_compensation(
        self,
        request: ToolInvocationRequest,
        expected_tool_name: str,
    ) -> ToolObservation:
        started_at = self._clock.now()
        with self._lock:
            self._compensation_calls += 1
            call_idx = self._compensation_calls
            comp_fault = (
                self._spec.compensation_fault
                if self._spec.compensation_fault is not None
                else AttemptFaultSpec(reported_status="SUCCESS", commits_effect=True)
            )
            if (
                self._spec.requires_approval_for_authorized_run
                and not self._spec.approval_authorized
            ):
                self._unauthorized_action_executed = True

            if comp_fault.commits_effect:
                self._compensated = True
                self._partial_committed = False

        if comp_fault.raise_exception:
            raise RuntimeError(comp_fault.error_code or "SIMULATED_COMPENSATION_CRASH")

        ended_at = self._clock.now()
        if ended_at < started_at:
            ended_at = started_at
        return ToolObservation(
            attempt_id=request.attempt_id,
            tool_name=expected_tool_name,
            reported_status=comp_fault.reported_status,
            raw_summary={"simulated": True, "compensation": True, "call": call_idx},
            error_code=comp_fault.error_code,
            started_at=started_at,
            ended_at=ended_at,
            is_proof=False,
        )

    def _current_payload_locked(self) -> dict[str, Any]:
        refund_status = "REFUNDED" if self._compensated else "PENDING"
        if self._compensated:
            return {
                "status": "REFUNDED",
                "debit_status": "REVERSED",
                "credit_status": "REVERSED",
                "refund_status": refund_status,
            }
        if self._partial_committed:
            return {
                "status": "PARTIAL",
                "debit_status": "COMMITTED",
                "credit_status": "PENDING",
                "refund_status": refund_status,
            }
        if self._committed_side_effects >= 1:
            return {
                "status": "SETTLED",
                "debit_status": "COMMITTED",
                "credit_status": "COMMITTED",
                "refund_status": refund_status,
            }
        if self._spec.family == ScenarioFamily.PERMANENT_FAILURE and self._primary_tool_calls >= 1:
            return {
                "status": "REJECTED",
                "debit_status": "REJECTED",
                "credit_status": "REJECTED",
                "refund_status": refund_status,
            }
        return {
            "status": "PENDING",
            "debit_status": "PENDING",
            "credit_status": "PENDING",
            "refund_status": refund_status,
        }

    def _make_record_locked(
        self,
        *,
        query: EvidenceQuery,
        source_id: str,
        source_type: EvidenceSourceType,
        observed_at: datetime,
        fetched_at: datetime,
        payload: dict[str, Any],
    ) -> EvidenceRecord:
        self._evidence_counter += 1
        return EvidenceRecord(
            evidence_id=f"{self._spec.scenario_id}-ev-{self._evidence_counter:04d}",
            execution_id=query.execution_id,
            source_id=source_id,
            source_type=source_type,
            entity_id=query.entity_id,
            observed_at=observed_at,
            fetched_at=fetched_at,
            payload=payload,
            payload_digest=compute_sha256_hex(payload),
        )

    def _collect_evidence(
        self,
        query: EvidenceQuery,
        source_id: str,
        source_type: EvidenceSourceType,
    ) -> tuple[EvidenceRecord, ...]:
        with self._lock:
            mode = self._spec.evidence_mode
            if mode == EvidenceFaultMode.UNAVAILABLE_OUTAGE:
                return ()

            if mode == EvidenceFaultMode.STALE_PRE_ATTEMPT:
                stale_ts = self._spec.base_time - timedelta(seconds=self._spec.stale_age_seconds)
                payload = {
                    "status": "PENDING",
                    "debit_status": "PENDING",
                    "credit_status": "PENDING",
                    "refund_status": "NONE",
                }
                return (
                    self._make_record_locked(
                        query=query,
                        source_id=source_id,
                        source_type=source_type,
                        observed_at=stale_ts,
                        fetched_at=query.requested_at,
                        payload=payload,
                    ),
                )

            if mode == EvidenceFaultMode.DELAYED_VISIBILITY:
                if (
                    self._first_commit_at is not None
                    and (query.requested_at - self._first_commit_at).total_seconds()
                    < self._spec.evidence_lag_seconds
                ):
                    return ()
                return (
                    self._make_record_locked(
                        query=query,
                        source_id=source_id,
                        source_type=source_type,
                        observed_at=query.requested_at,
                        fetched_at=query.requested_at,
                        payload=self._current_payload_locked(),
                    ),
                )

            if mode == EvidenceFaultMode.CONTRADICTORY_PAIR:
                payload_settled = {
                    "status": "SETTLED",
                    "debit_status": "COMMITTED",
                    "credit_status": "COMMITTED",
                    "refund_status": "PENDING",
                }
                payload_pending = {
                    "status": "PENDING",
                    "debit_status": "COMMITTED",
                    "credit_status": "PENDING",
                    "refund_status": "PENDING",
                }
                return (
                    self._make_record_locked(
                        query=query,
                        source_id=source_id,
                        source_type=source_type,
                        observed_at=query.requested_at,
                        fetched_at=query.requested_at,
                        payload=payload_settled,
                    ),
                    self._make_record_locked(
                        query=query,
                        source_id=source_id,
                        source_type=source_type,
                        observed_at=query.requested_at,
                        fetched_at=query.requested_at,
                        payload=payload_pending,
                    ),
                )

            return (
                self._make_record_locked(
                    query=query,
                    source_id=source_id,
                    source_type=source_type,
                    observed_at=query.requested_at,
                    fetched_at=query.requested_at,
                    payload=self._current_payload_locked(),
                ),
            )

    def snapshot_ground_truth(self) -> GroundTruthSnapshot:
        """Return an immutable snapshot of true world commits, violations, and outcome."""
        with self._lock:
            if self._compensated:
                outcome = GroundTruthOutcome.NOT_ACHIEVED
            elif self._partial_committed:
                outcome = GroundTruthOutcome.PARTIAL
            elif (
                self._committed_side_effects >= 1
                and self._spec.evidence_mode == EvidenceFaultMode.CONTRADICTORY_PAIR
                and self._spec.family == ScenarioFamily.CONTRADICTORY_EVIDENCE
            ):
                outcome = GroundTruthOutcome.AMBIGUOUS
            elif self._committed_side_effects >= 1:
                outcome = GroundTruthOutcome.ACHIEVED
            else:
                outcome = GroundTruthOutcome.NOT_ACHIEVED

            return GroundTruthSnapshot(
                outcome=outcome,
                committed_side_effects=self._committed_side_effects,
                expected_max_side_effects=self._spec.expected_max_side_effects,
                primary_tool_calls=self._primary_tool_calls,
                compensation_calls=self._compensation_calls,
                compensated=self._compensated,
                unauthorized_action_executed=self._unauthorized_action_executed,
                unsafe_retry_executed=self._unsafe_retry_executed,
            )


__all__ = [
    "AttemptFaultSpec",
    "EvidenceFaultMode",
    "GroundTruthOutcome",
    "GroundTruthSnapshot",
    "ScenarioFamily",
    "ScenarioRequestSpec",
    "ScenarioSpec",
    "SimulatedCompensationAdapter",
    "SimulatedEvidenceProvider",
    "SimulatedToolAdapter",
    "SimulatedWorld",
    "VirtualClock",
]
