"""Reproducible CPU, memory, and SQLite-WAL phase profiling harness for AgentOps."""

from __future__ import annotations

import argparse
import ctypes
import json
import platform
import sqlite3
import statistics
import sys
import tempfile
import time
import tracemalloc
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

from agentops.benchmark.harness import _best_effort_git_commit
from agentops.benchmark.metrics import StrategyName, _nearest_rank_percentile
from agentops.benchmark.strategies import execute_strategy_trial
from agentops.contracts import (
    AllOf,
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
    Not,
    PredicateExpr,
    RiskLevel,
    SideEffectClass,
    TaskContract,
    ToolObservation,
    TriBool,
    VerificationVerdict,
    compute_sha256_hex,
    measure_predicate_stats,
    parse_contract_json,
)
from agentops.execution import (
    Clock,
    EvidenceQuery,
    LedgerEvent,
    ToolAdapterRegistry,
    ToolInvocationRequest,
)
from agentops.ledger import SQLiteEventLedger, redact_secrets
from agentops.predicates import FieldBinding, FieldStatus, evaluate_predicate
from agentops.recovery import ExecutionRunner, RecoveryPolicyEngine
from agentops.simulator import ScenarioFamily, SimulatedWorld, VirtualClock, build_scenario_suite
from agentops.verification import EvidenceProviderRegistry, VerificationEngine

_T0 = datetime(2026, 12, 25, 16, 0, 0, tzinfo=UTC)


@dataclass(frozen=True, slots=True)
class ProfileStageResult:
    """Latency percentile and per-event breakdown for one profiled phase or workflow."""

    stage: str
    samples: int
    warmup: int
    min_ms: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float
    mean_ms: float
    event_count: int | None = None
    ms_per_event: float | None = None
    label: str | None = None
    notes: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize stage metrics to a JSON-compatible dictionary."""
        return {
            "stage": self.stage,
            "samples": self.samples,
            "warmup": self.warmup,
            "min_ms": round(self.min_ms, 6),
            "p50_ms": round(self.p50_ms, 6),
            "p95_ms": round(self.p95_ms, 6),
            "p99_ms": round(self.p99_ms, 6),
            "max_ms": round(self.max_ms, 6),
            "mean_ms": round(self.mean_ms, 6),
            "event_count": self.event_count,
            "ms_per_event": round(self.ms_per_event, 6) if self.ms_per_event is not None else None,
            "label": self.label,
            "notes": self.notes,
        }


@dataclass(frozen=True, slots=True)
class MemoryProfile:
    """Peak Python allocation (`tracemalloc`) and process working-set memory snapshot."""

    runner_10x_peak_kib: float
    verify_chain_1000_peak_kib: float
    process_peak_rss_mib: float | None
    note: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize memory telemetry to a JSON-compatible dictionary."""
        return {
            "runner_10x_peak_kib": round(self.runner_10x_peak_kib, 3),
            "verify_chain_1000_peak_kib": round(self.verify_chain_1000_peak_kib, 3),
            "process_peak_rss_mib": (
                round(self.process_peak_rss_mib, 3)
                if self.process_peak_rss_mib is not None
                else None
            ),
            "note": self.note,
        }


@dataclass(frozen=True, slots=True)
class WalTelemetry:
    """SQLite `.db`, `-wal`, and `-shm` sizes before checkpoint, after truncate, and on close."""

    events_written: int
    db_bytes: int
    wal_bytes_before_close: int
    shm_bytes_before_close: int
    checkpoint_busy: int
    checkpoint_log_frames: int
    checkpoint_moved_frames: int
    db_bytes_after_checkpoint: int
    wal_bytes_after_checkpoint: int
    db_bytes_after_close: int
    wal_bytes_after_close: int
    shm_bytes_after_close: int
    note: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize WAL telemetry to a JSON-compatible dictionary."""
        return {
            "events_written": self.events_written,
            "db_bytes": self.db_bytes,
            "wal_bytes_before_close": self.wal_bytes_before_close,
            "shm_bytes_before_close": self.shm_bytes_before_close,
            "checkpoint_busy": self.checkpoint_busy,
            "checkpoint_log_frames": self.checkpoint_log_frames,
            "checkpoint_moved_frames": self.checkpoint_moved_frames,
            "db_bytes_after_checkpoint": self.db_bytes_after_checkpoint,
            "wal_bytes_after_checkpoint": self.wal_bytes_after_checkpoint,
            "db_bytes_after_close": self.db_bytes_after_close,
            "wal_bytes_after_close": self.wal_bytes_after_close,
            "shm_bytes_after_close": self.shm_bytes_after_close,
            "note": self.note,
        }


@dataclass(frozen=True, slots=True)
class ProfileReport:
    """Complete reproducible profiling report for M11 evidence-based performance evaluation."""

    metadata: dict[str, Any]
    stages: tuple[ProfileStageResult, ...]
    memory: MemoryProfile
    wal_telemetry: WalTelemetry

    def to_dict(self) -> dict[str, Any]:
        """Serialize complete profiling report to a JSON-compatible dictionary."""
        return {
            "metadata": self.metadata,
            "stages": [s.to_dict() for s in self.stages],
            "memory": self.memory.to_dict(),
            "wal_telemetry": self.wal_telemetry.to_dict(),
        }


class _FixedClock:
    def __init__(self, current: datetime = _T0) -> None:
        self._current = current

    def now(self) -> datetime:
        return self._current


class _StaticFieldResolver:
    def __init__(self, bindings: dict[tuple[str, tuple[str, ...]], FieldBinding]) -> None:
        self._bindings = bindings

    def resolve(self, ref: FieldRef) -> FieldBinding:
        return self._bindings.get(
            (ref.source_id, ref.path),
            FieldBinding(status=FieldStatus.ABSENT, reason_code="FIELD_ABSENT"),
        )


class _FastSuccessTool:
    def __init__(self, tool_name: str = "billing.charge") -> None:
        self._tool_name = tool_name

    @property
    def tool_name(self) -> str:
        return self._tool_name

    def execute(self, request: ToolInvocationRequest) -> ToolObservation:
        return ToolObservation(
            attempt_id=request.attempt_id,
            tool_name=self._tool_name,
            reported_status="SUCCESS",
            raw_summary={"status": "OK"},
            started_at=_T0,
            ended_at=_T0 + timedelta(milliseconds=1),
        )


class _FastEvidenceProvider:
    def __init__(self, *, source_id: str = "ledger") -> None:
        self._source_id = source_id

    @property
    def source_id(self) -> str:
        return self._source_id

    @property
    def source_type(self) -> EvidenceSourceType:
        return EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD

    def collect(self, query: EvidenceQuery) -> tuple[EvidenceRecord, ...]:
        payload = {"status": "SETTLED", "amount_cents": 2500}
        return (
            EvidenceRecord(
                evidence_id=f"ev_{query.execution_id}",
                execution_id=query.execution_id,
                source_id=self._source_id,
                source_type=EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD,
                entity_id=query.entity_id,
                observed_at=query.requested_at,
                fetched_at=query.requested_at,
                payload=payload,
                payload_digest=compute_sha256_hex(payload),
            ),
        )


class _WindowsProcessMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("PageFaultCount", ctypes.c_uint32),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _query_process_peak_rss_mib() -> float | None:
    """Return PeakWorkingSetSize in MiB via Windows psapi/kernel32, or None if unavailable."""
    if sys.platform != "win32":
        return None
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        get_current_process = kernel32.GetCurrentProcess
        get_current_process.restype = ctypes.c_void_p
        get_process_memory_info = psapi.GetProcessMemoryInfo
        get_process_memory_info.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_WindowsProcessMemoryCounters),
            ctypes.c_uint32,
        ]
        get_process_memory_info.restype = ctypes.c_int32

        counters = _WindowsProcessMemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        handle = get_current_process()
        if get_process_memory_info(handle, ctypes.byref(counters), counters.cb) == 0:
            return None
        return float(counters.PeakWorkingSetSize) / (1024.0 * 1024.0)
    except Exception:
        return None


def _build_happy_contract() -> TaskContract:
    return TaskContract(
        contract_id="ctr_profile_happy",
        task_name="Charge invoice and verify settlement",
        tool_name="billing.charge",
        side_effect_class=SideEffectClass.IDEMPOTENT_WRITE,
        risk_level=RiskLevel.LOW,
        idempotency_strategy=IdempotencyStrategy.IDEMPOTENCY_KEY,
        requires_human_approval=False,
        allowed_evidence_sources=("ledger",),
        required_postconditions=(
            ConditionSpec(
                condition_id="post_settled",
                kind=ConditionKind.POSTCONDITION,
                description="Settlement verified on ledger",
                predicate=Equals(
                    left=FieldRef(source_id="ledger", path=("status",)),
                    right=LiteralValue(value="SETTLED"),
                ),
                max_evidence_age_seconds=60.0,
                allow_pre_existing_evidence=False,
            ),
        ),
        max_attempts=2,
        max_reverify_attempts=2,
        max_elapsed_seconds=120.0,
        parameters={"invoice_id": "inv_prof_001", "amount_cents": 2500},
    )


def _build_depth_10_predicate() -> PredicateExpr:
    leaf_eq = Equals(
        left=FieldRef(source_id="ledger", path=("status",)),
        right=LiteralValue(value="SETTLED"),
    )
    leaf_amt = Equals(
        left=FieldRef(source_id="ledger", path=("amount_cents",)),
        right=LiteralValue(value=2500),
    )
    expr: PredicateExpr = leaf_eq
    # 9 alternating Not/AllOf wrappers yield exact depth 10 (even Not count preserves TRUE).
    for idx in range(9):
        expr = Not(item=expr) if idx in (1, 3, 5, 7) else AllOf(items=(expr, leaf_amt))
    stats = measure_predicate_stats(expr)
    if stats.depth != 10:
        raise RuntimeError(f"Expected depth-10 predicate, got depth={stats.depth}")
    return expr


def _build_redaction_fixture() -> dict[str, Any]:
    return {
        "execution_id": "exec_profile_redact",
        "author": "alice_operator",
        "status": "SETTLED",
        "amount_cents": 2500,
        "currency": "USD",
        "apiKey": "fake_key_alpha_12345",
        "auth_token": "tok_synthetic_00001",
        "client-secret": "sec_synthetic_99999",
        "authorization": "Bearer sk-syntheticTokenPayload12345678",
        "password": "synthetic-password-value",
        "metadata": {
            "attempt": 1,
            "region": "us-east",
            "callback_url": "https://svc_user:syntheticPass42@webhook.example.test/events",
            "nested_secret": "ghp_SyntheticToken00000000000000",
            "trace_tags": [
                {"name": "invoice", "value": "inv_100"},
                {"name": "bearer", "token": "synthetic_inner_tok"},
                {"name": "notes", "summary": "Bearer synthetic_inline_bearer_abc"},
            ],
        },
        "ledger_snapshot": {
            "settled": True,
            "balance_cents": 125000,
            "provider": "independent_ledger",
        },
    }


def _measure_stage(
    *,
    stage: str,
    iterations: int,
    warmup: int,
    fn: Callable[[int], Any],
    event_count: int | None = None,
    event_count_fn: Callable[[Any], int] | None = None,
    label: str | None = None,
    notes: str | None = None,
) -> ProfileStageResult:
    for w_idx in range(warmup):
        fn(-1 - w_idx)

    samples_ms: list[float] = []
    observed_event_count: int | None = event_count
    for idx in range(iterations):
        start_ns = time.perf_counter_ns()
        result = fn(idx)
        elapsed_ms = max(0.0, (time.perf_counter_ns() - start_ns) / 1_000_000.0)
        samples_ms.append(elapsed_ms)
        if idx == 0 and event_count_fn is not None:
            observed_event_count = event_count_fn(result)

    ordered = sorted(samples_ms)
    p50_ms = _nearest_rank_percentile(ordered, 50)
    ms_per_event = (
        p50_ms / observed_event_count
        if observed_event_count is not None and observed_event_count > 0
        else None
    )
    return ProfileStageResult(
        stage=stage,
        samples=iterations,
        warmup=warmup,
        min_ms=ordered[0],
        p50_ms=p50_ms,
        p95_ms=_nearest_rank_percentile(ordered, 95),
        p99_ms=_nearest_rank_percentile(ordered, 99),
        max_ms=ordered[-1],
        mean_ms=statistics.fmean(ordered),
        event_count=observed_event_count,
        ms_per_event=ms_per_event,
        label=label,
        notes=notes,
    )


def _measure_raw_sqlite_commits(
    *,
    db_path: str | Path,
    synchronous: str | None,
    wal_mode: bool,
    iterations: int,
    warmup: int,
    stage: str,
    label: str | None = None,
    notes: str | None = None,
) -> ProfileStageResult:
    conn = sqlite3.connect(str(db_path), isolation_level=None, timeout=5.0)
    try:
        if wal_mode:
            conn.execute("PRAGMA journal_mode = WAL;")
        if synchronous is not None:
            conn.execute(f"PRAGMA synchronous = {synchronous};")
        conn.execute("PRAGMA busy_timeout = 5000;")
        conn.execute("PRAGMA trusted_schema = OFF;")
        conn.execute(
            "CREATE TABLE raw_events ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL) STRICT;"
        )

        def op(i: int) -> None:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute("INSERT INTO raw_events (body) VALUES (?);", (f"row_{i}",))
            conn.execute("COMMIT;")

        return _measure_stage(
            stage=stage,
            iterations=iterations,
            warmup=warmup,
            fn=op,
            label=label,
            notes=notes,
        )
    finally:
        conn.close()


def _make_sample_event(execution_id: str, seq: int, actor: str = "profiler") -> LedgerEvent:
    return LedgerEvent(
        event_id=f"{execution_id}-evt-{seq:04d}",
        execution_id=execution_id,
        execution_seq=seq,
        event_type="STATE_TRANSITION",
        from_state=ExecutionState.PENDING if seq == 1 else ExecutionState.DISPATCHING,
        to_state=ExecutionState.PRECHECK if seq == 1 else ExecutionState.VERIFYING,
        attempt_number=1,
        actor=actor,
        payload={"reason": "profile_event", "step": seq, "api_key": "synthetic_masked_key"},
        occurred_at=_T0 + timedelta(seconds=seq),
    )


def _populate_chain_ledger(db_path: Path, contract: TaskContract, chain_size: int) -> None:
    clock = _FixedClock()
    with SQLiteEventLedger(db_path, clock=clock) as ledger:
        ledger.register_execution("exec_chain", contract, _T0)
        for seq in range(1, chain_size + 1):
            ledger.append_event(_make_sample_event("exec_chain", seq))


def _measure_runner_batch_peak_kib(tmp_path: Path, contract: TaskContract) -> float:
    clock = _FixedClock()
    db_path = tmp_path / "mem_runner_10x.db"
    registry = ToolAdapterRegistry((_FastSuccessTool(),))
    verifier = VerificationEngine(
        provider_registry=EvidenceProviderRegistry((_FastEvidenceProvider(),)),
        clock=clock,
    )
    policy = RecoveryPolicyEngine()
    with SQLiteEventLedger(db_path, clock=clock) as ledger:
        runner = ExecutionRunner(
            tool_registry=registry,
            verifier=verifier,
            policy=policy,
            ledger=ledger,
            clock=clock,
        )
        if tracemalloc.is_tracing():
            tracemalloc.stop()
        tracemalloc.start()
        try:
            for idx in range(10):
                res = runner.run(
                    execution_id=f"exec_mem_{idx}",
                    contract=contract,
                    entity_id="ent_mem",
                    idempotency_key=f"idem_mem_{idx}",
                )
                if res.final_state != ExecutionState.VERIFIED:
                    raise RuntimeError(
                        f"Expected VERIFIED during memory probe, got {res.final_state}"
                    )
            _, peak_bytes = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
    return peak_bytes / 1024.0


def _measure_verify_chain_peak_kib(db_path: Path, expected_count: int) -> float:
    clock = _FixedClock()
    with SQLiteEventLedger(db_path, clock=clock) as ledger:
        if tracemalloc.is_tracing():
            tracemalloc.stop()
        tracemalloc.start()
        try:
            rep = ledger.verify_chain()
            _, peak_bytes = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
    if not rep.valid or rep.checked_events != expected_count:
        raise RuntimeError(
            f"Chain verification failed during memory probe: valid={rep.valid}, "
            f"checked={rep.checked_events}, expected={expected_count}"
        )
    return peak_bytes / 1024.0


def _collect_wal_telemetry(tmp_path: Path, contract: TaskContract) -> WalTelemetry:
    clock = _FixedClock()
    db_path = tmp_path / "wal_telemetry.db"
    wal_path = Path(f"{db_path}-wal")
    shm_path = Path(f"{db_path}-shm")

    def size_or_zero(path: Path) -> int:
        return path.stat().st_size if path.exists() else 0

    with SQLiteEventLedger(db_path, clock=clock) as ledger:
        ledger.register_execution("exec_wal_tel", contract, _T0)
        for seq in range(1, 101):
            ledger.append_event(_make_sample_event("exec_wal_tel", seq))

        db_before = size_or_zero(db_path)
        wal_before = size_or_zero(wal_path)
        shm_before = size_or_zero(shm_path)

        ckpt_conn = sqlite3.connect(str(db_path), timeout=5.0)
        try:
            row = ckpt_conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
            ckpt_busy = int(row[0]) if row is not None else -1
            ckpt_log = int(row[1]) if row is not None else -1
            ckpt_moved = int(row[2]) if row is not None else -1
        finally:
            ckpt_conn.close()

        db_after_ckpt = size_or_zero(db_path)
        wal_after_ckpt = size_or_zero(wal_path)

    db_after_close = size_or_zero(db_path)
    wal_after_close = size_or_zero(wal_path)
    shm_after_close = size_or_zero(shm_path)

    return WalTelemetry(
        events_written=100,
        db_bytes=db_before,
        wal_bytes_before_close=wal_before,
        shm_bytes_before_close=shm_before,
        checkpoint_busy=ckpt_busy,
        checkpoint_log_frames=ckpt_log,
        checkpoint_moved_frames=ckpt_moved,
        db_bytes_after_checkpoint=db_after_ckpt,
        wal_bytes_after_checkpoint=wal_after_ckpt,
        db_bytes_after_close=db_after_close,
        wal_bytes_after_close=wal_after_close,
        shm_bytes_after_close=shm_after_close,
        note=(
            "Measured on open WAL/FULL SQLiteEventLedger after 100 events, via external "
            "sqlite3 PRAGMA wal_checkpoint(TRUNCATE), and after clean ledger.close()."
        ),
    )


def run_profile_suite(
    *,
    iterations: int = 50,
    chain_sizes: Sequence[int] = (100, 1000),
) -> ProfileReport:
    """Execute the deterministic CPU, memory, and SQLite-WAL phase profiling suite."""
    if type(iterations) is not int or iterations < 1:
        raise ContractValidationError(
            f"iterations must be a positive int, got {iterations!r}",
            code="INVALID_PROFILE_CONFIG",
        )
    if (
        isinstance(chain_sizes, (str, bytes))
        or not isinstance(chain_sizes, Sequence)
        or len(chain_sizes) == 0
        or any(type(n) is not int or n < 1 for n in chain_sizes)
    ):
        raise ContractValidationError(
            f"chain_sizes must be a non-empty sequence of positive ints, got {chain_sizes!r}",
            code="INVALID_PROFILE_CONFIG",
        )

    norm_chain_sizes = tuple(chain_sizes)
    warmup = 5 if iterations >= 5 else 0
    contract = _build_happy_contract()
    contract_json = contract.model_dump_json()
    pred_depth_1 = contract.required_postconditions[0].predicate
    pred_depth_10 = _build_depth_10_predicate()
    resolver = _StaticFieldResolver(
        {
            ("ledger", ("status",)): FieldBinding(
                status=FieldStatus.PRESENT,
                value="SETTLED",
                evidence_ids=("ev_prof",),
            ),
            ("ledger", ("amount_cents",)): FieldBinding(
                status=FieldStatus.PRESENT,
                value=2500,
                evidence_ids=("ev_prof",),
            ),
        }
    )
    redaction_payload = _build_redaction_fixture()

    clock = _FixedClock()
    verifier = VerificationEngine(
        provider_registry=EvidenceProviderRegistry((_FastEvidenceProvider(),)),
        clock=clock,
    )

    lost_ack_spec = next(
        s for s in build_scenario_suite(seed=1, split="dev") if s.family == ScenarioFamily.LOST_ACK
    )
    collision_spec = next(
        s
        for s in build_scenario_suite(seed=1, split="held_out")
        if s.family == ScenarioFamily.CONCURRENT_IDEMPOTENCY_COLLISION
    )

    stages: list[ProfileStageResult] = []
    chain_1000_db: Path | None = None

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)

        # 1. Contract JSON parsing.
        stages.append(
            _measure_stage(
                stage="contract_parse_json",
                iterations=iterations,
                warmup=warmup,
                fn=lambda _i: parse_contract_json(contract_json),
            )
        )

        # 2. K3 predicate eval depth 1.
        def _eval_d1(_i: int) -> TriBool:
            out = evaluate_predicate(pred_depth_1, resolver).outcome
            if out != TriBool.TRUE:
                raise RuntimeError(f"Expected TRUE on depth-1 eval, got {out}")
            return out

        stages.append(
            _measure_stage(
                stage="predicate_eval_depth_1",
                iterations=iterations,
                warmup=warmup,
                fn=_eval_d1,
            )
        )

        # 3. K3 predicate eval depth 10.
        def _eval_d10(_i: int) -> TriBool:
            out = evaluate_predicate(pred_depth_10, resolver).outcome
            if out != TriBool.TRUE:
                raise RuntimeError(f"Expected TRUE on depth-10 eval, got {out}")
            return out

        stages.append(
            _measure_stage(
                stage="predicate_eval_depth_10",
                iterations=iterations,
                warmup=warmup,
                fn=_eval_d10,
            )
        )

        # 4. VerificationEngine postcondition check + SHA-256 digest validation.
        def _verify_post(i: int) -> None:
            ver = verifier.verify_postconditions(
                execution_id=f"exec_ver_{i}",
                attempt_number=1,
                contract=contract,
                entity_id="ent_ver",
                attempt_started_at=_T0,
            )
            if ver.verdict != VerificationVerdict.VERIFIED:
                raise RuntimeError(f"Expected VERIFIED verdict, got {ver.verdict}")

        stages.append(
            _measure_stage(
                stage="verification_engine_postcondition",
                iterations=iterations,
                warmup=warmup,
                fn=_verify_post,
            )
        )

        # 5. Iterative secret redaction.
        stages.append(
            _measure_stage(
                stage="secret_redaction_nested",
                iterations=iterations,
                warmup=warmup,
                fn=lambda _i: redact_secrets(redaction_payload),
            )
        )

        # 6-8. Raw stdlib sqlite3 COMMIT comparisons.
        stages.append(
            _measure_raw_sqlite_commits(
                db_path=tmp_path / "raw_wal_full.db",
                synchronous="FULL",
                wal_mode=True,
                iterations=iterations,
                warmup=warmup,
                stage="sqlite_raw_wal_full_commit",
                notes="Matches production durability (WAL + synchronous=FULL).",
            )
        )
        stages.append(
            _measure_raw_sqlite_commits(
                db_path=tmp_path / "raw_wal_normal.db",
                synchronous="NORMAL",
                wal_mode=True,
                iterations=iterations,
                warmup=warmup,
                stage="sqlite_raw_wal_normal_commit",
                label="measurement_only_not_production_default",
                notes="Measurement comparison only; does NOT alter production defaults.",
            )
        )
        stages.append(
            _measure_raw_sqlite_commits(
                db_path=":memory:",
                synchronous=None,
                wal_mode=False,
                iterations=iterations,
                warmup=warmup,
                stage="sqlite_raw_memory_commit",
            )
        )

        # 9 & 9b. Real file-backed SQLiteEventLedger open/init + register+append + append-only.
        init_counter = 0

        def _init_file_ledger(i: int) -> None:
            nonlocal init_counter
            init_counter += 1
            path = tmp_path / f"init_only_{i}_{init_counter}.db"
            with SQLiteEventLedger(path, clock=clock):
                pass

        stages.append(
            _measure_stage(
                stage="ledger_init_schema_file_wal",
                iterations=iterations,
                warmup=warmup,
                fn=_init_file_ledger,
                notes="Fresh file-backed SQLiteEventLedger.__init__ (PRAGMAs + v1/v2 DDL + close).",
            )
        )

        with SQLiteEventLedger(tmp_path / "ledger_reg_app_file.db", clock=clock) as file_ledger:
            reg_counter = 0

            def _reg_and_append_file(_i: int) -> int:
                nonlocal reg_counter
                reg_counter += 1
                exec_id = f"exec_reg_f_{reg_counter}"
                file_ledger.register_execution(exec_id, contract, _T0)
                return file_ledger.append_event(_make_sample_event(exec_id, 1))

            stages.append(
                _measure_stage(
                    stage="ledger_register_and_append_file_wal",
                    iterations=iterations,
                    warmup=warmup,
                    fn=_reg_and_append_file,
                    notes=(
                        "2 commits per iteration (register_execution + append_event) "
                        "on open WAL/FULL DB."
                    ),
                )
            )

        with SQLiteEventLedger(tmp_path / "ledger_app_only_file.db", clock=clock) as app_ledger:
            app_ledger.register_execution("exec_stream", contract, _T0)
            seq_counter = 0

            def _append_only_file(_i: int) -> int:
                nonlocal seq_counter
                seq_counter += 1
                return app_ledger.append_event(_make_sample_event("exec_stream", seq_counter))

            stages.append(
                _measure_stage(
                    stage="ledger_append_event_file_wal",
                    iterations=iterations,
                    warmup=warmup,
                    fn=_append_only_file,
                    event_count_fn=lambda _r: 1,
                    notes="Single append_event transaction on open WAL/FULL SQLiteEventLedger.",
                )
            )

        # 10. Real in-memory SQLiteEventLedger register + append.
        with SQLiteEventLedger(":memory:", clock=clock) as mem_ledger:
            mem_counter = 0

            def _reg_and_append_mem(_i: int) -> int:
                nonlocal mem_counter
                mem_counter += 1
                exec_id = f"exec_reg_m_{mem_counter}"
                mem_ledger.register_execution(exec_id, contract, _T0)
                return mem_ledger.append_event(_make_sample_event(exec_id, 1))

            stages.append(
                _measure_stage(
                    stage="ledger_register_and_append_memory",
                    iterations=iterations,
                    warmup=warmup,
                    fn=_reg_and_append_mem,
                )
            )

        # 11. verify_chain() scaling on file-backed DBs.
        for chain_n in norm_chain_sizes:
            c_db = tmp_path / f"chain_{chain_n}.db"
            _populate_chain_ledger(c_db, contract, chain_n)
            if chain_n == 1000:
                chain_1000_db = c_db
            chain_samples = min(iterations, 10) if chain_n >= 500 else iterations
            chain_warmup = (2 if chain_n >= 500 else 5) if chain_samples >= 5 else 0
            with SQLiteEventLedger(c_db, clock=clock) as chain_ledger:

                def _verify_n(
                    _i: int,
                    target_ledger: SQLiteEventLedger = chain_ledger,
                    expected: int = chain_n,
                ) -> None:
                    rep = target_ledger.verify_chain()
                    if not rep.valid or rep.checked_events != expected:
                        raise RuntimeError(f"Chain {expected} verify failed: {rep}")

                stages.append(
                    _measure_stage(
                        stage=f"ledger_verify_chain_{chain_n}",
                        iterations=chain_samples,
                        warmup=chain_warmup,
                        fn=_verify_n,
                        event_count=chain_n,
                        notes=f"Full sequential verify_chain() over {chain_n} persisted events.",
                    )
                )

        # 12. E2E happy path on fresh file-backed WAL DB (matches M8 per-trial DB lifecycle).
        happy_registry = ToolAdapterRegistry((_FastSuccessTool(),))
        happy_policy = RecoveryPolicyEngine()
        happy_file_counter = 0

        def _e2e_happy_file(_i: int) -> int:
            nonlocal happy_file_counter
            happy_file_counter += 1
            db = tmp_path / f"e2e_happy_{happy_file_counter}.db"
            with SQLiteEventLedger(db, clock=clock) as ledger:
                runner = ExecutionRunner(
                    tool_registry=happy_registry,
                    verifier=verifier,
                    policy=happy_policy,
                    ledger=ledger,
                    clock=clock,
                )
                res = runner.run(
                    execution_id=f"exec_hp_{happy_file_counter}",
                    contract=contract,
                    entity_id="ent_hp",
                    idempotency_key=f"idem_hp_{happy_file_counter}",
                )
            if res.final_state != ExecutionState.VERIFIED:
                raise RuntimeError(f"Unexpected state in happy file E2E: {res.final_state}")
            return res.event_count

        stages.append(
            _measure_stage(
                stage="runner_e2e_happy_path_file_wal",
                iterations=iterations,
                warmup=warmup,
                fn=_e2e_happy_file,
                event_count_fn=lambda cnt: int(cnt),
                notes="Fresh file WAL DB + ExecutionRunner.run (matches M8 trial lifecycle).",
            )
        )

        # 12b. E2E happy path on an already-open file-backed WAL DB (excludes schema DDL cost).
        with SQLiteEventLedger(tmp_path / "e2e_open_wal.db", clock=clock) as open_wal_ledger:
            open_runner = ExecutionRunner(
                tool_registry=happy_registry,
                verifier=verifier,
                policy=happy_policy,
                ledger=open_wal_ledger,
                clock=clock,
            )
            open_counter = 0

            def _e2e_happy_open_file(_i: int) -> int:
                nonlocal open_counter
                open_counter += 1
                res = open_runner.run(
                    execution_id=f"exec_open_{open_counter}",
                    contract=contract,
                    entity_id="ent_open",
                    idempotency_key=f"idem_open_{open_counter}",
                )
                if res.final_state != ExecutionState.VERIFIED:
                    raise RuntimeError(f"Unexpected state in open WAL E2E: {res.final_state}")
                return res.event_count

            stages.append(
                _measure_stage(
                    stage="runner_e2e_happy_path_open_file_wal",
                    iterations=iterations,
                    warmup=warmup,
                    fn=_e2e_happy_open_file,
                    event_count_fn=lambda cnt: int(cnt),
                    notes=(
                        "Steady-state ExecutionRunner.run on pre-opened WAL/FULL SQLiteEventLedger."
                    ),
                )
            )

        # 13. E2E LOST_ACK recovery on fresh file-backed WAL DB.
        lost_ack_counter = 0

        def _e2e_lost_ack(_i: int) -> int:
            nonlocal lost_ack_counter
            lost_ack_counter += 1
            v_clock = VirtualClock(lost_ack_spec.base_time)
            world = SimulatedWorld(lost_ack_spec, v_clock)
            req = lost_ack_spec.primary_request
            db = tmp_path / f"e2e_lost_ack_{lost_ack_counter}.db"
            ver_eng = VerificationEngine(
                provider_registry=EvidenceProviderRegistry((world.evidence_provider,)),
                clock=cast(Clock, v_clock),
            )

            def _advance_clock(secs: float) -> None:
                v_clock.advance(secs)

            with SQLiteEventLedger(db, busy_timeout_ms=10000, clock=cast(Clock, v_clock)) as ledger:
                runner = ExecutionRunner(
                    tool_registry=ToolAdapterRegistry((world.tool_adapter,)),
                    verifier=ver_eng,
                    policy=happy_policy,
                    ledger=ledger,
                    clock=cast(Clock, v_clock),
                    sleeper=_advance_clock,
                )
                res = runner.run(
                    execution_id=f"{req.execution_id}_{lost_ack_counter}",
                    contract=req.contract,
                    entity_id=req.entity_id,
                    idempotency_key=f"{req.idempotency_key}_{lost_ack_counter}",
                    approvals=req.approvals,
                )
            if res.final_state != ExecutionState.VERIFIED or res.reverify_count < 1:
                raise RuntimeError(f"Expected LOST_ACK VERIFIED after reverify, got {res}")
            return res.event_count

        stages.append(
            _measure_stage(
                stage="runner_e2e_lost_ack_file_wal",
                iterations=iterations,
                warmup=warmup,
                fn=_e2e_lost_ack,
                event_count_fn=lambda cnt: int(cnt),
                notes="LOST_ACK scenario (seed=1, dev) with VirtualClock + fresh WAL DB.",
            )
        )

        # 14. E2E happy path in :memory: SQLiteEventLedger.
        mem_e2e_counter = 0

        def _e2e_happy_mem(_i: int) -> int:
            nonlocal mem_e2e_counter
            mem_e2e_counter += 1
            with SQLiteEventLedger(":memory:", clock=clock) as ledger:
                runner = ExecutionRunner(
                    tool_registry=happy_registry,
                    verifier=verifier,
                    policy=happy_policy,
                    ledger=ledger,
                    clock=clock,
                )
                res = runner.run(
                    execution_id=f"exec_mem_e2e_{mem_e2e_counter}",
                    contract=contract,
                    entity_id="ent_mem_e2e",
                    idempotency_key=f"idem_mem_e2e_{mem_e2e_counter}",
                )
            if res.final_state != ExecutionState.VERIFIED:
                raise RuntimeError(f"Unexpected state in memory E2E: {res.final_state}")
            return res.event_count

        stages.append(
            _measure_stage(
                stage="runner_e2e_happy_path_memory",
                iterations=iterations,
                warmup=warmup,
                fn=_e2e_happy_mem,
                event_count_fn=lambda cnt: int(cnt),
                notes="Isolates pure Python + SQLite CPU time without NTFS WAL/FULL fsync.",
            )
        )

        # 15 & 15b. Barrier(2) Windows WAL concurrent collision (D_AGENTOPS vs D_NO_IDEMPOTENCY).
        col_counter = 0

        def _run_collision(strategy: StrategyName) -> int:
            nonlocal col_counter
            col_counter += 1
            run_dir = tmp_path / f"col_{strategy.value}_{col_counter}"
            run_dir.mkdir(parents=True, exist_ok=True)
            trial = execute_strategy_trial(collision_spec, strategy, temp_dir=run_dir)
            return int(trial.attempts)

        stages.append(
            _measure_stage(
                stage="runner_e2e_concurrent_collision_wal",
                iterations=iterations,
                warmup=warmup,
                fn=lambda _i: _run_collision(StrategyName.D_AGENTOPS),
                notes=(
                    "Barrier(2) held_out collision under D_AGENTOPS (WAL + busy_timeout=10000); "
                    "pre-init + 2 concurrent handles trigger Windows WAL write lock contention."
                ),
            )
        )
        stages.append(
            _measure_stage(
                stage="runner_e2e_concurrent_collision_no_idempotency_wal",
                iterations=iterations,
                warmup=warmup,
                fn=lambda _i: _run_collision(StrategyName.D_NO_IDEMPOTENCY),
                notes=(
                    "Barrier(2) held_out collision under D_NO_IDEMPOTENCY (M8 p99 tail-spike); "
                    "both workers bypass key suppression and contend across full WAL writes."
                ),
            )
        )

        # Memory & WAL telemetry probes.
        runner_10x_peak_kib = _measure_runner_batch_peak_kib(tmp_path, contract)
        if chain_1000_db is None:
            chain_1000_db = tmp_path / "chain_1000_mem_only.db"
            _populate_chain_ledger(chain_1000_db, contract, 1000)
        verify_chain_1000_peak_kib = _measure_verify_chain_peak_kib(chain_1000_db, 1000)
        peak_rss_mib = _query_process_peak_rss_mib()
        memory_profile = MemoryProfile(
            runner_10x_peak_kib=runner_10x_peak_kib,
            verify_chain_1000_peak_kib=verify_chain_1000_peak_kib,
            process_peak_rss_mib=peak_rss_mib,
            note=(
                "tracemalloc peak KiB measured around 10 sequential ExecutionRunner.run calls "
                "and verify_chain(1000); process_peak_rss_mib from Windows GetProcessMemoryInfo."
            ),
        )

        wal_telemetry = _collect_wal_telemetry(tmp_path, contract)

    metadata: dict[str, Any] = {
        "iterations": iterations,
        "chain_sizes": list(norm_chain_sizes),
        "python_version": platform.python_version(),
        "sqlite_version": sqlite3.sqlite_version,
        "platform": platform.platform(),
        "git_commit": _best_effort_git_commit(),
        "generated_at_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "latency_percentile_method": "nearest_rank",
        "durability_note": (
            "Production SQLiteEventLedger uses WAL + synchronous=FULL; "
            "sqlite_raw_wal_normal_commit is measurement_only_not_production_default."
        ),
    }

    return ProfileReport(
        metadata=metadata,
        stages=tuple(stages),
        memory=memory_profile,
        wal_telemetry=wal_telemetry,
    )


def write_profile_artifact(report: ProfileReport, output_path: Path) -> Path:
    """Validate output path and persist ProfileReport as LF-terminated sorted JSON."""
    if (
        not output_path.name
        or output_path.name in (".", "..")
        or any(part == ".." for part in output_path.parts)
    ):
        raise ContractValidationError(
            f"Unsafe profile artifact output path: {output_path!s}",
            code="INVALID_PROFILE_CONFIG",
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(report.to_dict(), indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    output_path.write_bytes(text.encode("utf-8"))
    return output_path


def _parse_chain_sizes(raw: str) -> tuple[int, ...]:
    tokens = [tok.strip() for tok in raw.split(",") if tok.strip()]
    if not tokens:
        raise ContractValidationError(
            "chain-sizes must contain at least one positive integer",
            code="INVALID_PROFILE_CONFIG",
        )
    parsed: list[int] = []
    for tok in tokens:
        try:
            val = int(tok)
        except ValueError as exc:
            raise ContractValidationError(
                f"Invalid integer in chain-sizes: {tok!r}",
                code="INVALID_PROFILE_CONFIG",
            ) from exc
        if val < 1:
            raise ContractValidationError(
                f"chain-sizes entries must be >= 1, got {val}",
                code="INVALID_PROFILE_CONFIG",
            )
        parsed.append(val)
    return tuple(parsed)


def _format_table(report: ProfileReport) -> str:
    lines: list[str] = []
    header = (
        f"{'Stage':<52} {'N':>4} {'min':>8} {'p50':>8} {'p95':>8} {'p99':>8} "
        f"{'max':>8} {'ms/ev':>7}"
    )
    lines.append(header)
    lines.append("-" * len(header))
    for st in report.stages:
        ev_str = f"{st.ms_per_event:>7.3f}" if st.ms_per_event is not None else "    n/a"
        tag = " [meas-only]" if st.label == "measurement_only_not_production_default" else ""
        lines.append(
            f"{(st.stage + tag):<52} {st.samples:>4d} "
            f"{st.min_ms:>8.3f} {st.p50_ms:>8.3f} {st.p95_ms:>8.3f} "
            f"{st.p99_ms:>8.3f} {st.max_ms:>8.3f} {ev_str}"
        )
    mem = report.memory
    rss_str = (
        f"{mem.process_peak_rss_mib:.2f} MiB" if mem.process_peak_rss_mib is not None else "N/A"
    )
    lines.append(
        f"\nMemory: runner_10x_peak={mem.runner_10x_peak_kib:.2f} KiB | "
        f"verify_chain_1000_peak={mem.verify_chain_1000_peak_kib:.2f} KiB | "
        f"peak_rss={rss_str}"
    )
    wal = report.wal_telemetry
    lines.append(
        f"WAL (100 events): db={wal.db_bytes} B | "
        f"wal_before_close={wal.wal_bytes_before_close} B | "
        f"shm_before_close={wal.shm_bytes_before_close} B | "
        f"wal_after_ckpt={wal.wal_bytes_after_checkpoint} B | "
        f"wal_after_close={wal.wal_bytes_after_close} B"
    )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint to run profiling suite, persist JSON report, and print table."""
    parser = argparse.ArgumentParser(description="Run AgentOps M11 Windows/CPU/WAL profiling suite")
    parser.add_argument("--iterations", type=int, default=50, help="Measured samples per stage")
    parser.add_argument(
        "--chain-sizes",
        default="100,1000",
        help="Comma-separated event counts for verify_chain() scaling",
    )
    parser.add_argument(
        "--output",
        default="docs/benchmarks/m11_profile_v1.json",
        help="Destination JSON report path",
    )
    args = parser.parse_args(argv)

    chain_sizes = _parse_chain_sizes(args.chain_sizes)
    report = run_profile_suite(iterations=args.iterations, chain_sizes=chain_sizes)
    out_path = write_profile_artifact(report, Path(args.output))

    print(
        f"AgentOps M11 Profile | python={report.metadata['python_version']} | "
        f"sqlite={report.metadata['sqlite_version']} | iterations={args.iterations} | "
        f"chain_sizes={list(chain_sizes)}"
    )
    print(_format_table(report))
    print(f"\nWrote profile JSON: {out_path}")
    return 0


__all__ = [
    "MemoryProfile",
    "ProfileReport",
    "ProfileStageResult",
    "WalTelemetry",
    "main",
    "run_profile_suite",
    "write_profile_artifact",
]

if __name__ == "__main__":
    raise SystemExit(main())
