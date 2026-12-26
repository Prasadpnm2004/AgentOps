"""Idempotency lifecycle, v1->v2 migration, safe rollback, and concurrency tests."""

from __future__ import annotations

import sqlite3
import threading
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, cast

import pytest

from agentops.contracts import (
    ApprovalRecord,
    ConditionKind,
    ConditionSpec,
    ContractValidationError,
    Equals,
    ExecutionState,
    FieldRef,
    IdempotencyConflictError,
    IdempotencyStrategy,
    LedgerIntegrityError,
    LiteralValue,
    RiskLevel,
    SideEffectClass,
    TaskContract,
    canonical_json_dumps,
    compute_sha256_hex,
    compute_target_fingerprint,
)
from agentops.execution import IdempotencyReservation, LedgerEvent, LedgerStore
from agentops.ledger import GENESIS_HASH, ChainVerificationReport, SQLiteEventLedger
from agentops.ledger.sqlite_store import (
    _V1_DDL_STATEMENTS,
    _compute_event_hash,
    _safe_rollback,
)

_T0 = datetime(2026, 12, 25, 12, 0, 0, tzinfo=UTC)
_FP_A = compute_target_fingerprint("billing.charge", {"invoice_id": "inv_100", "amount": 500})
_FP_B = compute_target_fingerprint("billing.charge", {"invoice_id": "inv_100", "amount": 999})


def _ts(offset_seconds: int) -> datetime:
    return _T0 + timedelta(seconds=offset_seconds)


class FixedClock:
    """Deterministic clock for ledger migration timestamps."""

    def __init__(self, current: datetime = _T0) -> None:
        self._current = current

    def now(self) -> datetime:
        return self._current


def _contract(contract_id: str = "ctr_1") -> TaskContract:
    post = ConditionSpec(
        condition_id="post_1",
        kind=ConditionKind.POSTCONDITION,
        description="Status settled",
        predicate=Equals(
            left=FieldRef(source_id="ledger", path=("status",)),
            right=LiteralValue(value="SETTLED"),
        ),
    )
    return TaskContract(
        contract_id=contract_id,
        task_name="Charge invoice",
        tool_name="billing.charge",
        side_effect_class=SideEffectClass.IDEMPOTENT_WRITE,
        risk_level=RiskLevel.LOW,
        idempotency_strategy=IdempotencyStrategy.IDEMPOTENCY_KEY,
        requires_human_approval=False,
        allowed_evidence_sources=("ledger",),
        required_postconditions=(post,),
        parameters={"invoice_id": "inv_100"},
    )


def test_sqlite_ledger_satisfies_ledger_store_protocol(tmp_path: Path) -> None:
    """Confirm SQLiteEventLedger structurally matches execution.LedgerStore."""
    db_file = tmp_path / "protocol.db"
    with SQLiteEventLedger(db_file, clock=FixedClock(_T0)) as ledger:
        store: LedgerStore = ledger
        store.register_execution("exec_1", _contract(), _T0)
        seq = store.append_event(
            LedgerEvent(
                event_id="ev_1",
                execution_id="exec_1",
                execution_seq=1,
                event_type="STATE_TRANSITION",
                from_state=ExecutionState.PENDING,
                to_state=ExecutionState.PRECHECK,
                attempt_number=0,
                actor="runner",
                payload={"step": 1},
                occurred_at=_ts(1),
            )
        )
        assert seq == 1
        assert len(store.get_events("exec_1")) == 1

        reserved = store.reserve_idempotency_key(
            idempotency_key="idem_proto_1",
            execution_id="exec_1",
            tool_name="billing.charge",
            request_fingerprint=_FP_A,
            now=_ts(2),
            expires_at=_ts(600),
        )
        assert reserved == IdempotencyReservation(
            outcome="RESERVED",
            status="RESERVED",
            request_fingerprint=_FP_A,
            execution_id="exec_1",
        )
        store.update_idempotency_outcome(
            idempotency_key="idem_proto_1",
            status="VERIFIED",
            updated_at=_ts(3),
        )
        existing = store.reserve_idempotency_key(
            idempotency_key="idem_proto_1",
            execution_id="exec_1",
            tool_name="billing.charge",
            request_fingerprint=_FP_A,
            now=_ts(4),
        )
        assert existing.outcome == "EXISTING"
        assert existing.status == "VERIFIED"


def test_forward_migration_v1_to_v2_preserves_existing_rows_and_chain(tmp_path: Path) -> None:
    """Upgrade a genuine v1 DB to v2 without losing executions, events, approvals, or chain."""
    db_file = tmp_path / "legacy_v1.db"
    v1_applied_iso = "2026-12-24T12:00:00Z"
    ctr = _contract("ctr_v1")
    ctr_dump = ctr.model_dump(mode="json")
    ctr_json = canonical_json_dumps(ctr_dump)
    ctr_digest = compute_sha256_hex(ctr_dump)

    payload_1 = {"step": "precheck"}
    payload_1_json = canonical_json_dumps(payload_1)
    payload_1_digest = compute_sha256_hex(payload_1)
    ev1_hash = _compute_event_hash(
        seq=1,
        prev_event_hash=GENESIS_HASH,
        event_id="ev_v1_1",
        execution_id="exec_v1",
        execution_seq=1,
        event_type="STATE_TRANSITION",
        from_state=ExecutionState.PENDING.value,
        to_state=ExecutionState.PRECHECK.value,
        attempt_number=0,
        actor="runner",
        payload_digest=payload_1_digest,
        occurred_at="2026-12-24T12:00:01Z",
    )

    payload_2 = {"step": "dispatch"}
    payload_2_json = canonical_json_dumps(payload_2)
    payload_2_digest = compute_sha256_hex(payload_2)
    ev2_hash = _compute_event_hash(
        seq=2,
        prev_event_hash=ev1_hash,
        event_id="ev_v1_2",
        execution_id="exec_v1",
        execution_seq=2,
        event_type="STATE_TRANSITION",
        from_state=ExecutionState.PRECHECK.value,
        to_state=ExecutionState.DISPATCHING.value,
        attempt_number=1,
        actor="runner",
        payload_digest=payload_2_digest,
        occurred_at="2026-12-24T12:00:02Z",
    )

    raw = sqlite3.connect(str(db_file), isolation_level=None)
    try:
        raw.execute("PRAGMA journal_mode = WAL;")
        raw.execute("PRAGMA foreign_keys = ON;")
        raw.execute("BEGIN IMMEDIATE;")
        for stmt in _V1_DDL_STATEMENTS:
            raw.execute(stmt)
        raw.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?);",
            (1, v1_applied_iso),
        )
        raw.execute(
            """
            INSERT INTO executions (
                execution_id, contract_id, contract_version, contract_digest,
                contract_json, initial_state, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?);
            """,
            (
                "exec_v1",
                ctr.contract_id,
                ctr.schema_version,
                ctr_digest,
                ctr_json,
                ExecutionState.PENDING.value,
                "2026-12-24T12:00:00Z",
            ),
        )
        raw.execute(
            """
            INSERT INTO ledger_events (
                seq, event_id, execution_id, execution_seq, event_type,
                from_state, to_state, attempt_number, actor,
                payload_json, payload_digest, prev_event_hash, event_hash, occurred_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                1,
                "ev_v1_1",
                "exec_v1",
                1,
                "STATE_TRANSITION",
                ExecutionState.PENDING.value,
                ExecutionState.PRECHECK.value,
                0,
                "runner",
                payload_1_json,
                payload_1_digest,
                GENESIS_HASH,
                ev1_hash,
                "2026-12-24T12:00:01Z",
            ),
        )
        raw.execute(
            """
            INSERT INTO ledger_events (
                seq, event_id, execution_id, execution_seq, event_type,
                from_state, to_state, attempt_number, actor,
                payload_json, payload_digest, prev_event_hash, event_hash, occurred_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                2,
                "ev_v1_2",
                "exec_v1",
                2,
                "STATE_TRANSITION",
                ExecutionState.PRECHECK.value,
                ExecutionState.DISPATCHING.value,
                1,
                "runner",
                payload_2_json,
                payload_2_digest,
                ev1_hash,
                ev2_hash,
                "2026-12-24T12:00:02Z",
            ),
        )
        raw.execute(
            """
            INSERT INTO approvals (
                approval_id, execution_id, action_type, target_fingerprint,
                approver_id, decision, reason, granted_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                "apr_v1",
                "exec_v1",
                "DISPATCH",
                _FP_A,
                "alice",
                "APPROVED",
                "Legacy approval",
                "2026-12-24T12:00:00Z",
                "2026-12-25T12:00:00Z",
            ),
        )
        raw.execute("PRAGMA user_version = 1;")
        raw.execute("COMMIT;")
    finally:
        raw.close()

    with SQLiteEventLedger(db_file, clock=FixedClock(_T0)) as migrated:
        assert migrated.schema_version == 2
        mig_rows = migrated._conn.execute(
            "SELECT version, applied_at FROM schema_migrations ORDER BY version ASC;"
        ).fetchall()
        assert [tuple(r) for r in mig_rows] == [
            (1, "2026-12-24T12:00:00Z"),
            (2, "2026-12-25T12:00:00Z"),
        ]

        for table_name in (
            "schema_migrations",
            "executions",
            "ledger_events",
            "approvals",
            "idempotency_keys",
        ):
            tinfo = migrated._conn.execute(
                "SELECT strict FROM pragma_table_list WHERE name = ?;",
                (table_name,),
            ).fetchone()
            assert tinfo is not None
            assert tinfo[0] == 1

        events = migrated.get_events("exec_v1")
        assert [e.event_id for e in events] == ["ev_v1_1", "ev_v1_2"]
        approvals = migrated.get_approvals("exec_v1")
        assert approvals == (
            ApprovalRecord(
                approval_id="apr_v1",
                execution_id="exec_v1",
                action_type="DISPATCH",
                target_fingerprint=_FP_A,
                approver_id="alice",
                decision="APPROVED",
                granted_at=datetime(2026, 12, 24, 12, 0, 0, tzinfo=UTC),
                expires_at=datetime(2026, 12, 25, 12, 0, 0, tzinfo=UTC),
                reason="Legacy approval",
            ),
        )
        assert migrated.verify_chain() == ChainVerificationReport(valid=True, checked_events=2)

        res = migrated.reserve_idempotency_key(
            idempotency_key="idem_after_mig",
            execution_id="exec_v1",
            tool_name="billing.charge",
            request_fingerprint=_FP_A,
            now=_ts(5),
        )
        assert res.outcome == "RESERVED"
        assert migrated.verify_chain() == ChainVerificationReport(valid=True, checked_events=2)


def test_reserve_and_update_idempotency_lifecycle_and_errors(tmp_path: Path) -> None:
    """Verify reserve/conflict/expiry/monotonic-update lifecycle and typed errors."""
    db_file = tmp_path / "idempotency.db"
    naive = datetime(2026, 12, 25, 12, 0, 0)
    ist = datetime(2026, 12, 25, 17, 30, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))

    with SQLiteEventLedger(db_file, clock=FixedClock(_T0)) as store:
        store.register_execution("exec_1", _contract("ctr_1"), _T0)
        store.register_execution("exec_2", _contract("ctr_2"), _ts(1))

        # First reservation succeeds.
        r1 = store.reserve_idempotency_key(
            idempotency_key="key_1",
            execution_id="exec_1",
            tool_name="billing.charge",
            request_fingerprint=_FP_A,
            now=_ts(2),
            expires_at=_ts(600),
        )
        assert r1 == IdempotencyReservation(
            outcome="RESERVED",
            status="RESERVED",
            request_fingerprint=_FP_A,
            execution_id="exec_1",
        )

        # Duplicate with matching fingerprint returns EXISTING with first execution_id.
        r2 = store.reserve_idempotency_key(
            idempotency_key="key_1",
            execution_id="exec_2",
            tool_name="billing.charge",
            request_fingerprint=_FP_A,
            now=_ts(3),
        )
        assert r2 == IdempotencyReservation(
            outcome="EXISTING",
            status="RESERVED",
            request_fingerprint=_FP_A,
            execution_id="exec_1",
        )

        # Duplicate with mismatched fingerprint raises IdempotencyConflictError.
        with pytest.raises(IdempotencyConflictError) as conflict_exc:
            store.reserve_idempotency_key(
                idempotency_key="key_1",
                execution_id="exec_1",
                tool_name="billing.charge",
                request_fingerprint=_FP_B,
                now=_ts(4),
            )
        assert conflict_exc.value.code == "IDEMPOTENCY_FINGERPRINT_MISMATCH"

        # Expired key still enforces matching EXISTING and conflicting fingerprint rejection.
        store.reserve_idempotency_key(
            idempotency_key="key_exp",
            execution_id="exec_1",
            tool_name="billing.charge",
            request_fingerprint=_FP_A,
            now=_ts(5),
            expires_at=_ts(10),
        )
        exp_existing = store.reserve_idempotency_key(
            idempotency_key="key_exp",
            execution_id="exec_1",
            tool_name="billing.charge",
            request_fingerprint=_FP_A,
            now=_ts(20),
        )
        assert exp_existing.outcome == "EXISTING"
        with pytest.raises(IdempotencyConflictError) as exp_conflict:
            store.reserve_idempotency_key(
                idempotency_key="key_exp",
                execution_id="exec_1",
                tool_name="billing.charge",
                request_fingerprint=_FP_B,
                now=_ts(20),
            )
        assert exp_conflict.value.code == "IDEMPOTENCY_FINGERPRINT_MISMATCH"

        # Valid status lifecycle: RESERVED -> DISPATCHED -> INDETERMINATE -> VERIFIED.
        store.update_idempotency_outcome(
            idempotency_key="key_1", status="DISPATCHED", updated_at=_ts(10)
        )
        store.update_idempotency_outcome(
            idempotency_key="key_1", status="INDETERMINATE", updated_at=_ts(11)
        )
        # Same timestamp (equal, not backward) is permitted.
        store.update_idempotency_outcome(
            idempotency_key="key_1", status="VERIFIED", updated_at=_ts(11)
        )
        # Idempotent VERIFIED -> VERIFIED succeeds.
        store.update_idempotency_outcome(
            idempotency_key="key_1", status="VERIFIED", updated_at=_ts(12)
        )

        # Even after VERIFIED, matching duplicate reserve returns EXISTING(status="VERIFIED").
        after_verified = store.reserve_idempotency_key(
            idempotency_key="key_1",
            execution_id="exec_1",
            tool_name="billing.charge",
            request_fingerprint=_FP_A,
            now=_ts(13),
        )
        assert after_verified == IdempotencyReservation(
            outcome="EXISTING",
            status="VERIFIED",
            request_fingerprint=_FP_A,
            execution_id="exec_1",
        )

        # Regressions out of VERIFIED are rejected.
        for bad_next in ("FAILED", "DISPATCHED", "INDETERMINATE"):
            with pytest.raises(LedgerIntegrityError) as reg_exc:
                store.update_idempotency_outcome(
                    idempotency_key="key_1",
                    status=bad_next,
                    updated_at=_ts(14),
                )
            assert reg_exc.value.code == "INVALID_IDEMPOTENCY_TRANSITION"

        # Backward clock rejected.
        with pytest.raises(LedgerIntegrityError) as back_exc:
            store.update_idempotency_outcome(
                idempotency_key="key_1", status="VERIFIED", updated_at=_ts(11)
            )
        assert back_exc.value.code == "BACKWARD_CLOCK"

        # Unknown key rejected.
        with pytest.raises(LedgerIntegrityError) as unk_key_exc:
            store.update_idempotency_outcome(
                idempotency_key="missing_key", status="FAILED", updated_at=_ts(14)
            )
        assert unk_key_exc.value.code == "UNKNOWN_IDEMPOTENCY_KEY"

        # Direct DB inspection confirms exact persisted columns.
        persisted = store._conn.execute(
            "SELECT execution_id, tool_name, request_fingerprint, status, "
            "first_reserved_at, last_updated_at, expires_at "
            "FROM idempotency_keys WHERE idempotency_key = ?;",
            ("key_1",),
        ).fetchone()
        assert tuple(persisted) == (
            "exec_1",
            "billing.charge",
            _FP_A,
            "VERIFIED",
            "2026-12-25T12:00:02Z",
            "2026-12-25T12:00:12Z",
            "2026-12-25T12:10:00Z",
        )

        # Validation errors on reserve_idempotency_key.
        with pytest.raises(ContractValidationError) as bad_key:
            store.reserve_idempotency_key(
                idempotency_key="__bad",
                execution_id="exec_1",
                tool_name="billing.charge",
                request_fingerprint=_FP_A,
                now=_ts(15),
            )
        assert bad_key.value.code == "INVALID_IDEMPOTENCY_KEY"

        with pytest.raises(ContractValidationError) as bad_exec:
            store.reserve_idempotency_key(
                idempotency_key="key_ok",
                execution_id="bad..exec",
                tool_name="billing.charge",
                request_fingerprint=_FP_A,
                now=_ts(15),
            )
        assert bad_exec.value.code == "INVALID_EXECUTION_ID"

        with pytest.raises(ContractValidationError) as bad_tool:
            store.reserve_idempotency_key(
                idempotency_key="key_ok",
                execution_id="exec_1",
                tool_name="bad/tool",
                request_fingerprint=_FP_A,
                now=_ts(15),
            )
        assert bad_tool.value.code == "INVALID_TOOL_NAME"

        for bad_fp in ("not-hex", _FP_A.upper(), _FP_A[:-1]):
            with pytest.raises(ContractValidationError) as fp_exc:
                store.reserve_idempotency_key(
                    idempotency_key="key_ok",
                    execution_id="exec_1",
                    tool_name="billing.charge",
                    request_fingerprint=bad_fp,
                    now=_ts(15),
                )
            assert fp_exc.value.code == "INVALID_REQUEST_FINGERPRINT"

        for bad_dt in (naive, ist):
            with pytest.raises(ContractValidationError) as now_exc:
                store.reserve_idempotency_key(
                    idempotency_key="key_ok",
                    execution_id="exec_1",
                    tool_name="billing.charge",
                    request_fingerprint=_FP_A,
                    now=bad_dt,
                )
            assert now_exc.value.code == "NON_UTC_TIMESTAMP"

            with pytest.raises(ContractValidationError) as exp_dt_exc:
                store.reserve_idempotency_key(
                    idempotency_key="key_ok",
                    execution_id="exec_1",
                    tool_name="billing.charge",
                    request_fingerprint=_FP_A,
                    now=_ts(15),
                    expires_at=bad_dt,
                )
            assert exp_dt_exc.value.code == "NON_UTC_TIMESTAMP"

        for bad_exp in (_ts(15), _ts(14)):
            with pytest.raises(ContractValidationError) as exp_ord_exc:
                store.reserve_idempotency_key(
                    idempotency_key="key_ok",
                    execution_id="exec_1",
                    tool_name="billing.charge",
                    request_fingerprint=_FP_A,
                    now=_ts(15),
                    expires_at=bad_exp,
                )
            assert exp_ord_exc.value.code == "INVALID_IDEMPOTENCY_EXPIRY"

        with pytest.raises(LedgerIntegrityError) as unk_exec_exc:
            store.reserve_idempotency_key(
                idempotency_key="key_ok",
                execution_id="exec_missing",
                tool_name="billing.charge",
                request_fingerprint=_FP_A,
                now=_ts(15),
            )
        assert unk_exec_exc.value.code == "UNKNOWN_EXECUTION_ID"

        # Validation errors on update_idempotency_outcome.
        with pytest.raises(ContractValidationError) as upd_bad_key:
            store.update_idempotency_outcome(
                idempotency_key="bad/key", status="FAILED", updated_at=_ts(15)
            )
        assert upd_bad_key.value.code == "INVALID_IDEMPOTENCY_KEY"

        for bad_status in ("RESERVED", "BOGUS"):
            with pytest.raises(ContractValidationError) as upd_bad_status:
                store.update_idempotency_outcome(
                    idempotency_key="key_1",
                    status=cast(Any, bad_status),
                    updated_at=_ts(15),
                )
            assert upd_bad_status.value.code == "INVALID_IDEMPOTENCY_STATUS"

        for bad_dt in (naive, ist):
            with pytest.raises(ContractValidationError) as upd_bad_dt:
                store.update_idempotency_outcome(
                    idempotency_key="key_1", status="VERIFIED", updated_at=bad_dt
                )
            assert upd_bad_dt.value.code == "NON_UTC_TIMESTAMP"

    # Closed ledger guards.
    with pytest.raises(LedgerIntegrityError) as closed_res:
        store.reserve_idempotency_key(
            idempotency_key="key_closed",
            execution_id="exec_1",
            tool_name="billing.charge",
            request_fingerprint=_FP_A,
            now=_ts(20),
        )
    assert closed_res.value.code == "LEDGER_CLOSED"

    with pytest.raises(LedgerIntegrityError) as closed_upd:
        store.update_idempotency_outcome(
            idempotency_key="key_1", status="VERIFIED", updated_at=_ts(20)
        )
    assert closed_upd.value.code == "LEDGER_CLOSED"


def test_safe_rollback_noop_outside_transaction() -> None:
    """Confirm KI-019 _safe_rollback is a no-op when no SQLite transaction is active."""

    def _in_tx(connection: sqlite3.Connection) -> bool:
        return bool(connection.in_transaction)

    conn = sqlite3.connect(":memory:", isolation_level=None)
    try:
        assert not _in_tx(conn)
        _safe_rollback(conn)
        assert not _in_tx(conn)

        conn.execute("BEGIN IMMEDIATE;")
        assert _in_tx(conn)
        _safe_rollback(conn)
        assert not _in_tx(conn)
    finally:
        conn.close()


def test_concurrent_idempotency_same_fingerprint_windows_wal(tmp_path: Path) -> None:
    """Race 8 separate WAL connections on the same key and fingerprint via Barrier(8)."""
    db_file = tmp_path / "ledger_same.db"
    with SQLiteEventLedger(db_file, clock=FixedClock(_T0)) as init_store:
        for i in range(8):
            init_store.register_execution(f"exec_{i}", _contract(f"ctr_{i}"), _T0)

    barrier = threading.Barrier(8)
    results: list[IdempotencyReservation | None] = [None] * 8
    errors: list[Exception | None] = [None] * 8

    def worker(idx: int) -> None:
        try:
            with SQLiteEventLedger(db_file, busy_timeout_ms=10000) as store:
                barrier.wait(timeout=10.0)
                results[idx] = store.reserve_idempotency_key(
                    idempotency_key="idem_same_race",
                    execution_id=f"exec_{idx}",
                    tool_name="billing.charge",
                    request_fingerprint=_FP_A,
                    now=_ts(idx + 1),
                    expires_at=_ts(600),
                )
        except Exception as exc:
            errors[idx] = exc

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20.0)
        assert not t.is_alive()

    assert [e for e in errors if e is not None] == []
    concrete = [r for r in results if r is not None]
    assert len(concrete) == 8
    reserved = [r for r in concrete if r.outcome == "RESERVED"]
    existing = [r for r in concrete if r.outcome == "EXISTING"]
    assert len(reserved) == 1
    assert len(existing) == 7
    winning_exec_id = reserved[0].execution_id
    for r in concrete:
        assert r.status == "RESERVED"
        assert r.request_fingerprint == _FP_A
        assert r.execution_id == winning_exec_id

    with SQLiteEventLedger(db_file) as verify_store:
        row_count = verify_store._conn.execute(
            "SELECT COUNT(*) FROM idempotency_keys WHERE idempotency_key = ?;",
            ("idem_same_race",),
        ).fetchone()[0]
        assert row_count == 1


def test_concurrent_idempotency_conflicting_fingerprint_windows_wal(tmp_path: Path) -> None:
    """Race 4 fp_a + 4 fp_b threads on one key via Barrier(8) confirming 1/3/4 split."""
    db_file = tmp_path / "ledger_conflict.db"
    with SQLiteEventLedger(db_file, clock=FixedClock(_T0)) as init_store:
        for i in range(8):
            init_store.register_execution(f"exec_{i}", _contract(f"ctr_{i}"), _T0)

    barrier = threading.Barrier(8)
    results: list[IdempotencyReservation | None] = [None] * 8
    conflicts: list[IdempotencyConflictError | None] = [None] * 8
    unexpected: list[Exception | None] = [None] * 8

    def worker(idx: int) -> None:
        fp = _FP_A if idx < 4 else _FP_B
        try:
            with SQLiteEventLedger(db_file, busy_timeout_ms=10000) as store:
                barrier.wait(timeout=10.0)
                results[idx] = store.reserve_idempotency_key(
                    idempotency_key="idem_conflict_race",
                    execution_id=f"exec_{idx}",
                    tool_name="billing.charge",
                    request_fingerprint=fp,
                    now=_ts(idx + 1),
                    expires_at=_ts(600),
                )
        except IdempotencyConflictError as exc:
            conflicts[idx] = exc
        except Exception as exc:
            unexpected[idx] = exc

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20.0)
        assert not t.is_alive()

    assert [e for e in unexpected if e is not None] == []
    concrete_res = [r for r in results if r is not None]
    concrete_conflicts = [c for c in conflicts if c is not None]
    reserved = [r for r in concrete_res if r.outcome == "RESERVED"]
    existing = [r for r in concrete_res if r.outcome == "EXISTING"]

    assert len(reserved) == 1
    assert len(existing) == 3
    assert len(concrete_conflicts) == 4
    winning_fp = reserved[0].request_fingerprint
    assert winning_fp in {_FP_A, _FP_B}
    for r in existing:
        assert r.request_fingerprint == winning_fp
        assert r.execution_id == reserved[0].execution_id
    for c in concrete_conflicts:
        assert c.code == "IDEMPOTENCY_FINGERPRINT_MISMATCH"


def test_concurrent_distinct_execution_appends_preserve_hash_chain(tmp_path: Path) -> None:
    """Race 8 separate connections appending events for distinct executions in WAL mode."""
    db_file = tmp_path / "ledger_events_race.db"
    with SQLiteEventLedger(db_file, clock=FixedClock(_T0)) as init_store:
        for i in range(8):
            init_store.register_execution(f"exec_{i}", _contract(f"ctr_{i}"), _T0)

    barrier = threading.Barrier(8)
    seqs: list[int | None] = [None] * 8
    errors: list[Exception | None] = [None] * 8

    def worker(idx: int) -> None:
        try:
            with SQLiteEventLedger(db_file, busy_timeout_ms=10000) as store:
                barrier.wait(timeout=10.0)
                seqs[idx] = store.append_event(
                    LedgerEvent(
                        event_id=f"ev_race_{idx}",
                        execution_id=f"exec_{idx}",
                        execution_seq=1,
                        event_type="STATE_TRANSITION",
                        from_state=ExecutionState.PENDING,
                        to_state=ExecutionState.PRECHECK,
                        attempt_number=0,
                        actor="runner",
                        payload={"worker": idx},
                        occurred_at=_ts(idx + 1),
                    )
                )
        except Exception as exc:
            errors[idx] = exc

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20.0)
        assert not t.is_alive()

    assert [e for e in errors if e is not None] == []
    assert sorted(s for s in seqs if s is not None) == [1, 2, 3, 4, 5, 6, 7, 8]

    with SQLiteEventLedger(db_file) as verify_store:
        assert verify_store.verify_chain() == ChainVerificationReport(valid=True, checked_events=8)
