"""Unit, redaction, Windows file-backed SQLite, trigger, and tamper tests."""

from __future__ import annotations

import ast
import json
import sqlite3
from copy import deepcopy
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from agentops import ledger
from agentops.contracts import (
    ApprovalRecord,
    ConditionKind,
    ConditionSpec,
    ContractValidationError,
    Equals,
    ExecutionState,
    FieldRef,
    IdempotencyStrategy,
    LedgerIntegrityError,
    LiteralValue,
    RiskLevel,
    SideEffectClass,
    TaskContract,
    compute_target_fingerprint,
)
from agentops.execution import LedgerEvent
from agentops.ledger import (
    CURRENT_SCHEMA_VERSION,
    GENESIS_HASH,
    REDACTED_PLACEHOLDER,
    ChainVerificationReport,
    SQLiteEventLedger,
    redact_secrets,
    redact_text,
    redaction,
    sqlite_store,
)
from agentops.ledger.sqlite_store import _compute_event_hash

_T0 = datetime(2026, 12, 25, 12, 0, 0, tzinfo=UTC)


def _ts(offset_seconds: int) -> datetime:
    return _T0 + timedelta(seconds=offset_seconds)


class FixedClock:
    def __init__(self, current: datetime = _T0) -> None:
        self._current = current

    def now(self) -> datetime:
        return self._current


def _contract(parameters: dict[str, Any] | None = None) -> TaskContract:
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
        contract_id="ctr_1",
        task_name="Charge invoice",
        tool_name="billing.charge",
        side_effect_class=SideEffectClass.IDEMPOTENT_WRITE,
        risk_level=RiskLevel.LOW,
        idempotency_strategy=IdempotencyStrategy.IDEMPOTENCY_KEY,
        requires_human_approval=False,
        allowed_evidence_sources=("ledger",),
        required_postconditions=(post,),
        parameters=parameters if parameters is not None else {"invoice_id": "inv_100"},
    )


def _event(
    *,
    event_id: str,
    execution_id: str,
    execution_seq: int,
    event_type: str = "STATE_TRANSITION",
    from_state: ExecutionState | None = ExecutionState.PENDING,
    to_state: ExecutionState | None = ExecutionState.PRECHECK,
    attempt_number: int = 0,
    actor: str = "runner",
    payload: dict[str, Any] | None = None,
    occurred_at: datetime = _T0,
) -> LedgerEvent:
    return LedgerEvent(
        event_id=event_id,
        execution_id=execution_id,
        execution_seq=execution_seq,
        event_type=event_type,
        from_state=from_state,
        to_state=to_state,
        attempt_number=attempt_number,
        actor=actor,
        payload=payload if payload is not None else {"step": execution_seq},
        occurred_at=occurred_at,
    )


def test_secret_redaction_keys_patterns_non_mutation_and_limits() -> None:
    """Verify key/value redaction, harmless key preservation, immutability, and depth limits."""
    raw: dict[str, Any] = {
        "author": "alice",
        "authorized_amount": 500,
        "status": "SETTLED",
        "amount_cents": 2500,
        "keyboard": "en-US",
        "password": "fake-password-1",
        "passwd": "fake-password-2",
        "secret": "fake-secret-1",
        "token": "fake-token-1",
        "api_key": "fake-api-key-1",
        "apiKey": "fake-api-key-2",
        "access_key": "fake-access-key-1",
        "private_key": "fake-private-key-1",
        "Authorization": "fake-auth-hdr",
        "cookie": "fake-cookie-1",
        "credential": "fake-cred-1",
        "bearer": "fake-bearer-1",
        "session_id": "fake-sess-1",
        "client-secret": "fake-client-secret",
        "auth_token": "fake-auth-token",
        "auth": "fake-auth-direct",
        "my_access_key_id": "fake-nested-access-key",
        "x-api-key": "fake-header-key",
        "nested": (
            "ok",
            {
                "note": "Header: Bearer fakeBearerVal999",
                "openai": "sk-fakeTestKey000000000",
                "gh_classic": "ghp_fakeClassicToken00000000",
                "gh_pat": "github_pat_fakePatValue000000000000",
                "aws": "AKIAIOSFODNN7EXAMPLE",
                "db_url": "https://svc:fake-pass-123@db.internal:5432/app",
                "pem": (
                    "-----BEGIN RSA PRIVATE KEY-----\nFAKEKEYDATA\n-----END RSA PRIVATE KEY-----"
                ),
            },
        ),
    }
    snapshot = deepcopy(raw)
    redacted = redact_secrets(raw)

    # Original input is completely untouched.
    assert raw == snapshot

    # Harmless domain fields remain intact.
    assert redacted["author"] == "alice"
    assert redacted["authorized_amount"] == 500
    assert redacted["status"] == "SETTLED"
    assert redacted["amount_cents"] == 2500
    assert redacted["keyboard"] == "en-US"

    # Sensitive keys are masked.
    for sensitive_key in (
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apiKey",
        "access_key",
        "private_key",
        "Authorization",
        "cookie",
        "credential",
        "bearer",
        "session_id",
        "client-secret",
        "auth_token",
        "auth",
        "my_access_key_id",
        "x-api-key",
    ):
        assert redacted[sensitive_key] == REDACTED_PLACEHOLDER

    # Credential-shaped string values inside nested tuples/dicts are masked.
    assert isinstance(redacted["nested"], tuple)
    nested_dict = redacted["nested"][1]
    assert nested_dict["note"] == "Header: Bearer [REDACTED]"
    assert nested_dict["openai"] == REDACTED_PLACEHOLDER
    assert nested_dict["gh_classic"] == REDACTED_PLACEHOLDER
    assert nested_dict["gh_pat"] == REDACTED_PLACEHOLDER
    assert nested_dict["aws"] == REDACTED_PLACEHOLDER
    assert nested_dict["db_url"] == "https://svc:[REDACTED]@db.internal:5432/app"
    assert nested_dict["pem"] == REDACTED_PLACEHOLDER

    assert redact_secrets("Bearer tok_abc_123") == "Bearer [REDACTED]"
    assert redact_secrets(42) == 42
    assert redact_secrets(["sk-fakeTestKey000000000", 1]) == [REDACTED_PLACEHOLDER, 1]
    assert redact_text("token sk-fakeTestKey000000000") == "token [REDACTED]"

    # Overflow depth and item caps fail safe with LedgerIntegrityError (no RecursionError).
    deep: dict[str, Any] = {"leaf": "x"}
    for _ in range(40):
        deep = {"next": deep}
    with pytest.raises(LedgerIntegrityError) as depth_exc:
        redact_secrets(deep)
    assert depth_exc.value.code == "REDACTION_LIMIT_EXCEEDED"

    with pytest.raises(LedgerIntegrityError) as item_exc:
        redact_secrets([1, 2, 3, 4, 5, 6], max_items=5)
    assert item_exc.value.code == "REDACTION_LIMIT_EXCEEDED"


def test_file_backed_windows_sqlite_pragmas_strict_reopen_and_version_guard(
    tmp_path: Path,
) -> None:
    """Verify WAL, STRICT tables, pragmas, reopen persistence, and unsupported user_version."""
    db_file = tmp_path / "nested" / "ledger.db"
    with SQLiteEventLedger(db_file, clock=FixedClock(_T0)) as store:
        assert store.schema_version == CURRENT_SCHEMA_VERSION
        assert store.journal_mode == "wal"

        conn = store._conn
        assert conn.execute("PRAGMA foreign_keys;").fetchone()[0] == 1
        assert conn.execute("PRAGMA trusted_schema;").fetchone()[0] == 0
        assert conn.execute("PRAGMA synchronous;").fetchone()[0] == 2  # FULL
        assert conn.execute("PRAGMA busy_timeout;").fetchone()[0] == 5000

        for table_name in (
            "schema_migrations",
            "executions",
            "ledger_events",
            "approvals",
            "idempotency_keys",
        ):
            tinfo = conn.execute(
                "SELECT strict FROM pragma_table_list WHERE name = ?;",
                (table_name,),
            ).fetchone()
            assert tinfo is not None
            assert tinfo[0] == 1

        mig_rows = conn.execute(
            "SELECT version, applied_at FROM schema_migrations ORDER BY version ASC;"
        ).fetchall()
        assert [tuple(r) for r in mig_rows] == [
            (1, "2026-12-25T12:00:00Z"),
            (2, "2026-12-25T12:00:00Z"),
        ]
        store.register_execution("exec_1", _contract(), _T0)

    # Idempotent close on already-closed ledger and reopen persistence.
    store.close()
    store.close()

    with SQLiteEventLedger(db_file) as reopened:
        assert reopened.schema_version == 2
        assert reopened.journal_mode == "wal"
        assert reopened.verify_chain() == ChainVerificationReport(valid=True, checked_events=0)

    # :memory: works cleanly too.
    with SQLiteEventLedger(":memory:", clock=FixedClock(_T0)) as mem_store:
        assert mem_store.schema_version == 2

    # Unsupported future user_version -> LedgerIntegrityError and clean handle close.
    future_db = tmp_path / "future.db"
    raw = sqlite3.connect(str(future_db))
    try:
        raw.execute("PRAGMA user_version = 99;")
        raw.commit()
    finally:
        raw.close()

    with pytest.raises(LedgerIntegrityError) as ver_exc:
        SQLiteEventLedger(future_db)
    assert ver_exc.value.code == "UNSUPPORTED_SCHEMA_VERSION"


def test_interleaved_executions_events_approvals_and_redacted_persistence(
    tmp_path: Path,
) -> None:
    """Verify interleaved events, approvals, end-to-end redaction, and valid chain."""
    db_file = tmp_path / "audit.db"
    ctr_secret = _contract(
        parameters={
            "author": "alice",
            "api_key": "sk-fakeTestKey000000000",
            "endpoint": "https://svc:fake-pass-123@api.internal/pay",
        }
    )
    ctr_b = _contract(parameters={"invoice_id": "inv_200"})
    fp_a = compute_target_fingerprint(ctr_secret.tool_name, ctr_secret.parameters)

    with SQLiteEventLedger(db_file, clock=FixedClock(_T0)) as store:
        store.register_execution("exec_a", ctr_secret, _T0)
        store.register_execution("exec_b", ctr_b, _ts(1))

        seq1 = store.append_event(
            _event(
                event_id="ev_a1",
                execution_id="exec_a",
                execution_seq=1,
                from_state=ExecutionState.PENDING,
                to_state=ExecutionState.PRECHECK,
                payload={"author": "alice", "auth_token": "fake-tok-999"},
                occurred_at=_ts(2),
            )
        )
        seq2 = store.append_event(
            _event(
                event_id="ev_b1",
                execution_id="exec_b",
                execution_seq=1,
                from_state=ExecutionState.PENDING,
                to_state=ExecutionState.PRECHECK,
                occurred_at=_ts(3),
            )
        )
        seq3 = store.append_event(
            _event(
                event_id="ev_a2",
                execution_id="exec_a",
                execution_seq=2,
                from_state=ExecutionState.PRECHECK,
                to_state=ExecutionState.DISPATCHING,
                attempt_number=1,
                occurred_at=_ts(4),
            )
        )
        seq4 = store.append_event(
            _event(
                event_id="ev_b2",
                execution_id="exec_b",
                execution_seq=2,
                from_state=ExecutionState.PRECHECK,
                to_state=ExecutionState.ABORTED,
                occurred_at=_ts(5),
            )
        )
        seq5 = store.append_event(
            _event(
                event_id="ev_a3",
                execution_id="exec_a",
                execution_seq=3,
                event_type="VERIFICATION_COMPLETED",
                from_state=None,
                to_state=None,
                attempt_number=1,
                actor="verifier",
                payload={"header_note": "Bearer fakeBearerSecret777"},
                occurred_at=_ts(6),
            )
        )
        assert (seq1, seq2, seq3, seq4, seq5) == (1, 2, 3, 4, 5)

        apr1 = ApprovalRecord(
            approval_id="apr_1",
            execution_id="exec_a",
            action_type="DISPATCH",
            target_fingerprint=fp_a,
            approver_id="bob",
            decision="APPROVED",
            granted_at=_ts(3),
            expires_at=_ts(600),
            reason="Approved with header Bearer fakeReasonBearer123",
        )
        apr2 = ApprovalRecord(
            approval_id="apr_2",
            execution_id="exec_a",
            action_type="RETRY",
            target_fingerprint=fp_a,
            approver_id="carol",
            decision="DENIED",
            granted_at=_ts(7),
            expires_at=_ts(600),
            reason="Denied retry",
        )
        store.record_approval(apr2)
        store.record_approval(apr1)

    # Reopen from disk and verify round-trips, redaction, and SHA-256 chain.
    with SQLiteEventLedger(db_file) as reopened:
        events_a = reopened.get_events("exec_a")
        events_b = reopened.get_events("exec_b")
        assert [e.execution_seq for e in events_a] == [1, 2, 3]
        assert [e.execution_seq for e in events_b] == [1, 2]
        assert events_a[0].from_state == ExecutionState.PENDING
        assert events_a[0].to_state == ExecutionState.PRECHECK
        assert events_a[0].payload == {"author": "alice", "auth_token": REDACTED_PLACEHOLDER}
        assert events_a[2].from_state is None
        assert events_a[2].to_state is None
        assert events_a[2].payload == {"header_note": "Bearer [REDACTED]"}

        approvals = reopened.get_approvals("exec_a")
        assert [a.approval_id for a in approvals] == ["apr_1", "apr_2"]
        assert approvals[0].reason == "Approved with header Bearer [REDACTED]"
        assert approvals[1].decision == "DENIED"

        report = reopened.verify_chain()
        assert report == ChainVerificationReport(valid=True, checked_events=5)

    # Confirm zero raw secrets persisted anywhere in SQLite tables and GENESIS link on seq 1.
    raw_conn = sqlite3.connect(str(db_file))
    try:
        dump_text = "\n".join(raw_conn.iterdump())
        first_prev = raw_conn.execute(
            "SELECT prev_event_hash FROM ledger_events WHERE seq = 1;"
        ).fetchone()[0]
    finally:
        raw_conn.close()

    assert first_prev == GENESIS_HASH
    for secret in (
        "sk-fakeTestKey000000000",
        "fake-pass-123",
        "fake-tok-999",
        "fakeBearerSecret777",
        "fakeReasonBearer123",
    ):
        assert secret not in dump_text
    assert '"author":"alice"' in dump_text


def test_append_only_triggers_and_tamper_detection_modes(tmp_path: Path) -> None:
    """Verify UPDATE/DELETE triggers fail and verify_chain() catches all tamper modes."""
    db_file = tmp_path / "tamper.db"
    ctr = _contract()
    fp = compute_target_fingerprint(ctr.tool_name, ctr.parameters)

    with SQLiteEventLedger(db_file, clock=FixedClock(_T0)) as store:
        store.register_execution("exec_1", ctr, _T0)
        store.append_event(_event(event_id="e1", execution_id="exec_1", execution_seq=1))
        store.append_event(
            _event(event_id="e2", execution_id="exec_1", execution_seq=2, occurred_at=_ts(1))
        )
        store.append_event(
            _event(event_id="e3", execution_id="exec_1", execution_seq=3, occurred_at=_ts(2))
        )
        store.record_approval(
            ApprovalRecord(
                approval_id="apr_1",
                execution_id="exec_1",
                action_type="DISPATCH",
                target_fingerprint=fp,
                approver_id="alice",
                decision="APPROVED",
                granted_at=_T0,
                expires_at=_ts(600),
                reason="ok",
            )
        )

    # Append-only triggers block UPDATE and DELETE on executions, ledger_events, and approvals.
    raw = sqlite3.connect(str(db_file))
    try:
        for sql in (
            "UPDATE executions SET contract_version = '2.0';",
            "DELETE FROM executions;",
            "UPDATE ledger_events SET actor = 'mallory' WHERE seq = 1;",
            "DELETE FROM ledger_events WHERE seq = 2;",
            "UPDATE approvals SET decision = 'DENIED';",
            "DELETE FROM approvals;",
        ):
            with pytest.raises(sqlite3.DatabaseError):
                raw.execute(sql)
    finally:
        raw.close()

    def _copy_and_drop_triggers(dest: Path) -> sqlite3.Connection:
        src = sqlite3.connect(str(db_file))
        dst = sqlite3.connect(str(dest))
        src.backup(dst)
        src.close()
        for trg in (
            "trg_executions_no_update",
            "trg_executions_no_delete",
            "trg_ledger_events_no_update",
            "trg_ledger_events_no_delete",
            "trg_approvals_no_update",
            "trg_approvals_no_delete",
        ):
            dst.execute(f"DROP TRIGGER {trg};")
        dst.commit()
        return dst

    # 1. Tamper payload_json -> PAYLOAD_DIGEST_MISMATCH
    p1 = tmp_path / "t1_payload.db"
    c1 = _copy_and_drop_triggers(p1)
    c1.execute("UPDATE ledger_events SET payload_json = '{\"hacked\":true}' WHERE seq = 2;")
    c1.commit()
    c1.close()
    with SQLiteEventLedger(p1) as l1:
        r1 = l1.verify_chain()
        assert r1 == ChainVerificationReport(
            valid=False, checked_events=1, broken_at_seq=2, reason="PAYLOAD_DIGEST_MISMATCH"
        )

    # 2. Tamper actor with intact payload -> EVENT_HASH_MISMATCH
    p2 = tmp_path / "t2_actor.db"
    c2 = _copy_and_drop_triggers(p2)
    c2.execute("UPDATE ledger_events SET actor = 'mallory' WHERE seq = 2;")
    c2.commit()
    c2.close()
    with SQLiteEventLedger(p2) as l2:
        r2 = l2.verify_chain()
        assert r2 == ChainVerificationReport(
            valid=False, checked_events=1, broken_at_seq=2, reason="EVENT_HASH_MISMATCH"
        )

    # 3. Delete middle row (seq=2) -> SEQ_GAP_OR_TAMPERED
    p3 = tmp_path / "t3_delete.db"
    c3 = _copy_and_drop_triggers(p3)
    c3.execute("DELETE FROM ledger_events WHERE seq = 2;")
    c3.commit()
    c3.close()
    with SQLiteEventLedger(p3) as l3:
        r3 = l3.verify_chain()
        assert r3 == ChainVerificationReport(
            valid=False, checked_events=1, broken_at_seq=3, reason="SEQ_GAP_OR_TAMPERED"
        )

    # 4. Execution seq gap with forged valid hashes -> EXECUTION_SEQ_GAP
    p4 = tmp_path / "t4_exec_seq_gap.db"
    c4 = _copy_and_drop_triggers(p4)
    row1 = c4.execute("SELECT event_hash FROM ledger_events WHERE seq = 1;").fetchone()
    row2 = c4.execute(
        "SELECT event_id, execution_id, event_type, from_state, to_state, "
        "attempt_number, actor, payload_digest, occurred_at "
        "FROM ledger_events WHERE seq = 2;"
    ).fetchone()
    forged_hash = _compute_event_hash(
        seq=2,
        prev_event_hash=str(row1[0]),
        event_id=str(row2[0]),
        execution_id=str(row2[1]),
        execution_seq=3,
        event_type=str(row2[2]),
        from_state=str(row2[3]),
        to_state=str(row2[4]),
        attempt_number=int(row2[5]),
        actor=str(row2[6]),
        payload_digest=str(row2[7]),
        occurred_at=str(row2[8]),
    )
    c4.execute("DELETE FROM ledger_events WHERE seq = 3;")
    c4.execute(
        "UPDATE ledger_events SET execution_seq = 3, event_hash = ? WHERE seq = 2;",
        (forged_hash,),
    )
    c4.commit()
    c4.close()
    with SQLiteEventLedger(p4) as l4:
        r4 = l4.verify_chain()
        assert r4 == ChainVerificationReport(
            valid=False, checked_events=1, broken_at_seq=2, reason="EXECUTION_SEQ_GAP"
        )

    # 5. Tamper executions.contract_json -> CONTRACT_DIGEST_MISMATCH
    p5 = tmp_path / "t5_contract.db"
    c5 = _copy_and_drop_triggers(p5)
    c5.execute("UPDATE executions SET contract_json = '{\"tampered\":true}';")
    c5.commit()
    c5.close()
    with SQLiteEventLedger(p5) as l5:
        r5 = l5.verify_chain()
        assert r5 == ChainVerificationReport(
            valid=False, checked_events=0, broken_at_seq=None, reason="CONTRACT_DIGEST_MISMATCH"
        )

    # 6. Tamper prev_event_hash and corrupt JSON checks
    p6 = tmp_path / "t6_prev_hash.db"
    c6 = _copy_and_drop_triggers(p6)
    c6.execute("UPDATE ledger_events SET prev_event_hash = 'FORGED' WHERE seq = 1;")
    c6.commit()
    c6.close()
    with SQLiteEventLedger(p6) as l6:
        assert l6.verify_chain().reason == "PREV_HASH_MISMATCH"

    p7 = tmp_path / "t7_bad_payload_json.db"
    c7 = _copy_and_drop_triggers(p7)
    c7.execute("UPDATE ledger_events SET payload_json = '{bad' WHERE seq = 1;")
    c7.commit()
    c7.close()
    with SQLiteEventLedger(p7) as l7:
        assert l7.verify_chain().reason == "PAYLOAD_JSON_INVALID"

    p8 = tmp_path / "t8_bad_contract_json.db"
    c8 = _copy_and_drop_triggers(p8)
    c8.execute("UPDATE executions SET contract_json = '{bad';")
    c8.commit()
    c8.close()
    with SQLiteEventLedger(p8) as l8:
        assert l8.verify_chain().reason == "CONTRACT_JSON_INVALID"


def test_ledger_error_handling_and_closed_guards(tmp_path: Path) -> None:
    """Verify validation/integrity error codes and closed-handle rejections."""
    for bad_timeout in (0, -100, True):
        with pytest.raises(ContractValidationError) as cfg_exc:
            SQLiteEventLedger(":memory:", busy_timeout_ms=bad_timeout)
        assert cfg_exc.value.code == "INVALID_LEDGER_CONFIG"

    db_file = tmp_path / "errors.db"
    ctr = _contract()
    fp = compute_target_fingerprint(ctr.tool_name, ctr.parameters)
    naive = datetime(2026, 12, 25, 12, 0, 0)
    ist = datetime(2026, 12, 25, 17, 30, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))

    with SQLiteEventLedger(db_file, clock=FixedClock(_T0)) as store:
        with pytest.raises(ContractValidationError) as bad_exec:
            store.register_execution("__bad", ctr, _T0)
        assert bad_exec.value.code == "INVALID_EXECUTION_ID"

        for bad_dt in (naive, ist):
            with pytest.raises(ContractValidationError) as dt_exc:
                store.register_execution("exec_1", ctr, bad_dt)
            assert dt_exc.value.code == "NON_UTC_TIMESTAMP"

        store.register_execution("exec_1", ctr, _T0)
        with pytest.raises(LedgerIntegrityError) as dup_exec:
            store.register_execution("exec_1", ctr, _T0)
        assert dup_exec.value.code == "DUPLICATE_EXECUTION_ID"

        with pytest.raises(ContractValidationError) as bad_ev_id:
            store.append_event(_event(event_id="bad/id", execution_id="exec_1", execution_seq=1))
        assert bad_ev_id.value.code == "INVALID_EVENT_ID"

        with pytest.raises(ContractValidationError) as bad_ev_exec:
            store.append_event(_event(event_id="ev_1", execution_id="a..b", execution_seq=1))
        assert bad_ev_exec.value.code == "INVALID_EXECUTION_ID"

        with pytest.raises(ContractValidationError) as bad_meta:
            store.append_event(
                _event(event_id="ev_1", execution_id="exec_1", execution_seq=1, event_type="  ")
            )
        assert bad_meta.value.code == "INVALID_EVENT_METADATA"

        with pytest.raises(ContractValidationError) as bad_seq:
            store.append_event(_event(event_id="ev_1", execution_id="exec_1", execution_seq=0))
        assert bad_seq.value.code == "INVALID_EXECUTION_SEQ"

        with pytest.raises(ContractValidationError) as bad_att:
            store.append_event(
                _event(event_id="ev_1", execution_id="exec_1", execution_seq=1, attempt_number=-1)
            )
        assert bad_att.value.code == "INVALID_ATTEMPT_NUMBER"

        with pytest.raises(LedgerIntegrityError) as unk_exec:
            store.append_event(
                _event(event_id="ev_1", execution_id="exec_missing", execution_seq=1)
            )
        assert unk_exec.value.code == "UNKNOWN_EXECUTION_ID"

        with pytest.raises(LedgerIntegrityError) as gap_exec:
            store.append_event(_event(event_id="ev_1", execution_id="exec_1", execution_seq=2))
        assert gap_exec.value.code == "NON_CONTIGUOUS_EXECUTION_SEQ"

        store.append_event(_event(event_id="ev_1", execution_id="exec_1", execution_seq=1))
        with pytest.raises(LedgerIntegrityError) as dup_ev:
            store.append_event(_event(event_id="ev_1", execution_id="exec_1", execution_seq=2))
        assert dup_ev.value.code == "DUPLICATE_EVENT_ID"
        assert len(store.get_events("exec_1")) == 1

        # Approval errors: unknown execution_id and duplicate approval_id.
        unk_apr = ApprovalRecord(
            approval_id="apr_u",
            execution_id="exec_missing",
            action_type="DISPATCH",
            target_fingerprint=fp,
            approver_id="alice",
            decision="APPROVED",
            granted_at=_T0,
            expires_at=_ts(600),
            reason="ok",
        )
        with pytest.raises(LedgerIntegrityError) as unk_apr_exc:
            store.record_approval(unk_apr)
        assert unk_apr_exc.value.code == "UNKNOWN_EXECUTION_ID"

        apr = ApprovalRecord(
            approval_id="apr_1",
            execution_id="exec_1",
            action_type="DISPATCH",
            target_fingerprint=fp,
            approver_id="alice",
            decision="APPROVED",
            granted_at=_T0,
            expires_at=_ts(600),
            reason="ok",
        )
        store.record_approval(apr)
        with pytest.raises(LedgerIntegrityError) as dup_apr_exc:
            store.record_approval(apr)
        assert dup_apr_exc.value.code == "DUPLICATE_APPROVAL_ID"

    # Closed-handle guards.
    for fn in (
        lambda: store.schema_version,
        lambda: store.journal_mode,
        lambda: store.register_execution("exec_2", ctr, _T0),
        lambda: store.append_event(_event(event_id="ev_x", execution_id="exec_1", execution_seq=2)),
        lambda: store.get_events("exec_1"),
        lambda: store.record_approval(apr),
        lambda: store.get_approvals("exec_1"),
        lambda: store.verify_chain(),
        lambda: store.__enter__(),
    ):
        with pytest.raises(LedgerIntegrityError) as closed_exc:
            fn()
        assert closed_exc.value.code == "LEDGER_CLOSED"


def test_ledger_layering_purity_sql_safety_and_exports() -> None:
    """Verify agentops.ledger imports, zero UPDATE/DELETE SQL in source, and public __all__."""
    expected_exports = {
        "REDACTED_PLACEHOLDER",
        "redact_text",
        "redact_secrets",
        "CURRENT_SCHEMA_VERSION",
        "GENESIS_HASH",
        "ChainVerificationReport",
        "SQLiteEventLedger",
    }
    assert set(ledger.__all__) == expected_exports
    assert set(redaction.__all__) | set(sqlite_store.__all__) == expected_exports

    forbidden = {"pydantic", "random", "urllib", "http", "subprocess", "socket"}
    allowed_stdlib = {
        "__future__",
        "dataclasses",
        "datetime",
        "json",
        "pathlib",
        "re",
        "sqlite3",
        "typing",
    }
    pkg_dir = Path(__file__).resolve().parent.parent / "src" / "agentops" / "ledger"
    for py_file in sorted(pkg_dir.glob("*.py")):
        source = py_file.read_text(encoding="utf-8")
        tree = ast.parse(source)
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
                        "agentops.execution",
                        "agentops.ledger.redaction",
                        "agentops.ledger.sqlite_store",
                    )
                    assert not node.module.startswith("agentops.predicates")
                    assert not node.module.startswith("agentops.verification")
                else:
                    assert node.module in allowed_stdlib
            elif isinstance(node, ast.Name) and node.id in {"eval", "exec", "open", "compile"}:
                raise AssertionError(f"Forbidden builtin {node.id!r} in {py_file}")
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                upper_s = node.value.upper()
                if "BEFORE UPDATE" not in upper_s and "BEFORE DELETE" not in upper_s:
                    for append_only_tbl in (
                        "EXECUTIONS",
                        "LEDGER_EVENTS",
                        "APPROVALS",
                        "SCHEMA_MIGRATIONS",
                    ):
                        assert f"UPDATE {append_only_tbl}" not in upper_s
                        assert f"DELETE FROM {append_only_tbl}" not in upper_s
                    if "UPDATE " in upper_s and " SET " in upper_s:
                        assert "UPDATE IDEMPOTENCY_KEYS " in upper_s
                    assert "DELETE FROM " not in upper_s

    # Direct json.loads check ensures stored contract JSON is valid JSON.
    with SQLiteEventLedger(":memory:", clock=FixedClock(_T0)) as store:
        store.register_execution("exec_1", _contract(), _T0)
        row = store._conn.execute("SELECT contract_json FROM executions;").fetchone()
        assert isinstance(json.loads(str(row[0])), dict)
