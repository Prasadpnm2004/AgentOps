"""SQLite append-only execution event ledger with STRICT tables, WAL, and SHA-256 chain."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal, cast

from agentops.contracts import (
    SAFE_ID_RE,
    SHA256_HEX_RE,
    ApprovalRecord,
    ContractValidationError,
    ExecutionState,
    IdempotencyConflictError,
    LedgerIntegrityError,
    TaskContract,
    canonical_json_dumps,
    compute_sha256_hex,
)
from agentops.execution import Clock, IdempotencyReservation, LedgerEvent
from agentops.ledger.redaction import redact_secrets, redact_text

CURRENT_SCHEMA_VERSION: int = 2
GENESIS_HASH: str = "GENESIS"
_ALLOWED_IDEMPOTENCY_OUTCOMES: frozenset[str] = frozenset(
    {"DISPATCHED", "VERIFIED", "FAILED", "INDETERMINATE"}
)

_V1_DDL_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at TEXT NOT NULL
    ) STRICT;
    """,
    """
    CREATE TABLE executions (
        execution_id TEXT PRIMARY KEY,
        contract_id TEXT NOT NULL,
        contract_version TEXT NOT NULL,
        contract_digest TEXT NOT NULL,
        contract_json TEXT NOT NULL,
        initial_state TEXT NOT NULL,
        created_at TEXT NOT NULL
    ) STRICT;
    """,
    """
    CREATE TRIGGER trg_executions_no_update
    BEFORE UPDATE ON executions
    BEGIN
        SELECT RAISE(ABORT, 'executions is append-only: UPDATE prohibited');
    END;
    """,
    """
    CREATE TRIGGER trg_executions_no_delete
    BEFORE DELETE ON executions
    BEGIN
        SELECT RAISE(ABORT, 'executions is append-only: DELETE prohibited');
    END;
    """,
    """
    CREATE TABLE ledger_events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT NOT NULL UNIQUE,
        execution_id TEXT NOT NULL REFERENCES executions(execution_id),
        execution_seq INTEGER NOT NULL CHECK (execution_seq >= 1),
        event_type TEXT NOT NULL,
        from_state TEXT,
        to_state TEXT,
        attempt_number INTEGER NOT NULL CHECK (attempt_number >= 0),
        actor TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        payload_digest TEXT NOT NULL,
        prev_event_hash TEXT NOT NULL,
        event_hash TEXT NOT NULL,
        occurred_at TEXT NOT NULL,
        UNIQUE (execution_id, execution_seq)
    ) STRICT;
    """,
    """
    CREATE INDEX idx_ledger_events_execution
        ON ledger_events (execution_id, execution_seq);
    """,
    """
    CREATE TRIGGER trg_ledger_events_no_update
    BEFORE UPDATE ON ledger_events
    BEGIN
        SELECT RAISE(ABORT, 'ledger_events is append-only: UPDATE prohibited');
    END;
    """,
    """
    CREATE TRIGGER trg_ledger_events_no_delete
    BEFORE DELETE ON ledger_events
    BEGIN
        SELECT RAISE(ABORT, 'ledger_events is append-only: DELETE prohibited');
    END;
    """,
    """
    CREATE TABLE approvals (
        approval_id TEXT PRIMARY KEY,
        execution_id TEXT NOT NULL REFERENCES executions(execution_id),
        action_type TEXT NOT NULL,
        target_fingerprint TEXT NOT NULL,
        approver_id TEXT NOT NULL,
        decision TEXT NOT NULL CHECK (decision IN ('APPROVED', 'DENIED')),
        reason TEXT NOT NULL,
        granted_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
    ) STRICT;
    """,
    """
    CREATE TRIGGER trg_approvals_no_update
    BEFORE UPDATE ON approvals
    BEGIN
        SELECT RAISE(ABORT, 'approvals is append-only: UPDATE prohibited');
    END;
    """,
    """
    CREATE TRIGGER trg_approvals_no_delete
    BEFORE DELETE ON approvals
    BEGIN
        SELECT RAISE(ABORT, 'approvals is append-only: DELETE prohibited');
    END;
    """,
)

_V2_DDL_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE idempotency_keys (
        idempotency_key TEXT PRIMARY KEY,
        execution_id TEXT NOT NULL REFERENCES executions(execution_id),
        tool_name TEXT NOT NULL,
        request_fingerprint TEXT NOT NULL,
        status TEXT NOT NULL CHECK (
            status IN ('RESERVED', 'DISPATCHED', 'VERIFIED', 'FAILED', 'INDETERMINATE')
        ),
        first_reserved_at TEXT NOT NULL,
        last_updated_at TEXT NOT NULL,
        expires_at TEXT
    ) STRICT;
    """,
)


@dataclass(frozen=True, slots=True)
class ChainVerificationReport:
    """Result of verifying the ledger hash chain and registered contract digests."""

    valid: bool
    checked_events: int
    broken_at_seq: int | None = None
    reason: str | None = None


def _safe_rollback(conn: sqlite3.Connection) -> None:
    """Roll back only when SQLite reports an active transaction."""
    if conn.in_transaction:
        conn.execute("ROLLBACK;")


def _is_valid_safe_id(value: object) -> bool:
    """Validate an identifier against SAFE_ID_RE without dunders or traversal."""
    return (
        isinstance(value, str)
        and not value.startswith("__")
        and ".." not in value
        and SAFE_ID_RE.match(value) is not None
    )


def _format_utc_iso(dt: datetime) -> str:
    """Validate a UTC datetime and serialize it canonically with trailing Z."""
    if not isinstance(dt, datetime) or dt.tzinfo is None or dt.utcoffset() != timedelta(0):
        raise ContractValidationError(
            "Timestamp must be a timezone-aware UTC datetime",
            code="NON_UTC_TIMESTAMP",
        )
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _parse_utc_iso(text: str) -> datetime:
    """Parse an ISO-8601 UTC timestamp stored in SQLite into a UTC datetime."""
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise LedgerIntegrityError(
            f"Stored timestamp is not UTC: {text!r}",
            code="CORRUPT_TIMESTAMP",
        )
    return parsed.astimezone(UTC)


def _compute_event_hash(
    *,
    seq: int,
    prev_event_hash: str,
    event_id: str,
    execution_id: str,
    execution_seq: int,
    event_type: str,
    from_state: str | None,
    to_state: str | None,
    attempt_number: int,
    actor: str,
    payload_digest: str,
    occurred_at: str,
) -> str:
    """Compute the canonical SHA-256 hash linking an event row into the audit chain."""
    return compute_sha256_hex(
        {
            "seq": seq,
            "prev_event_hash": prev_event_hash,
            "event_id": event_id,
            "execution_id": execution_id,
            "execution_seq": execution_seq,
            "event_type": event_type,
            "from_state": from_state,
            "to_state": to_state,
            "attempt_number": attempt_number,
            "actor": actor,
            "payload_digest": payload_digest,
            "occurred_at": occurred_at,
        }
    )


class SQLiteEventLedger:
    """Tamper-evident append-only SQLite ledger for executions, events, and approvals."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        busy_timeout_ms: int = 5000,
        clock: Clock | None = None,
    ) -> None:
        """Open/initialize the SQLite ledger with WAL, STRICT tables, and v1/v2 migrations."""
        if type(busy_timeout_ms) is not int or busy_timeout_ms <= 0:
            raise ContractValidationError(
                f"busy_timeout_ms must be a positive int, got {busy_timeout_ms!r}",
                code="INVALID_LEDGER_CONFIG",
            )

        path_str = str(db_path)
        if path_str != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)

        conn = sqlite3.connect(
            path_str,
            isolation_level=None,
            timeout=busy_timeout_ms / 1000.0,
        )
        conn.row_factory = sqlite3.Row
        self._conn: sqlite3.Connection = conn
        self._closed: bool = False

        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = FULL;")
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute(f"PRAGMA busy_timeout = {busy_timeout_ms};")
            conn.execute("PRAGMA trusted_schema = OFF;")

            conn.execute("BEGIN IMMEDIATE;")
            try:
                version_row = conn.execute("PRAGMA user_version;").fetchone()
                current_version = int(version_row[0]) if version_row is not None else 0
                if current_version > CURRENT_SCHEMA_VERSION:
                    raise LedgerIntegrityError(
                        f"Unsupported SQLite schema version {current_version} "
                        f"(max supported {CURRENT_SCHEMA_VERSION})",
                        code="UNSUPPORTED_SCHEMA_VERSION",
                    )
                if current_version < CURRENT_SCHEMA_VERSION:
                    applied_dt = clock.now() if clock is not None else datetime.now(UTC)
                    applied_iso = _format_utc_iso(applied_dt)
                    if current_version < 1:
                        for stmt in _V1_DDL_STATEMENTS:
                            conn.execute(stmt)
                        conn.execute(
                            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?);",
                            (1, applied_iso),
                        )
                        conn.execute("PRAGMA user_version = 1;")
                    if current_version < 2:
                        for stmt in _V2_DDL_STATEMENTS:
                            conn.execute(stmt)
                        conn.execute(
                            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?);",
                            (2, applied_iso),
                        )
                        conn.execute("PRAGMA user_version = 2;")
                conn.execute("COMMIT;")
            except Exception:
                _safe_rollback(conn)
                raise
        except Exception:
            self.close()
            raise

    def __enter__(self) -> SQLiteEventLedger:
        """Enter context manager after confirming the connection is open."""
        self._require_open()
        return self

    def __exit__(self, *_exc: object) -> None:
        """Close the SQLite connection cleanly on context exit."""
        self.close()

    def close(self) -> None:
        """Idempotently close the underlying SQLite connection (safe for Windows teardown)."""
        if not self._closed:
            try:
                self._conn.close()
            finally:
                self._closed = True

    def _require_open(self) -> sqlite3.Connection:
        if self._closed:
            raise LedgerIntegrityError("SQLiteEventLedger is already closed", code="LEDGER_CLOSED")
        return self._conn

    @property
    def schema_version(self) -> int:
        """Return the current SQLite PRAGMA user_version."""
        conn = self._require_open()
        row = conn.execute("PRAGMA user_version;").fetchone()
        return int(row[0])

    @property
    def journal_mode(self) -> str:
        """Return the active SQLite PRAGMA journal_mode string."""
        conn = self._require_open()
        row = conn.execute("PRAGMA journal_mode;").fetchone()
        return str(row[0]).lower()

    def register_execution(
        self,
        execution_id: str,
        contract: TaskContract,
        created_at: datetime,
    ) -> None:
        """Persist an immutable execution registration with redacted contract JSON."""
        conn = self._require_open()
        if not _is_valid_safe_id(execution_id):
            raise ContractValidationError(
                f"Unsafe or invalid execution_id: {execution_id!r}",
                code="INVALID_EXECUTION_ID",
            )
        created_iso = _format_utc_iso(created_at)
        redacted_contract = redact_secrets(contract.model_dump(mode="json"))
        contract_json = canonical_json_dumps(redacted_contract)
        contract_digest = compute_sha256_hex(redacted_contract)

        conn.execute("BEGIN IMMEDIATE;")
        try:
            conn.execute(
                """
                INSERT INTO executions (
                    execution_id,
                    contract_id,
                    contract_version,
                    contract_digest,
                    contract_json,
                    initial_state,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    execution_id,
                    contract.contract_id,
                    contract.schema_version,
                    contract_digest,
                    contract_json,
                    ExecutionState.PENDING.value,
                    created_iso,
                ),
            )
            conn.execute("COMMIT;")
        except sqlite3.IntegrityError as exc:
            _safe_rollback(conn)
            raise LedgerIntegrityError(
                f"Duplicate execution_id registration: {execution_id!r}",
                code="DUPLICATE_EXECUTION_ID",
            ) from exc
        except sqlite3.Error as exc:
            _safe_rollback(conn)
            raise LedgerIntegrityError(
                f"Failed to register execution {execution_id!r}: {exc}",
                code="EXECUTION_REGISTRATION_FAILED",
            ) from exc

    def append_event(self, event: LedgerEvent) -> int:
        """Append a secret-redacted event into the SHA-256 hash chain atomically."""
        conn = self._require_open()
        if not _is_valid_safe_id(event.event_id):
            raise ContractValidationError(
                f"Unsafe or invalid event_id: {event.event_id!r}",
                code="INVALID_EVENT_ID",
            )
        if not _is_valid_safe_id(event.execution_id):
            raise ContractValidationError(
                f"Unsafe or invalid execution_id: {event.execution_id!r}",
                code="INVALID_EXECUTION_ID",
            )
        if (
            not isinstance(event.event_type, str)
            or not event.event_type.strip()
            or not isinstance(event.actor, str)
            or not event.actor.strip()
        ):
            raise ContractValidationError(
                "event_type and actor must be non-empty strings",
                code="INVALID_EVENT_METADATA",
            )
        if type(event.execution_seq) is not int or event.execution_seq < 1:
            raise ContractValidationError(
                f"execution_seq must be an int >= 1, got {event.execution_seq!r}",
                code="INVALID_EXECUTION_SEQ",
            )
        if type(event.attempt_number) is not int or event.attempt_number < 0:
            raise ContractValidationError(
                f"attempt_number must be an int >= 0, got {event.attempt_number!r}",
                code="INVALID_ATTEMPT_NUMBER",
            )

        occurred_iso = _format_utc_iso(event.occurred_at)
        redacted_payload = redact_secrets(event.payload)
        payload_json = canonical_json_dumps(redacted_payload)
        payload_digest = compute_sha256_hex(redacted_payload)
        from_state_val = event.from_state.value if event.from_state is not None else None
        to_state_val = event.to_state.value if event.to_state is not None else None

        conn.execute("BEGIN IMMEDIATE;")
        try:
            exec_row = conn.execute(
                "SELECT 1 FROM executions WHERE execution_id = ?;",
                (event.execution_id,),
            ).fetchone()
            if exec_row is None:
                raise LedgerIntegrityError(
                    f"Cannot append event for unknown execution_id {event.execution_id!r}",
                    code="UNKNOWN_EXECUTION_ID",
                )

            seq_row = conn.execute(
                "SELECT COALESCE(MAX(execution_seq), 0) AS max_seq "
                "FROM ledger_events WHERE execution_id = ?;",
                (event.execution_id,),
            ).fetchone()
            expected_exec_seq = int(seq_row["max_seq"]) + 1
            if event.execution_seq != expected_exec_seq:
                raise LedgerIntegrityError(
                    f"Non-contiguous execution_seq {event.execution_seq}; "
                    f"expected {expected_exec_seq}",
                    code="NON_CONTIGUOUS_EXECUTION_SEQ",
                )

            last_row = conn.execute(
                "SELECT seq, event_hash FROM ledger_events ORDER BY seq DESC LIMIT 1;"
            ).fetchone()
            if last_row is None:
                next_seq = 1
                prev_hash = GENESIS_HASH
            else:
                next_seq = int(last_row["seq"]) + 1
                prev_hash = str(last_row["event_hash"])

            event_hash = _compute_event_hash(
                seq=next_seq,
                prev_event_hash=prev_hash,
                event_id=event.event_id,
                execution_id=event.execution_id,
                execution_seq=event.execution_seq,
                event_type=event.event_type,
                from_state=from_state_val,
                to_state=to_state_val,
                attempt_number=event.attempt_number,
                actor=event.actor,
                payload_digest=payload_digest,
                occurred_at=occurred_iso,
            )

            conn.execute(
                """
                INSERT INTO ledger_events (
                    seq,
                    event_id,
                    execution_id,
                    execution_seq,
                    event_type,
                    from_state,
                    to_state,
                    attempt_number,
                    actor,
                    payload_json,
                    payload_digest,
                    prev_event_hash,
                    event_hash,
                    occurred_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    next_seq,
                    event.event_id,
                    event.execution_id,
                    event.execution_seq,
                    event.event_type,
                    from_state_val,
                    to_state_val,
                    event.attempt_number,
                    event.actor,
                    payload_json,
                    payload_digest,
                    prev_hash,
                    event_hash,
                    occurred_iso,
                ),
            )
            conn.execute("COMMIT;")
            return next_seq
        except LedgerIntegrityError:
            _safe_rollback(conn)
            raise
        except sqlite3.IntegrityError as exc:
            _safe_rollback(conn)
            raise LedgerIntegrityError(
                f"Duplicate event_id or integrity constraint failed: {event.event_id!r}",
                code="DUPLICATE_EVENT_ID",
            ) from exc
        except sqlite3.Error as exc:
            _safe_rollback(conn)
            raise LedgerIntegrityError(
                f"Failed to append event {event.event_id!r}: {exc}",
                code="EVENT_APPEND_FAILED",
            ) from exc

    def get_events(self, execution_id: str) -> tuple[LedgerEvent, ...]:
        """Return all persisted events for execution_id ordered by execution_seq."""
        conn = self._require_open()
        rows = conn.execute(
            """
            SELECT
                event_id,
                execution_id,
                execution_seq,
                event_type,
                from_state,
                to_state,
                attempt_number,
                actor,
                payload_json,
                occurred_at
            FROM ledger_events
            WHERE execution_id = ?
            ORDER BY execution_seq ASC;
            """,
            (execution_id,),
        ).fetchall()

        events: list[LedgerEvent] = []
        for row in rows:
            from_state = (
                ExecutionState(str(row["from_state"])) if row["from_state"] is not None else None
            )
            to_state = ExecutionState(str(row["to_state"])) if row["to_state"] is not None else None
            events.append(
                LedgerEvent(
                    event_id=str(row["event_id"]),
                    execution_id=str(row["execution_id"]),
                    execution_seq=int(row["execution_seq"]),
                    event_type=str(row["event_type"]),
                    from_state=from_state,
                    to_state=to_state,
                    attempt_number=int(row["attempt_number"]),
                    actor=str(row["actor"]),
                    payload=json.loads(str(row["payload_json"])),
                    occurred_at=_parse_utc_iso(str(row["occurred_at"])),
                )
            )
        return tuple(events)

    def record_approval(self, approval: ApprovalRecord) -> None:
        """Persist an immutable human ApprovalRecord with redacted reason text."""
        conn = self._require_open()
        granted_iso = _format_utc_iso(approval.granted_at)
        expires_iso = _format_utc_iso(approval.expires_at)
        redacted_reason = redact_text(approval.reason)

        conn.execute("BEGIN IMMEDIATE;")
        try:
            exec_row = conn.execute(
                "SELECT 1 FROM executions WHERE execution_id = ?;",
                (approval.execution_id,),
            ).fetchone()
            if exec_row is None:
                raise LedgerIntegrityError(
                    f"Cannot record approval for unknown execution_id {approval.execution_id!r}",
                    code="UNKNOWN_EXECUTION_ID",
                )

            conn.execute(
                """
                INSERT INTO approvals (
                    approval_id,
                    execution_id,
                    action_type,
                    target_fingerprint,
                    approver_id,
                    decision,
                    reason,
                    granted_at,
                    expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    approval.approval_id,
                    approval.execution_id,
                    approval.action_type,
                    approval.target_fingerprint,
                    approval.approver_id,
                    approval.decision,
                    redacted_reason,
                    granted_iso,
                    expires_iso,
                ),
            )
            conn.execute("COMMIT;")
        except LedgerIntegrityError:
            _safe_rollback(conn)
            raise
        except sqlite3.IntegrityError as exc:
            _safe_rollback(conn)
            raise LedgerIntegrityError(
                f"Duplicate approval_id registration: {approval.approval_id!r}",
                code="DUPLICATE_APPROVAL_ID",
            ) from exc
        except sqlite3.Error as exc:
            _safe_rollback(conn)
            raise LedgerIntegrityError(
                f"Failed to record approval {approval.approval_id!r}: {exc}",
                code="APPROVAL_RECORD_FAILED",
            ) from exc

    def get_approvals(self, execution_id: str) -> tuple[ApprovalRecord, ...]:
        """Return persisted approvals for execution_id ordered by granted_at, approval_id."""
        conn = self._require_open()
        rows = conn.execute(
            """
            SELECT
                approval_id,
                execution_id,
                action_type,
                target_fingerprint,
                approver_id,
                decision,
                reason,
                granted_at,
                expires_at
            FROM approvals
            WHERE execution_id = ?
            ORDER BY granted_at ASC, approval_id ASC;
            """,
            (execution_id,),
        ).fetchall()

        approvals: list[ApprovalRecord] = []
        for row in rows:
            decision_val = cast(Literal["APPROVED", "DENIED"], str(row["decision"]))
            approvals.append(
                ApprovalRecord(
                    approval_id=str(row["approval_id"]),
                    execution_id=str(row["execution_id"]),
                    action_type=str(row["action_type"]),
                    target_fingerprint=str(row["target_fingerprint"]),
                    approver_id=str(row["approver_id"]),
                    decision=decision_val,
                    granted_at=_parse_utc_iso(str(row["granted_at"])),
                    expires_at=_parse_utc_iso(str(row["expires_at"])),
                    reason=str(row["reason"]),
                )
            )
        return tuple(approvals)

    def verify_chain(self) -> ChainVerificationReport:
        """Recompute and verify all contract digests, payload digests, and SHA-256 event links."""
        conn = self._require_open()

        exec_rows = conn.execute(
            "SELECT execution_id, contract_digest, contract_json "
            "FROM executions ORDER BY execution_id ASC;"
        ).fetchall()
        for erow in exec_rows:
            try:
                parsed_contract = json.loads(str(erow["contract_json"]))
                recomputed_digest = compute_sha256_hex(parsed_contract)
            except Exception:
                return ChainVerificationReport(
                    valid=False,
                    checked_events=0,
                    broken_at_seq=None,
                    reason="CONTRACT_JSON_INVALID",
                )
            if recomputed_digest != str(erow["contract_digest"]):
                return ChainVerificationReport(
                    valid=False,
                    checked_events=0,
                    broken_at_seq=None,
                    reason="CONTRACT_DIGEST_MISMATCH",
                )

        rows = conn.execute(
            """
            SELECT
                seq,
                event_id,
                execution_id,
                execution_seq,
                event_type,
                from_state,
                to_state,
                attempt_number,
                actor,
                payload_json,
                payload_digest,
                prev_event_hash,
                event_hash,
                occurred_at
            FROM ledger_events
            ORDER BY seq ASC;
            """
        ).fetchall()

        checked = 0
        expected_seq = 1
        expected_prev_hash = GENESIS_HASH
        exec_seq_map: dict[str, int] = {}

        for row in rows:
            seq = int(row["seq"])
            if seq != expected_seq:
                return ChainVerificationReport(
                    valid=False,
                    checked_events=checked,
                    broken_at_seq=seq,
                    reason="SEQ_GAP_OR_TAMPERED",
                )
            if str(row["prev_event_hash"]) != expected_prev_hash:
                return ChainVerificationReport(
                    valid=False,
                    checked_events=checked,
                    broken_at_seq=seq,
                    reason="PREV_HASH_MISMATCH",
                )

            exec_id = str(row["execution_id"])
            exec_seq = int(row["execution_seq"])
            expected_exec_seq = exec_seq_map.get(exec_id, 0) + 1
            if exec_seq != expected_exec_seq:
                return ChainVerificationReport(
                    valid=False,
                    checked_events=checked,
                    broken_at_seq=seq,
                    reason="EXECUTION_SEQ_GAP",
                )
            exec_seq_map[exec_id] = expected_exec_seq

            try:
                parsed_payload = json.loads(str(row["payload_json"]))
                recomputed_payload_digest = compute_sha256_hex(parsed_payload)
            except Exception:
                return ChainVerificationReport(
                    valid=False,
                    checked_events=checked,
                    broken_at_seq=seq,
                    reason="PAYLOAD_JSON_INVALID",
                )
            if recomputed_payload_digest != str(row["payload_digest"]):
                return ChainVerificationReport(
                    valid=False,
                    checked_events=checked,
                    broken_at_seq=seq,
                    reason="PAYLOAD_DIGEST_MISMATCH",
                )

            from_state = str(row["from_state"]) if row["from_state"] is not None else None
            to_state = str(row["to_state"]) if row["to_state"] is not None else None
            expected_hash = _compute_event_hash(
                seq=seq,
                prev_event_hash=expected_prev_hash,
                event_id=str(row["event_id"]),
                execution_id=exec_id,
                execution_seq=exec_seq,
                event_type=str(row["event_type"]),
                from_state=from_state,
                to_state=to_state,
                attempt_number=int(row["attempt_number"]),
                actor=str(row["actor"]),
                payload_digest=recomputed_payload_digest,
                occurred_at=str(row["occurred_at"]),
            )
            if expected_hash != str(row["event_hash"]):
                return ChainVerificationReport(
                    valid=False,
                    checked_events=checked,
                    broken_at_seq=seq,
                    reason="EVENT_HASH_MISMATCH",
                )

            checked += 1
            expected_seq += 1
            expected_prev_hash = str(row["event_hash"])

        return ChainVerificationReport(valid=True, checked_events=checked)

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
        """Atomically reserve an idempotency key or return an existing matching reservation."""
        conn = self._require_open()
        if not _is_valid_safe_id(idempotency_key):
            raise ContractValidationError(
                f"Unsafe or invalid idempotency_key: {idempotency_key!r}",
                code="INVALID_IDEMPOTENCY_KEY",
            )
        if not _is_valid_safe_id(execution_id):
            raise ContractValidationError(
                f"Unsafe or invalid execution_id: {execution_id!r}",
                code="INVALID_EXECUTION_ID",
            )
        if not _is_valid_safe_id(tool_name):
            raise ContractValidationError(
                f"Unsafe or invalid tool_name: {tool_name!r}",
                code="INVALID_TOOL_NAME",
            )
        if (
            not isinstance(request_fingerprint, str)
            or SHA256_HEX_RE.match(request_fingerprint) is None
        ):
            raise ContractValidationError(
                f"Invalid SHA-256 request_fingerprint: {request_fingerprint!r}",
                code="INVALID_REQUEST_FINGERPRINT",
            )
        now_iso = _format_utc_iso(now)
        expires_iso: str | None = None
        if expires_at is not None:
            expires_iso = _format_utc_iso(expires_at)
            if expires_at <= now:
                raise ContractValidationError(
                    "expires_at must be strictly after now",
                    code="INVALID_IDEMPOTENCY_EXPIRY",
                )

        try:
            conn.execute("BEGIN IMMEDIATE;")
            exec_row = conn.execute(
                "SELECT 1 FROM executions WHERE execution_id = ?;",
                (execution_id,),
            ).fetchone()
            if exec_row is None:
                raise LedgerIntegrityError(
                    f"Cannot reserve idempotency key for unknown execution_id {execution_id!r}",
                    code="UNKNOWN_EXECUTION_ID",
                )

            existing_row = conn.execute(
                """
                SELECT execution_id, request_fingerprint, status
                FROM idempotency_keys
                WHERE idempotency_key = ?;
                """,
                (idempotency_key,),
            ).fetchone()
            if existing_row is not None:
                if str(existing_row["request_fingerprint"]) != request_fingerprint:
                    raise IdempotencyConflictError(
                        f"Idempotency key {idempotency_key!r} is already bound to a different "
                        "request_fingerprint",
                        code="IDEMPOTENCY_FINGERPRINT_MISMATCH",
                    )
                conn.execute("COMMIT;")
                return IdempotencyReservation(
                    outcome="EXISTING",
                    status=str(existing_row["status"]),
                    request_fingerprint=request_fingerprint,
                    execution_id=str(existing_row["execution_id"]),
                )

            conn.execute(
                """
                INSERT INTO idempotency_keys (
                    idempotency_key,
                    execution_id,
                    tool_name,
                    request_fingerprint,
                    status,
                    first_reserved_at,
                    last_updated_at,
                    expires_at
                ) VALUES (?, ?, ?, ?, 'RESERVED', ?, ?, ?);
                """,
                (
                    idempotency_key,
                    execution_id,
                    tool_name,
                    request_fingerprint,
                    now_iso,
                    now_iso,
                    expires_iso,
                ),
            )
            conn.execute("COMMIT;")
            return IdempotencyReservation(
                outcome="RESERVED",
                status="RESERVED",
                request_fingerprint=request_fingerprint,
                execution_id=execution_id,
            )
        except (IdempotencyConflictError, LedgerIntegrityError):
            _safe_rollback(conn)
            raise
        except sqlite3.Error as exc:
            _safe_rollback(conn)
            raise LedgerIntegrityError(
                f"Failed to reserve idempotency key {idempotency_key!r}: {exc}",
                code="IDEMPOTENCY_RESERVATION_FAILED",
            ) from exc

    def update_idempotency_outcome(
        self,
        *,
        idempotency_key: str,
        status: Literal["DISPATCHED", "VERIFIED", "FAILED", "INDETERMINATE"],
        updated_at: datetime,
    ) -> None:
        """Update the operational status of a reserved idempotency key monotonically."""
        conn = self._require_open()
        if not _is_valid_safe_id(idempotency_key):
            raise ContractValidationError(
                f"Unsafe or invalid idempotency_key: {idempotency_key!r}",
                code="INVALID_IDEMPOTENCY_KEY",
            )
        if not isinstance(status, str) or status not in _ALLOWED_IDEMPOTENCY_OUTCOMES:
            raise ContractValidationError(
                f"Invalid idempotency outcome status: {status!r}",
                code="INVALID_IDEMPOTENCY_STATUS",
            )
        updated_iso = _format_utc_iso(updated_at)

        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                "SELECT status, last_updated_at FROM idempotency_keys WHERE idempotency_key = ?;",
                (idempotency_key,),
            ).fetchone()
            if row is None:
                raise LedgerIntegrityError(
                    f"Unknown idempotency_key: {idempotency_key!r}",
                    code="UNKNOWN_IDEMPOTENCY_KEY",
                )

            last_updated = _parse_utc_iso(str(row["last_updated_at"]))
            if updated_at < last_updated:
                raise LedgerIntegrityError(
                    f"Backward clock on idempotency_key {idempotency_key!r}: "
                    f"{updated_iso} < {row['last_updated_at']}",
                    code="BACKWARD_CLOCK",
                )

            current_status = str(row["status"])
            if current_status == "VERIFIED" and status != "VERIFIED":
                raise LedgerIntegrityError(
                    f"Cannot transition verified idempotency_key {idempotency_key!r} to {status!r}",
                    code="INVALID_IDEMPOTENCY_TRANSITION",
                )

            conn.execute(
                "UPDATE idempotency_keys SET status = ?, last_updated_at = ? "
                "WHERE idempotency_key = ?;",
                (status, updated_iso, idempotency_key),
            )
            conn.execute("COMMIT;")
        except LedgerIntegrityError:
            _safe_rollback(conn)
            raise
        except sqlite3.Error as exc:
            _safe_rollback(conn)
            raise LedgerIntegrityError(
                f"Failed to update idempotency key {idempotency_key!r}: {exc}",
                code="IDEMPOTENCY_UPDATE_FAILED",
            ) from exc


__all__ = [
    "CURRENT_SCHEMA_VERSION",
    "GENESIS_HASH",
    "ChainVerificationReport",
    "SQLiteEventLedger",
]
