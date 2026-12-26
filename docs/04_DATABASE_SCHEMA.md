# 04 — Database Schema Documentation (Target Design — M5)

**Status:** Target Design — **Not Yet Implemented** (Scheduled for M5) · **Last Updated:** 2026-12-24

## 1. Storage Engine

- **Engine:** Python standard-library `sqlite3` (zero extra dependencies).
- **Local Verified SQLite Versions:** Python 3.13.1 bundles SQLite `3.45.3`; Python 3.14.0 bundles SQLite `3.50.4`. Both support `STRICT` tables (added in SQLite 3.37) and JSON1 built-ins.
- **Database Pragmas (set on every connection):**
  ```sql
  PRAGMA journal_mode = WAL;
  PRAGMA synchronous = FULL;      -- Prefer durability over raw write speed for audit ledger
  PRAGMA foreign_keys = ON;
  PRAGMA busy_timeout = 5000;     -- Avoid immediate lock errors on Windows concurrency
  PRAGMA trusted_schema = OFF;    -- Defense in depth
  ```
- **Transaction Control:** Open with `isolation_level=None` (explicit `BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK`) so concurrent writers fail fast or wait predictably inside `busy_timeout`, avoiding Python's legacy implicit-transaction surprises. *(Verify Python 3.12+ `autocommit=False` option vs. `isolation_level=None` in M5.)*
- **Schema Versioning:** `PRAGMA user_version` (starting at `1`) paired with forward-only versioned migrations table `schema_migrations`.

## 2. Core Tables (Target DDL Sketch)

### `executions` (Execution metadata header — minimal mutable status pointer or append-only?)
Actually, to keep the audit trail cleanest, store **immutable execution registration** in `executions` and derive/log every state change in `ledger_events` (with an optional materialized `execution_snapshots` cache table only if profiling in M11 proves replay slow!).

```sql
CREATE TABLE executions (
    execution_id          TEXT PRIMARY KEY,
    contract_id           TEXT NOT NULL,
    contract_version      TEXT NOT NULL,
    contract_digest       TEXT NOT NULL,      -- SHA-256 of canonical TaskContract JSON
    contract_json         TEXT NOT NULL,      -- Redacted/bounded canonical JSON
    initial_state         TEXT NOT NULL,
    created_at            TEXT NOT NULL       -- ISO-8601 UTC string
) STRICT;
```

### `ledger_events` (Strictly Append-Only Audit Ledger)

```sql
CREATE TABLE ledger_events (
    seq                   INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id              TEXT NOT NULL UNIQUE,
    execution_id          TEXT NOT NULL REFERENCES executions(execution_id),
    execution_seq         INTEGER NOT NULL,   -- Monotonic 1, 2, 3... per execution_id
    event_type            TEXT NOT NULL,      -- e.g. STATE_TRANSITION, TOOL_DISPATCH, EVIDENCE_RECORDED,
                                              --      VERIFICATION_COMPLETED, RECOVERY_DECIDED, APPROVAL_RECORDED
    from_state            TEXT,
    to_state              TEXT,
    attempt_number        INTEGER NOT NULL CHECK (attempt_number >= 0),
    actor                 TEXT NOT NULL,      -- e.g. engine, policy, verifier, human:<id>
    payload_json          TEXT NOT NULL,      -- Canonical JSON (secrets redacted before write)
    payload_digest        TEXT NOT NULL,      -- SHA-256 of payload_json
    prev_event_hash       TEXT NOT NULL,      -- 'GENESIS' for seq=1, else previous row's event_hash
    event_hash            TEXT NOT NULL,      -- SHA-256(seq|prev_event_hash|event_id|execution_id|event_type|payload_digest|occurred_at)
    occurred_at           TEXT NOT NULL,      -- ISO-8601 UTC string
    UNIQUE (execution_id, execution_seq)
) STRICT;

CREATE INDEX idx_ledger_events_execution
    ON ledger_events (execution_id, execution_seq);

CREATE TRIGGER trg_ledger_events_no_update
BEFORE UPDATE ON ledger_events
BEGIN
    SELECT RAISE(ABORT, 'ledger_events is append-only: UPDATE prohibited');
END;

CREATE TRIGGER trg_ledger_events_no_delete
BEFORE DELETE ON ledger_events
BEGIN
    SELECT RAISE(ABORT, 'ledger_events is append-only: DELETE prohibited');
END;
```

*(Note: Also attach `no_update` / `no_delete` triggers to `executions` so registered contracts cannot be silently altered!)*

### `idempotency_keys` (Operational Deduplication Registry — Atomic Reservation)

Separating this from `ledger_events` keeps `ledger_events` purely append-only while allowing atomic `INSERT ... ON CONFLICT` reservations!

```sql
CREATE TABLE idempotency_keys (
    idempotency_key       TEXT PRIMARY KEY,
    execution_id          TEXT NOT NULL REFERENCES executions(execution_id),
    tool_name             TEXT NOT NULL,
    request_fingerprint   TEXT NOT NULL,      -- SHA-256 of canonical (tool_name, parameters)
    status                TEXT NOT NULL CHECK (status IN ('RESERVED','DISPATCHED','VERIFIED','FAILED','INDETERMINATE')),
    first_reserved_at     TEXT NOT NULL,
    last_updated_at       TEXT NOT NULL,
    expires_at            TEXT                -- Optional TTL (ISO-8601 UTC)
) STRICT;
```

**Collision Semantics (INV-05):**
- Same `idempotency_key` + **same** `request_fingerprint` → duplicate request! Return existing reservation status; do NOT blindly re-dispatch.
- Same `idempotency_key` + **different** `request_fingerprint` → raise `IdempotencyConflictError` and log a security/conflict event in `ledger_events`.
- Concurrent race between two threads/connections → `PRIMARY KEY` constraint + `BEGIN IMMEDIATE` ensures **at most one** caller wins `RESERVED`.

### `approvals` (Append-Only Authorization Records)

```sql
CREATE TABLE approvals (
    approval_id           TEXT PRIMARY KEY,
    execution_id          TEXT NOT NULL REFERENCES executions(execution_id),
    action_type           TEXT NOT NULL,
    target_fingerprint    TEXT NOT NULL,
    approver_id           TEXT NOT NULL,
    decision              TEXT NOT NULL CHECK (decision IN ('APPROVED','DENIED')),
    reason                TEXT NOT NULL,
    granted_at            TEXT NOT NULL,
    expires_at            TEXT NOT NULL
) STRICT;
```
*(Attach `no_update` / `no_delete` triggers; superseding an approval appends a new row and logs an event.)*

## 3. Security & Honesty Caveats on SQLite Immutability

- **Triggers + hash chaining provide tamper-*evidence*, NOT absolute tamper-*prevention*.** Anyone with OS write permission to the `.db` file can drop triggers, rewrite rows, and recompute the hash chain unless an external trust root/anchor stores periodic tip hashes. This limitation is recorded honestly in [10_THREAT_MODEL.md](10_THREAT_MODEL.md).
- **No native SQLite `DATETIME` in `STRICT` tables:** Store timestamps as UTC ISO-8601 `TEXT` with `Z` or `+00:00` suffix, normalized and validated by the Python layer.

## 4. Windows-Specific Operational Caveats

- Always close connections cleanly (context managers + explicit `.close()`), especially in `pytest` `tmp_path` fixtures — open `.db`, `-wal`, or `-shm` handles trigger `PermissionError` on Windows file deletion.
- Never place a WAL-mode SQLite DB on a network share, OneDrive, or Dropbox folder (risk of corruption and locking errors).
- Keep transactions short to prevent `-wal` file bloat and Windows Defender lock contention.
- Tests must exercise real file-backed temp DBs (not only `:memory:`) so WAL and concurrent multi-connection locking are verified on Windows.
