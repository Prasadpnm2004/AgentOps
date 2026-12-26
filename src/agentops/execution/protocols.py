"""Core runtime protocols, request/query types, and allowlisted tool registry."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Any, Literal, Protocol

from agentops.contracts import (
    SAFE_ID_RE,
    ContractValidationError,
    EvidenceRecord,
    EvidenceSourceType,
    ExecutionState,
    TaskContract,
    ToolObservation,
    UnauthorizedActionError,
)


def _is_valid_tool_name(name: object) -> bool:
    """Validate an allowlisted tool identifier against SAFE_ID_RE without dunders/traversal."""
    return (
        isinstance(name, str)
        and not name.startswith("__")
        and ".." not in name
        and SAFE_ID_RE.match(name) is not None
    )


class Clock(Protocol):
    """Injectable clock interface returning timezone-aware UTC datetimes."""

    def now(self) -> datetime:
        """Return the current timezone-aware UTC datetime (utcoffset == timedelta(0))."""
        ...


@dataclass(frozen=True, slots=True)
class ToolInvocationRequest:
    """Immutable invocation payload passed to a ToolAdapter."""

    execution_id: str
    attempt_id: str
    tool_name: str
    idempotency_key: str | None
    parameters: Mapping[str, Any]


class ToolAdapter(Protocol):
    """External side-effecting or read-only tool capability interface."""

    @property
    def tool_name(self) -> str:
        """Stable allowlisted identifier of the tool implemented by this adapter."""
        ...

    def execute(self, request: ToolInvocationRequest) -> ToolObservation:
        """Execute the tool request and return a non-proof ToolObservation claim."""
        ...


class ToolAdapterRegistry:
    """Immutable allowlisted registry mapping tool names to ToolAdapter implementations."""

    def __init__(self, adapters: Sequence[ToolAdapter] = ()) -> None:
        """Validate and register unique allowlisted tool adapters."""
        mapping: dict[str, ToolAdapter] = {}
        for adapter in adapters:
            name = adapter.tool_name
            if not _is_valid_tool_name(name):
                raise ContractValidationError(
                    f"Unsafe or invalid tool_name registration: {name!r}",
                    code="INVALID_TOOL_REGISTRATION",
                )
            if name in mapping:
                raise ContractValidationError(
                    f"Duplicate tool_name registration: {name!r}",
                    code="INVALID_TOOL_REGISTRATION",
                )
            mapping[name] = adapter
        self._adapters: Mapping[str, ToolAdapter] = MappingProxyType(mapping)

    @property
    def allowed_tool_names(self) -> frozenset[str]:
        """Return the immutable set of allowlisted tool names."""
        return frozenset(self._adapters.keys())

    def get(self, tool_name: str) -> ToolAdapter:
        """Look up an allowlisted tool adapter or fail closed with UnauthorizedActionError."""
        adapter = self._adapters.get(tool_name)
        if adapter is None:
            raise UnauthorizedActionError(
                f"Tool {tool_name!r} is not registered in ToolAdapterRegistry",
                code="TOOL_NOT_ALLOWLISTED",
            )
        return adapter

    def __contains__(self, tool_name: str) -> bool:
        """Return True if tool_name is registered."""
        return tool_name in self._adapters


@dataclass(frozen=True, slots=True)
class EvidenceQuery:
    """Query parameters passed to an EvidenceProvider for independent verification."""

    execution_id: str
    entity_id: str
    source_ids: tuple[str, ...]
    requested_at: datetime
    attempt_started_at: datetime | None = None


class EvidenceProvider(Protocol):
    """Independent evidence collection interface (never self-report)."""

    @property
    def source_id(self) -> str:
        """Stable identifier of the evidence source."""
        ...

    @property
    def source_type(self) -> EvidenceSourceType:
        """Trust classification of this evidence source."""
        ...

    def collect(self, query: EvidenceQuery) -> tuple[EvidenceRecord, ...]:
        """Observe independent system-of-record state and return typed EvidenceRecords."""
        ...


@dataclass(frozen=True, slots=True)
class LedgerEvent:
    """Append-only event record stored in a LedgerStore."""

    event_id: str
    execution_id: str
    execution_seq: int
    event_type: str
    from_state: ExecutionState | None
    to_state: ExecutionState | None
    attempt_number: int
    actor: str
    payload: dict[str, Any]
    occurred_at: datetime


@dataclass(frozen=True, slots=True)
class IdempotencyReservation:
    """Result of an atomic idempotency key reservation attempt."""

    outcome: Literal["RESERVED", "EXISTING"]
    status: str
    request_fingerprint: str
    execution_id: str


class LedgerStore(Protocol):
    """Persistence protocol for append-only execution events and idempotency keys."""

    def register_execution(
        self,
        execution_id: str,
        contract: TaskContract,
        created_at: datetime,
    ) -> None:
        """Persist the initial execution and contract metadata."""
        ...

    def append_event(self, event: LedgerEvent) -> int:
        """Append an event atomically and return its monotonic sequence number."""
        ...

    def get_events(self, execution_id: str) -> tuple[LedgerEvent, ...]:
        """Return all events for execution_id in ascending execution_seq order."""
        ...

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
        ...

    def update_idempotency_outcome(
        self,
        *,
        idempotency_key: str,
        status: Literal["DISPATCHED", "VERIFIED", "FAILED", "INDETERMINATE"],
        updated_at: datetime,
    ) -> None:
        """Update the operational status of a reserved idempotency key."""
        ...


__all__ = [
    "Clock",
    "EvidenceProvider",
    "EvidenceQuery",
    "IdempotencyReservation",
    "LedgerEvent",
    "LedgerStore",
    "ToolAdapter",
    "ToolAdapterRegistry",
    "ToolInvocationRequest",
]
