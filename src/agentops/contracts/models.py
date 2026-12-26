"""Core domain contract, evidence, approval, observation, and verdict models.

Note on immutability: all models use ``ConfigDict(frozen=True, extra="forbid", strict=True)``
so model attributes cannot be reassigned after creation. Mapping fields such as
``TaskContract.parameters``, ``EvidenceRecord.payload``, and ``ToolObservation.raw_summary``
remain standard ``dict`` instances for JSON/Pydantic interoperability and are therefore
technically mutable in-place by Python callers; callers must treat them as read-only.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping
from datetime import datetime, timedelta
from typing import Annotated, Any, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from agentops.contracts.enums import (
    HIGH_RISK_LEVELS,
    ConditionKind,
    EvidenceSourceType,
    ExecutionState,
    IdempotencyStrategy,
    RecoveryActionType,
    RiskLevel,
    SideEffectClass,
    TriBool,
    VerificationVerdict,
)
from agentops.contracts.errors import ContractValidationError, PredicateLimitError
from agentops.contracts.predicates import (
    MAX_CONTRACT_BYTES,
    MAX_PREDICATE_DEPTH,
    PredicateExpr,
    _check_raw_json_depth,
    _reject_duplicate_keys,
    _reject_json_constant,
    _validate_positive_bound,
)

MAX_PAYLOAD_DEPTH: int = 10
MAX_PAYLOAD_BYTES: int = MAX_CONTRACT_BYTES
SHA256_HEX_RE: re.Pattern[str] = re.compile(r"\A[0-9a-f]{64}\Z")
SAFE_ID_RE: re.Pattern[str] = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}\Z")
MAX_ATTEMPTS_CAP: int = 10
MAX_REVERIFY_ATTEMPTS_CAP: int = 20
MAX_ELAPSED_SECONDS_CAP: float = 86400.0

_STRICT_MODEL_CONFIG = ConfigDict(frozen=True, extra="forbid", strict=True)


def canonical_json_dumps(value: object) -> str:
    """Serialize a JSON-compatible object deterministically with sorted keys and ASCII output."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
        ensure_ascii=True,
    )


def compute_sha256_hex(value: object) -> str:
    """Compute the lowercase SHA-256 hex digest of canonical JSON for ``value``."""
    return hashlib.sha256(canonical_json_dumps(value).encode("utf-8")).hexdigest()


def compute_target_fingerprint(tool_name: str, parameters: Mapping[str, object]) -> str:
    """Compute the canonical SHA-256 target fingerprint for a tool invocation."""
    normalized_params = parameters if isinstance(parameters, dict) else dict(parameters)
    return compute_sha256_hex({"tool_name": tool_name, "parameters": normalized_params})


def _require_utc_datetime(dt: datetime) -> datetime:
    """Enforce timezone-aware UTC datetimes (utcoffset == 0)."""
    if dt.tzinfo is None or dt.utcoffset() != timedelta(0):
        raise ValueError("Datetime must be timezone-aware UTC (offset +00:00)")
    return dt


def _reject_bool_numeric(value: object) -> object:
    """Reject bool values before float validation (bool subclasses int in Python)."""
    if isinstance(value, bool):
        raise ValueError("Numeric float field cannot accept bool")
    return value


def _validate_finite_float(value: float) -> float:
    """Reject NaN and Infinity float values."""
    if not math.isfinite(value):
        raise ValueError("Float value must be finite (NaN and Infinity are disallowed)")
    return value


def _validate_safe_id(value: str, label: str = "identifier") -> str:
    """Validate an allowlisted identifier without path traversal or leading dunder."""
    if value.startswith("__") or ".." in value or SAFE_ID_RE.match(value) is None:
        raise ValueError(f"Unsafe {label}: {value!r}")
    return value


def _validate_sha256_hex(value: str, label: str = "sha256_hex") -> str:
    """Validate lowercase 64-character SHA-256 hex digest strings."""
    if SHA256_HEX_RE.match(value) is None:
        raise ValueError(f"Invalid {label}: expected 64 lowercase hex characters")
    return value


def _validate_json_value(
    value: object,
    depth: int,
    max_depth: int,
    stack: list[tuple[object, int]],
) -> None:
    """Validate a scalar JSON value or queue nested JSON dict/list containers iteratively."""
    if value is None or type(value) is bool or type(value) is int or type(value) is str:
        return
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("Non-finite float is disallowed in JSON payload")
        return
    if type(value) is dict or type(value) is list:
        if depth + 1 > max_depth:
            raise ValueError(f"JSON payload nesting depth exceeds maximum ({max_depth})")
        stack.append((value, depth + 1))
        return
    raise ValueError(f"Unsupported non-JSON value type in payload: {type(value).__name__}")


def _validate_json_mapping(
    mapping: dict[str, Any],
    *,
    max_depth: int = MAX_PAYLOAD_DEPTH,
    max_bytes: int = MAX_PAYLOAD_BYTES,
) -> dict[str, Any]:
    """Iteratively validate strict JSON types, bounded depth, and canonical byte size."""
    stack: list[tuple[object, int]] = [(mapping, 1)]
    while stack:
        container, depth = stack.pop()
        if type(container) is dict:
            for key, val in container.items():
                if type(key) is not str:
                    raise ValueError(
                        f"JSON payload dict keys must be exact str, got {type(key).__name__}"
                    )
                _validate_json_value(val, depth, max_depth, stack)
        elif type(container) is list:
            for item in container:
                _validate_json_value(item, depth, max_depth, stack)

    try:
        encoded = canonical_json_dumps(mapping).encode("utf-8")
    except ValueError as exc:
        raise ValueError(f"Payload cannot be canonically JSON-encoded: {exc}") from exc

    if len(encoded) > max_bytes:
        raise ValueError(
            f"Canonical payload JSON size {len(encoded)} bytes exceeds maximum {max_bytes}"
        )
    return mapping


SafeId = Annotated[str, AfterValidator(_validate_safe_id)]
Sha256Hex = Annotated[str, AfterValidator(_validate_sha256_hex)]
UtcDatetime = Annotated[datetime, AfterValidator(_require_utc_datetime)]
FiniteFloat = Annotated[
    float,
    BeforeValidator(_reject_bool_numeric),
    AfterValidator(_validate_finite_float),
]
JsonPayload = Annotated[dict[str, Any], AfterValidator(_validate_json_mapping)]


class ConditionSpec(BaseModel):
    """Named precondition, postcondition, or compensation verification requirement."""

    model_config = _STRICT_MODEL_CONFIG

    condition_id: SafeId
    kind: ConditionKind
    description: str = Field(min_length=1, max_length=1024)
    predicate: PredicateExpr
    max_evidence_age_seconds: FiniteFloat = Field(default=60.0, ge=0.0)
    allow_pre_existing_evidence: bool = False


class TaskContract(BaseModel):
    """Validated, immutable specification governing a guarded tool execution."""

    model_config = _STRICT_MODEL_CONFIG

    schema_version: Literal["1.0"] = "1.0"
    contract_id: SafeId
    task_name: str = Field(min_length=1, max_length=256)
    tool_name: SafeId
    side_effect_class: SideEffectClass
    risk_level: RiskLevel
    idempotency_strategy: IdempotencyStrategy
    requires_human_approval: bool = False
    allowed_evidence_sources: tuple[SafeId, ...] = ()
    preconditions: tuple[ConditionSpec, ...] = ()
    required_postconditions: tuple[ConditionSpec, ...] = ()
    compensation_tool_name: SafeId | None = None
    compensation_postconditions: tuple[ConditionSpec, ...] = ()
    max_attempts: int = Field(default=1, ge=1, le=MAX_ATTEMPTS_CAP)
    max_reverify_attempts: int = Field(default=3, ge=0, le=MAX_REVERIFY_ATTEMPTS_CAP)
    max_elapsed_seconds: FiniteFloat = Field(default=300.0, gt=0.0, le=MAX_ELAPSED_SECONDS_CAP)
    parameters: JsonPayload = Field(default_factory=dict)

    @field_validator("allowed_evidence_sources")
    @classmethod
    def _reject_duplicate_sources(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if len(set(value)) != len(value):
            raise ValueError("allowed_evidence_sources must not contain duplicates")
        return value

    @model_validator(mode="after")
    def _validate_contract_invariants(self) -> TaskContract:
        if self.side_effect_class == SideEffectClass.READ_ONLY:
            if self.idempotency_strategy != IdempotencyStrategy.NOT_APPLICABLE:
                raise ValueError("READ_ONLY contracts must use idempotency_strategy=NOT_APPLICABLE")
        else:
            if self.idempotency_strategy == IdempotencyStrategy.NOT_APPLICABLE:
                raise ValueError(
                    "Non-READ_ONLY contracts cannot use idempotency_strategy=NOT_APPLICABLE"
                )
            if not self.allowed_evidence_sources:
                raise ValueError(
                    "Non-READ_ONLY contracts require non-empty allowed_evidence_sources"
                )
            if not self.required_postconditions:
                raise ValueError(
                    "Non-READ_ONLY contracts require at least one required_postcondition"
                )

        needs_approval = self.risk_level in HIGH_RISK_LEVELS or (
            self.side_effect_class != SideEffectClass.READ_ONLY
            and self.idempotency_strategy == IdempotencyStrategy.NONE_REQUIRES_APPROVAL
        )
        if needs_approval and not self.requires_human_approval:
            raise ValueError(
                "requires_human_approval must be True for HIGH/CRITICAL risk or "
                "NON-READ_ONLY NONE_REQUIRES_APPROVAL contracts"
            )

        if self.idempotency_strategy == IdempotencyStrategy.COMPENSATABLE:
            if self.compensation_tool_name is None or not self.compensation_postconditions:
                raise ValueError(
                    "COMPENSATABLE contracts require compensation_tool_name and "
                    "non-empty compensation_postconditions"
                )
        elif self.compensation_tool_name is not None or self.compensation_postconditions:
            raise ValueError(
                "compensation_tool_name and compensation_postconditions are only permitted "
                "when idempotency_strategy is COMPENSATABLE"
            )

        for specs, expected_kind, field_name in (
            (self.preconditions, ConditionKind.PRECONDITION, "preconditions"),
            (
                self.required_postconditions,
                ConditionKind.POSTCONDITION,
                "required_postconditions",
            ),
            (
                self.compensation_postconditions,
                ConditionKind.COMPENSATION_POSTCONDITION,
                "compensation_postconditions",
            ),
        ):
            seen_ids: set[str] = set()
            for spec in specs:
                if spec.kind != expected_kind:
                    raise ValueError(
                        f"{field_name} entries must have kind {expected_kind}, got {spec.kind}"
                    )
                if spec.condition_id in seen_ids:
                    raise ValueError(
                        f"Duplicate condition_id {spec.condition_id!r} in {field_name}"
                    )
                seen_ids.add(spec.condition_id)

        return self


class EvidenceRecord(BaseModel):
    """Independent system-of-record observation with canonical SHA-256 integrity check."""

    model_config = _STRICT_MODEL_CONFIG

    evidence_id: SafeId
    execution_id: SafeId
    source_id: SafeId
    source_type: EvidenceSourceType
    entity_id: str = Field(min_length=1, max_length=256)
    observed_at: UtcDatetime
    fetched_at: UtcDatetime
    payload: JsonPayload
    payload_digest: Sha256Hex
    signature_or_attestation: str | None = Field(default=None, max_length=4096)

    @model_validator(mode="after")
    def _verify_payload_digest(self) -> EvidenceRecord:
        expected_digest = compute_sha256_hex(self.payload)
        if self.payload_digest != expected_digest:
            raise ValueError("payload_digest does not match canonical SHA-256 of payload")
        return self


class ApprovalRecord(BaseModel):
    """Scoped, expiring human authorization record bound to a target fingerprint."""

    model_config = _STRICT_MODEL_CONFIG

    approval_id: SafeId
    execution_id: SafeId
    action_type: str = Field(min_length=1, max_length=128)
    target_fingerprint: Sha256Hex
    approver_id: str = Field(min_length=1, max_length=256)
    decision: Literal["APPROVED", "DENIED"]
    granted_at: UtcDatetime
    expires_at: UtcDatetime
    reason: str = Field(min_length=1, max_length=1024)

    @model_validator(mode="after")
    def _validate_expiry_order(self) -> ApprovalRecord:
        if self.expires_at <= self.granted_at:
            raise ValueError("expires_at must be strictly greater than granted_at")
        return self


class ToolObservation(BaseModel):
    """Unverified claim emitted by a ToolAdapter (explicitly marked non-proof)."""

    model_config = _STRICT_MODEL_CONFIG

    attempt_id: SafeId
    tool_name: SafeId
    reported_status: Literal["SUCCESS", "FAILURE", "TIMEOUT", "ERROR", "ASYNC_ACCEPTED"]
    raw_summary: JsonPayload = Field(default_factory=dict)
    error_code: str | None = Field(default=None, max_length=128)
    started_at: UtcDatetime
    ended_at: UtcDatetime
    is_proof: Literal[False] = False

    @model_validator(mode="after")
    def _validate_timestamps(self) -> ToolObservation:
        if self.ended_at < self.started_at:
            raise ValueError("ended_at must be >= started_at")
        return self


class ConditionEvaluationResult(BaseModel):
    """Per-condition three-valued evaluation outcome and diagnostic trace."""

    model_config = _STRICT_MODEL_CONFIG

    condition_id: SafeId
    outcome: TriBool
    reason_code: str = Field(min_length=1, max_length=128)
    evidence_ids: tuple[str, ...] = ()
    conflicts: tuple[str, ...] = ()
    trace: tuple[str, ...] = ()


class VerificationResult(BaseModel):
    """Aggregate contract verification verdict enforcing fail-closed consistency."""

    model_config = _STRICT_MODEL_CONFIG

    execution_id: SafeId
    attempt_number: int = Field(ge=0)
    verdict: VerificationVerdict
    reason_code: str = Field(min_length=1, max_length=128)
    condition_results: tuple[ConditionEvaluationResult, ...] = ()
    evidence_coverage: FiniteFloat = Field(ge=0.0, le=1.0)
    evaluated_at: UtcDatetime
    verifier_error: str | None = Field(default=None, max_length=1024)

    @model_validator(mode="after")
    def _validate_verdict_consistency(self) -> VerificationResult:
        if self.verifier_error is not None and self.verdict != VerificationVerdict.INDETERMINATE:
            raise ValueError("verifier_error requires verdict=INDETERMINATE (fail-closed)")
        if self.verdict == VerificationVerdict.VERIFIED and any(
            res.outcome != TriBool.TRUE for res in self.condition_results
        ):
            raise ValueError("verdict=VERIFIED requires all condition_results to be TriBool.TRUE")
        return self


class RecoveryDecision(BaseModel):
    """Deterministic policy decision governing next recovery action and target state."""

    model_config = _STRICT_MODEL_CONFIG

    execution_id: SafeId
    action: RecoveryActionType
    reason_code: str = Field(min_length=1, max_length=128)
    policy_rule_id: SafeId
    delay_seconds: FiniteFloat = Field(default=0.0, ge=0.0)
    requires_approval: bool = False
    next_state: ExecutionState
    explanation: str = Field(min_length=1, max_length=2048)


def parse_contract_json(
    raw: str | bytes,
    *,
    max_bytes: int = MAX_CONTRACT_BYTES,
) -> TaskContract:
    """Strictly parse and validate a TaskContract JSON document with ingress DoS guards."""
    _validate_positive_bound(max_bytes, name="max_bytes", hard_max=MAX_CONTRACT_BYTES)
    if not isinstance(raw, (str, bytes)):
        raise ContractValidationError(
            f"Contract payload must be str or bytes, got {type(raw).__name__}",
            code="INVALID_CONTRACT_SCHEMA",
        )

    raw_bytes = raw.encode("utf-8") if isinstance(raw, str) else raw
    if len(raw_bytes) > max_bytes:
        raise PredicateLimitError(
            f"Contract JSON byte length {len(raw_bytes)} exceeds maximum {max_bytes}",
            code="CONTRACT_BYTE_LIMIT_EXCEEDED",
        )

    try:
        json_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ContractValidationError(
            f"Contract payload is not valid UTF-8: {exc.reason}",
            code="INVALID_CONTRACT_ENCODING",
        ) from exc

    try:
        parsed = json.loads(
            json_text,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except json.JSONDecodeError as exc:
        raise ContractValidationError(
            f"Malformed contract JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}",
            code="INVALID_CONTRACT_JSON",
        ) from exc
    except ValueError as exc:
        raise PredicateLimitError(
            f"Contract JSON integer exceeds parser string-digit limit: {exc}",
            code="CONTRACT_INT_LIMIT_EXCEEDED",
        ) from exc
    except RecursionError as exc:
        raise PredicateLimitError(
            "Contract JSON nesting exceeded parser recursion limit",
            code="CONTRACT_DEPTH_EXCEEDED",
        ) from exc

    if not isinstance(parsed, dict):
        raise ContractValidationError(
            f"Contract JSON root must be an object, got {type(parsed).__name__}",
            code="INVALID_CONTRACT_SCHEMA",
        )

    _check_raw_json_depth(parsed, MAX_PREDICATE_DEPTH * 2 + 8)

    try:
        return TaskContract.model_validate_json(json_text)
    except ValidationError as exc:
        raise ContractValidationError(
            f"Invalid contract schema: {exc}",
            code="INVALID_CONTRACT_SCHEMA",
        ) from exc


__all__ = [
    "MAX_ATTEMPTS_CAP",
    "MAX_ELAPSED_SECONDS_CAP",
    "MAX_PAYLOAD_BYTES",
    "MAX_PAYLOAD_DEPTH",
    "MAX_REVERIFY_ATTEMPTS_CAP",
    "SAFE_ID_RE",
    "SHA256_HEX_RE",
    "ApprovalRecord",
    "ConditionEvaluationResult",
    "ConditionSpec",
    "EvidenceRecord",
    "RecoveryDecision",
    "TaskContract",
    "ToolObservation",
    "VerificationResult",
    "canonical_json_dumps",
    "compute_sha256_hex",
    "compute_target_fingerprint",
    "parse_contract_json",
]
