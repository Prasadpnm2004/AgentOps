"""Safe, allowlisted, JSON-serializable predicate AST schemas and static DoS guards."""

from __future__ import annotations

import json
import math
import re
from typing import Annotated, Any, Literal, NoReturn

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    TypeAdapter,
    ValidationError,
    field_validator,
    model_validator,
)

from agentops.contracts.errors import ContractValidationError, PredicateLimitError

MAX_PREDICATE_DEPTH: int = 10
MAX_PREDICATE_NODES: int = 100
MAX_PATH_SEGMENTS: int = 12
MAX_SET_SIZE: int = 256
MAX_STRING_LENGTH: int = 4096
MAX_CONTRACT_BYTES: int = 65536

SAFE_SEGMENT_RE: re.Pattern[str] = re.compile(r"\A[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}\Z")
SAFE_SOURCE_ID_RE: re.Pattern[str] = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}\Z")

_STRICT_MODEL_CONFIG = ConfigDict(frozen=True, extra="forbid", strict=True)


def _validate_strict_scalar(value: object) -> str | int | float | bool | None:
    """Enforce exact scalar types, finite floats, and bounded string length."""
    if value is None:
        return None
    if type(value) is bool:
        return value
    if type(value) is int:
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("Float literal must be finite (NaN and Infinity are disallowed)")
        return value
    if type(value) is str:
        if len(value) > MAX_STRING_LENGTH:
            raise ValueError(f"String literal exceeds maximum length of {MAX_STRING_LENGTH}")
        return value
    raise ValueError(f"Unsupported scalar type: {type(value).__name__}")


StrictScalar = Annotated[
    str | int | float | bool | None,
    AfterValidator(_validate_strict_scalar),
]


def _validate_positive_bound(value: int, *, name: str, hard_max: int) -> None:
    """Validate caller-supplied static bound without allowing bool or exceeding hard cap."""
    if type(value) is not int or value < 1 or value > hard_max:
        raise ContractValidationError(
            f"{name} must be an integer between 1 and {hard_max}, got {value!r}",
            code="INVALID_PREDICATE_BOUNDS",
        )


class FieldRef(BaseModel):
    """Reference to an allowlisted field path inside an evidence record payload."""

    model_config = _STRICT_MODEL_CONFIG

    node_type: Literal["field_ref"] = "field_ref"
    source_id: str
    path: tuple[str, ...] = Field(min_length=1, max_length=MAX_PATH_SEGMENTS)

    @field_validator("source_id")
    @classmethod
    def _validate_source_id(cls, value: str) -> str:
        if value.startswith("__") or ".." in value or SAFE_SOURCE_ID_RE.match(value) is None:
            raise ValueError(f"Unsafe evidence source_id: {value!r}")
        return value

    @field_validator("path")
    @classmethod
    def _validate_path_segments(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for segment in value:
            if segment.startswith("__") or SAFE_SEGMENT_RE.match(segment) is None:
                raise ValueError(f"Unsafe field path segment: {segment!r}")
        return value


class LiteralValue(BaseModel):
    """Immutable scalar or flat scalar-tuple literal value in a predicate."""

    model_config = _STRICT_MODEL_CONFIG

    node_type: Literal["literal"] = "literal"
    value: StrictScalar | tuple[StrictScalar, ...]

    @field_validator("value")
    @classmethod
    def _validate_value_length(
        cls,
        value: StrictScalar | tuple[StrictScalar, ...],
    ) -> StrictScalar | tuple[StrictScalar, ...]:
        if isinstance(value, tuple) and len(value) > MAX_SET_SIZE:
            raise ValueError(f"Literal tuple length exceeds maximum of {MAX_SET_SIZE}")
        return value


ValueExpr = Annotated[FieldRef | LiteralValue, Field(discriminator="node_type")]


class Equals(BaseModel):
    """Equality predicate between two value expressions."""

    model_config = _STRICT_MODEL_CONFIG

    node_type: Literal["eq"] = "eq"
    left: ValueExpr
    right: ValueExpr


class NotEquals(BaseModel):
    """Inequality predicate between two value expressions."""

    model_config = _STRICT_MODEL_CONFIG

    node_type: Literal["ne"] = "ne"
    left: ValueExpr
    right: ValueExpr


class Compare(BaseModel):
    """Ordered comparison predicate for numbers or ISO-8601 UTC timestamps."""

    model_config = _STRICT_MODEL_CONFIG

    node_type: Literal["compare"] = "compare"
    op: Literal["lt", "lte", "gt", "gte"]
    left: ValueExpr
    right: ValueExpr


class ApproxEquals(BaseModel):
    """Approximate numeric equality predicate within a finite non-negative tolerance."""

    model_config = _STRICT_MODEL_CONFIG

    node_type: Literal["approx_eq"] = "approx_eq"
    left: ValueExpr
    right: ValueExpr
    abs_tolerance: float

    @field_validator("abs_tolerance", mode="before")
    @classmethod
    def _reject_bool_tolerance(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("abs_tolerance must be a finite float or int, not bool")
        return value

    @field_validator("abs_tolerance")
    @classmethod
    def _validate_tolerance(cls, value: float) -> float:
        if not math.isfinite(value) or value < 0.0:
            raise ValueError("abs_tolerance must be finite and >= 0.0")
        return value


class Exists(BaseModel):
    """Predicate asserting a referenced field is present and non-missing."""

    model_config = _STRICT_MODEL_CONFIG

    node_type: Literal["exists"] = "exists"
    ref: FieldRef


class IsNull(BaseModel):
    """Predicate asserting a referenced field resolves to null."""

    model_config = _STRICT_MODEL_CONFIG

    node_type: Literal["is_null"] = "is_null"
    ref: FieldRef


class InSet(BaseModel):
    """Predicate asserting a referenced field value belongs to a bounded literal set."""

    model_config = _STRICT_MODEL_CONFIG

    node_type: Literal["in_set"] = "in_set"
    ref: FieldRef
    allowed: tuple[StrictScalar, ...] = Field(min_length=1, max_length=MAX_SET_SIZE)


class Contains(BaseModel):
    """Predicate asserting a referenced sequence or string contains a scalar value."""

    model_config = _STRICT_MODEL_CONFIG

    node_type: Literal["contains"] = "contains"
    ref: FieldRef
    value: StrictScalar


class StartsWith(BaseModel):
    """Predicate asserting a referenced string starts with a bounded prefix."""

    model_config = _STRICT_MODEL_CONFIG

    node_type: Literal["starts_with"] = "starts_with"
    ref: FieldRef
    prefix: str = Field(max_length=MAX_STRING_LENGTH)


class AllOf(BaseModel):
    """Strong Kleene conjunction of one or more child predicates."""

    model_config = _STRICT_MODEL_CONFIG

    node_type: Literal["all_of"] = "all_of"
    items: tuple[PredicateExpr, ...] = Field(min_length=1, max_length=MAX_PREDICATE_NODES)

    @model_validator(mode="after")
    def _enforce_bounds(self) -> AllOf:
        validate_predicate_bounds(self)
        return self


class AnyOf(BaseModel):
    """Strong Kleene disjunction of one or more child predicates."""

    model_config = _STRICT_MODEL_CONFIG

    node_type: Literal["any_of"] = "any_of"
    items: tuple[PredicateExpr, ...] = Field(min_length=1, max_length=MAX_PREDICATE_NODES)

    @model_validator(mode="after")
    def _enforce_bounds(self) -> AnyOf:
        validate_predicate_bounds(self)
        return self


class Not(BaseModel):
    """Strong Kleene negation of a single child predicate."""

    model_config = _STRICT_MODEL_CONFIG

    node_type: Literal["not"] = "not"
    item: PredicateExpr

    @model_validator(mode="after")
    def _enforce_bounds(self) -> Not:
        validate_predicate_bounds(self)
        return self


PredicateExpr = Annotated[
    Equals
    | NotEquals
    | Compare
    | ApproxEquals
    | Exists
    | IsNull
    | InSet
    | Contains
    | StartsWith
    | AllOf
    | AnyOf
    | Not,
    Field(discriminator="node_type"),
]

AllOf.model_rebuild()
AnyOf.model_rebuild()
Not.model_rebuild()

PREDICATE_ADAPTER: TypeAdapter[PredicateExpr] = TypeAdapter(PredicateExpr)


class PredicateStats(BaseModel):
    """Measured structural size of a predicate AST."""

    model_config = _STRICT_MODEL_CONFIG

    depth: int = Field(ge=1)
    node_count: int = Field(ge=1)


def _scan_predicate_ast(
    expr: PredicateExpr,
    *,
    max_depth: int | None = None,
    max_nodes: int | None = None,
) -> PredicateStats:
    """Iteratively compute predicate AST depth and node count with optional early abort."""
    stack: list[tuple[PredicateExpr, int]] = [(expr, 1)]
    observed_depth = 0
    node_count = 0

    while stack:
        current, depth = stack.pop()
        if max_depth is not None and depth > max_depth:
            raise PredicateLimitError(
                f"Predicate depth {depth} exceeds maximum allowed depth {max_depth}",
                code="PREDICATE_DEPTH_EXCEEDED",
            )
        if depth > observed_depth:
            observed_depth = depth

        if isinstance(current, Not):
            added_nodes = 1
            stack.append((current.item, depth + 1))
        elif isinstance(current, (AllOf, AnyOf)):
            added_nodes = 1
            for child in reversed(current.items):
                stack.append((child, depth + 1))
        elif isinstance(current, (Equals, NotEquals, Compare, ApproxEquals)):
            added_nodes = 3
        else:
            added_nodes = 2

        node_count += added_nodes
        if max_nodes is not None and node_count > max_nodes:
            raise PredicateLimitError(
                f"Predicate node count {node_count} exceeds maximum allowed {max_nodes}",
                code="PREDICATE_NODE_LIMIT_EXCEEDED",
            )

    return PredicateStats(depth=observed_depth, node_count=node_count)


def measure_predicate_stats(expr: PredicateExpr) -> PredicateStats:
    """Measure the predicate AST depth and total node count iteratively."""
    return _scan_predicate_ast(expr)


def validate_predicate_bounds(
    expr: PredicateExpr,
    *,
    max_depth: int = MAX_PREDICATE_DEPTH,
    max_nodes: int = MAX_PREDICATE_NODES,
) -> PredicateExpr:
    """Enforce iterative predicate depth and node-count caps on a predicate AST."""
    _validate_positive_bound(max_depth, name="max_depth", hard_max=MAX_PREDICATE_DEPTH)
    _validate_positive_bound(max_nodes, name="max_nodes", hard_max=MAX_PREDICATE_NODES)
    _scan_predicate_ast(expr, max_depth=max_depth, max_nodes=max_nodes)
    return expr


def _reject_json_constant(token: str) -> NoReturn:
    """Reject non-standard JSON constants such as NaN, Infinity, and -Infinity."""
    raise ContractValidationError(
        f"Non-finite JSON constant is disallowed: {token}",
        code="NON_FINITE_NUMBER",
    )


def _check_raw_json_depth(root: dict[str, Any], max_container_depth: int) -> None:
    """Iteratively check raw parsed JSON dict/list nesting depth before model validation."""
    stack: list[tuple[object, int]] = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > max_container_depth:
            raise PredicateLimitError(
                f"Predicate JSON nesting depth exceeds allowed cap ({max_container_depth})",
                code="PREDICATE_DEPTH_EXCEEDED",
            )
        if isinstance(node, dict):
            for value in node.values():
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build a JSON object dict while rejecting duplicate keys."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ContractValidationError(
                f"Duplicate JSON object key: {key!r}",
                code="DUPLICATE_JSON_KEY",
            )
        result[key] = value
    return result


def parse_predicate_json(
    raw: str | bytes,
    *,
    max_bytes: int = MAX_CONTRACT_BYTES,
    max_depth: int = MAX_PREDICATE_DEPTH,
    max_nodes: int = MAX_PREDICATE_NODES,
) -> PredicateExpr:
    """Safely parse and validate a predicate AST from JSON with byte, depth, and node guards."""
    _validate_positive_bound(max_bytes, name="max_bytes", hard_max=MAX_CONTRACT_BYTES)
    _validate_positive_bound(max_depth, name="max_depth", hard_max=MAX_PREDICATE_DEPTH)
    _validate_positive_bound(max_nodes, name="max_nodes", hard_max=MAX_PREDICATE_NODES)

    raw_bytes = raw.encode("utf-8") if isinstance(raw, str) else raw
    if len(raw_bytes) > max_bytes:
        raise PredicateLimitError(
            f"Predicate JSON byte length {len(raw_bytes)} exceeds maximum {max_bytes}",
            code="PREDICATE_BYTE_LIMIT_EXCEEDED",
        )

    try:
        json_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ContractValidationError(
            f"Predicate payload is not valid UTF-8: {exc.reason}",
            code="INVALID_PREDICATE_ENCODING",
        ) from exc

    try:
        parsed = json.loads(
            json_text,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except json.JSONDecodeError as exc:
        raise ContractValidationError(
            f"Malformed predicate JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}",
            code="INVALID_PREDICATE_JSON",
        ) from exc
    except ValueError as exc:
        raise PredicateLimitError(
            f"Predicate JSON integer exceeds parser string-digit limit: {exc}",
            code="PREDICATE_INT_LIMIT_EXCEEDED",
        ) from exc
    except RecursionError as exc:
        raise PredicateLimitError(
            "Predicate JSON nesting exceeded parser recursion limit",
            code="PREDICATE_DEPTH_EXCEEDED",
        ) from exc

    if not isinstance(parsed, dict):
        raise ContractValidationError(
            f"Predicate JSON root must be an object, got {type(parsed).__name__}",
            code="INVALID_PREDICATE_SCHEMA",
        )

    _check_raw_json_depth(parsed, max_depth * 2 + 4)

    try:
        expr = PREDICATE_ADAPTER.validate_json(json_text)
    except ValidationError as exc:
        raise ContractValidationError(
            f"Invalid predicate schema: {exc}",
            code="INVALID_PREDICATE_SCHEMA",
        ) from exc

    return validate_predicate_bounds(expr, max_depth=max_depth, max_nodes=max_nodes)


__all__ = [
    "MAX_CONTRACT_BYTES",
    "MAX_PATH_SEGMENTS",
    "MAX_PREDICATE_DEPTH",
    "MAX_PREDICATE_NODES",
    "MAX_SET_SIZE",
    "MAX_STRING_LENGTH",
    "PREDICATE_ADAPTER",
    "SAFE_SEGMENT_RE",
    "SAFE_SOURCE_ID_RE",
    "AllOf",
    "AnyOf",
    "ApproxEquals",
    "Compare",
    "Contains",
    "Equals",
    "Exists",
    "FieldRef",
    "InSet",
    "IsNull",
    "LiteralValue",
    "Not",
    "NotEquals",
    "PredicateExpr",
    "PredicateStats",
    "StartsWith",
    "StrictScalar",
    "ValueExpr",
    "measure_predicate_stats",
    "parse_predicate_json",
    "validate_predicate_bounds",
]
