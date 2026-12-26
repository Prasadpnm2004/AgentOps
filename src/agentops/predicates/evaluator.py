"""Pure deterministic three-valued (Strong Kleene K3) predicate AST evaluator."""

from __future__ import annotations

import math
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Protocol

from agentops.contracts import (
    AllOf,
    AnyOf,
    ApproxEquals,
    Compare,
    Contains,
    ContractValidationError,
    Equals,
    Exists,
    FieldRef,
    InSet,
    IsNull,
    LiteralValue,
    Not,
    NotEquals,
    PredicateExpr,
    PredicateLimitError,
    StartsWith,
    TriBool,
    ValueExpr,
    validate_predicate_bounds,
)

_MAX_COMPARISON_DEPTH: int = 64
_MAX_COMPARISON_ITEMS: int = 10_000
_UTC_ISO8601_RE: re.Pattern[str] = re.compile(
    r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]00:00)\Z"
)


class FieldStatus(StrEnum):
    """Resolution status for a field reference against verified evidence."""

    PRESENT = "PRESENT"
    ABSENT = "ABSENT"
    UNAVAILABLE = "UNAVAILABLE"
    CONFLICT = "CONFLICT"
    INVALID = "INVALID"


_STATUS_DEFAULT_REASON: dict[FieldStatus, str] = {
    FieldStatus.ABSENT: "FIELD_ABSENT",
    FieldStatus.UNAVAILABLE: "FIELD_UNAVAILABLE",
    FieldStatus.CONFLICT: "CONTRADICTORY_EVIDENCE",
    FieldStatus.INVALID: "FIELD_INVALID",
}


@dataclass(frozen=True, slots=True)
class FieldBinding:
    """Resolved value and provenance metadata returned by a FieldResolver."""

    status: FieldStatus
    value: object = None
    evidence_ids: tuple[str, ...] = ()
    conflicts: tuple[str, ...] = ()
    reason_code: str = "OK"


class FieldResolver(Protocol):
    """Protocol for resolving FieldRef AST nodes into FieldBinding snapshots."""

    def resolve(self, ref: FieldRef) -> FieldBinding:
        """Resolve a FieldRef against prepared evidence for one evaluation."""
        ...


@dataclass(frozen=True, slots=True)
class PredicateEvaluation:
    """Deterministic outcome, provenance IDs, conflicts, and trace for a predicate."""

    node_type: str
    outcome: TriBool
    reason_code: str
    evidence_ids: tuple[str, ...] = ()
    conflicts: tuple[str, ...] = ()
    trace: tuple[str, ...] = ()


def combine_not(value: TriBool) -> TriBool:
    """Compute Strong Kleene (K3) negation."""
    if value == TriBool.TRUE:
        return TriBool.FALSE
    if value == TriBool.FALSE:
        return TriBool.TRUE
    return TriBool.UNKNOWN


def combine_and(values: Sequence[TriBool]) -> TriBool:
    """Compute Strong Kleene (K3) conjunction, failing closed on empty sequences."""
    if not values:
        return TriBool.UNKNOWN
    if TriBool.FALSE in values:
        return TriBool.FALSE
    if TriBool.UNKNOWN in values:
        return TriBool.UNKNOWN
    return TriBool.TRUE


def combine_or(values: Sequence[TriBool]) -> TriBool:
    """Compute Strong Kleene (K3) disjunction, failing closed on empty sequences."""
    if not values:
        return TriBool.UNKNOWN
    if TriBool.TRUE in values:
        return TriBool.TRUE
    if TriBool.UNKNOWN in values:
        return TriBool.UNKNOWN
    return TriBool.FALSE


def _dedupe_sorted(items: Sequence[str]) -> tuple[str, ...]:
    """Return sorted, deduplicated strings for deterministic evaluation outputs."""
    return tuple(sorted(set(items)))


def _non_present_reason(binding: FieldBinding) -> str:
    """Determine the diagnostic reason code for a non-PRESENT FieldBinding."""
    if binding.reason_code and binding.reason_code != "OK":
        return binding.reason_code
    return _STATUS_DEFAULT_REASON.get(binding.status, "FIELD_UNAVAILABLE")


def _leaf_eval(
    node_type: str,
    outcome: TriBool,
    reason_code: str,
    *,
    evidence_ids: Sequence[str] = (),
    conflicts: Sequence[str] = (),
) -> PredicateEvaluation:
    """Construct a leaf PredicateEvaluation with sorted metadata and a single trace line."""
    return PredicateEvaluation(
        node_type=node_type,
        outcome=outcome,
        reason_code=reason_code,
        evidence_ids=_dedupe_sorted(evidence_ids),
        conflicts=_dedupe_sorted(conflicts),
        trace=(f"{node_type} -> {outcome} ({reason_code})",),
    )


def _resolve_value_expr(expr: ValueExpr, resolver: FieldResolver) -> FieldBinding:
    """Safely resolve a FieldRef or LiteralValue, failing closed on resolver errors."""
    if isinstance(expr, LiteralValue):
        return FieldBinding(status=FieldStatus.PRESENT, value=expr.value)

    try:
        raw_binding: object = resolver.resolve(expr)
    except Exception:
        return FieldBinding(status=FieldStatus.UNAVAILABLE, reason_code="RESOLVER_ERROR")

    if not isinstance(raw_binding, FieldBinding):
        return FieldBinding(status=FieldStatus.INVALID, reason_code="INVALID_BINDING")

    raw_status: object = raw_binding.status
    if not isinstance(raw_status, FieldStatus):
        return FieldBinding(status=FieldStatus.INVALID, reason_code="INVALID_BINDING")

    return raw_binding


def _is_non_finite_float(value: object) -> bool:
    """Return True if value is a float that is NaN or +/-Infinity."""
    return type(value) is float and not math.isfinite(value)


def _as_finite_number(value: object) -> int | float | None:
    """Return value if it is an exact int or finite float (excluding bool)."""
    if type(value) is int:
        return value
    if type(value) is float and math.isfinite(value):
        return value
    return None


def _is_supported_eq_scalar(value: object) -> bool:
    """Return True if value is an exact JSON scalar or sequence type allowed in equality."""
    return (
        value is None
        or type(value) is bool
        or type(value) is int
        or type(value) is float
        or type(value) is str
        or type(value) is list
        or type(value) is tuple
    )


def _validate_eq_tree(value: object) -> str | None:
    """Iteratively validate a value tree for finiteness, allowed types, and depth bounds.

    Returns ``None`` if valid or an error ``reason_code`` if the evaluator must fail closed.
    """
    stack: list[tuple[object, int]] = [(value, 1)]
    steps = 0

    while stack:
        current, depth = stack.pop()
        steps += 1
        if depth > _MAX_COMPARISON_DEPTH or steps > _MAX_COMPARISON_ITEMS:
            return "COMPARISON_LIMIT_EXCEEDED"
        if _is_non_finite_float(current):
            return "NON_FINITE_VALUE"
        if not _is_supported_eq_scalar(current):
            return "UNSUPPORTED_VALUE_TYPE"
        if isinstance(current, (list, tuple)):
            for item in reversed(current):
                stack.append((item, depth + 1))

    return None


def _strict_equal(left: object, right: object) -> tuple[bool | None, str]:
    """Iteratively compare two values strictly without bool/int coercion.

    Returns ``(True, "EQ_TRUE")``, ``(False, "EQ_FALSE")``, or
    ``(None, reason_code)`` on non-finite, unsupported, cyclic, or oversized values.
    """
    stack: list[tuple[object, object, int]] = [(left, right, 1)]
    steps = 0

    while stack:
        a, b, depth = stack.pop()
        steps += 1
        if depth > _MAX_COMPARISON_DEPTH or steps > _MAX_COMPARISON_ITEMS:
            return (None, "COMPARISON_LIMIT_EXCEEDED")

        if _is_non_finite_float(a) or _is_non_finite_float(b):
            return (None, "NON_FINITE_VALUE")

        if not _is_supported_eq_scalar(a) or not _is_supported_eq_scalar(b):
            return (None, "UNSUPPORTED_VALUE_TYPE")

        if a is None or b is None:
            if not (a is None and b is None):
                return (False, "EQ_FALSE")
            continue

        if type(a) is bool or type(b) is bool:
            if not (type(a) is bool and type(b) is bool and a is b):
                return (False, "EQ_FALSE")
            continue

        if type(a) in (int, float) and type(b) in (int, float):
            if a != b:
                return (False, "EQ_FALSE")
            continue

        if type(a) is str and type(b) is str:
            if a != b:
                return (False, "EQ_FALSE")
            continue

        if (
            isinstance(a, (list, tuple))
            and type(a) in (list, tuple)
            and isinstance(b, (list, tuple))
            and type(b) in (list, tuple)
        ):
            if len(a) != len(b):
                return (False, "EQ_FALSE")
            for item_a, item_b in zip(reversed(a), reversed(b), strict=True):
                stack.append((item_a, item_b, depth + 1))
            continue

        return (False, "EQ_FALSE")

    return (True, "EQ_TRUE")


def _parse_utc_iso8601(value: object) -> datetime | None:
    """Parse strict UTC ISO-8601 timestamp string (YYYY-MM-DDTHH:MM:SS[.fff](Z|+00:00))."""
    if type(value) is not str or _UTC_ISO8601_RE.match(value) is None:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        return None
    return parsed


def _apply_compare_op(op: str, left: int | float | datetime, right: int | float | datetime) -> bool:
    """Apply an ordered comparison operator to already-validated homogeneous operands."""
    if op == "lt":
        return left < right  # type: ignore[operator]
    if op == "lte":
        return left <= right  # type: ignore[operator]
    if op == "gt":
        return left > right  # type: ignore[operator]
    if op == "gte":
        return left >= right  # type: ignore[operator]
    raise ValueError(f"Unsupported comparison operator: {op!r}")


def _eval_exists(expr: Exists, resolver: FieldResolver) -> PredicateEvaluation:
    binding = _resolve_value_expr(expr.ref, resolver)
    if binding.status == FieldStatus.PRESENT:
        return _leaf_eval(
            expr.node_type,
            TriBool.TRUE,
            "FIELD_EXISTS",
            evidence_ids=binding.evidence_ids,
            conflicts=binding.conflicts,
        )
    if binding.status == FieldStatus.ABSENT:
        return _leaf_eval(
            expr.node_type,
            TriBool.FALSE,
            _non_present_reason(binding),
            evidence_ids=binding.evidence_ids,
            conflicts=binding.conflicts,
        )
    return _leaf_eval(
        expr.node_type,
        TriBool.UNKNOWN,
        _non_present_reason(binding),
        evidence_ids=binding.evidence_ids,
        conflicts=binding.conflicts,
    )


def _eval_is_null(expr: IsNull, resolver: FieldResolver) -> PredicateEvaluation:
    binding = _resolve_value_expr(expr.ref, resolver)
    if binding.status != FieldStatus.PRESENT:
        return _leaf_eval(
            expr.node_type,
            TriBool.UNKNOWN,
            _non_present_reason(binding),
            evidence_ids=binding.evidence_ids,
            conflicts=binding.conflicts,
        )
    if binding.value is None:
        return _leaf_eval(
            expr.node_type,
            TriBool.TRUE,
            "IS_NULL_TRUE",
            evidence_ids=binding.evidence_ids,
            conflicts=binding.conflicts,
        )
    return _leaf_eval(
        expr.node_type,
        TriBool.FALSE,
        "IS_NULL_FALSE",
        evidence_ids=binding.evidence_ids,
        conflicts=binding.conflicts,
    )


def _eval_equals(
    node_type: str,
    left_expr: ValueExpr,
    right_expr: ValueExpr,
    resolver: FieldResolver,
) -> PredicateEvaluation:
    left_b = _resolve_value_expr(left_expr, resolver)
    right_b = _resolve_value_expr(right_expr, resolver)
    evidence_ids = (*left_b.evidence_ids, *right_b.evidence_ids)
    conflicts = (*left_b.conflicts, *right_b.conflicts)

    if left_b.status != FieldStatus.PRESENT:
        return _leaf_eval(
            node_type,
            TriBool.UNKNOWN,
            _non_present_reason(left_b),
            evidence_ids=evidence_ids,
            conflicts=conflicts,
        )
    if right_b.status != FieldStatus.PRESENT:
        return _leaf_eval(
            node_type,
            TriBool.UNKNOWN,
            _non_present_reason(right_b),
            evidence_ids=evidence_ids,
            conflicts=conflicts,
        )

    matched, reason_code = _strict_equal(left_b.value, right_b.value)
    if matched is None:
        return _leaf_eval(
            node_type,
            TriBool.UNKNOWN,
            reason_code,
            evidence_ids=evidence_ids,
            conflicts=conflicts,
        )
    return _leaf_eval(
        node_type,
        TriBool.TRUE if matched else TriBool.FALSE,
        reason_code,
        evidence_ids=evidence_ids,
        conflicts=conflicts,
    )


def _eval_not_equals(expr: NotEquals, resolver: FieldResolver) -> PredicateEvaluation:
    eq_res = _eval_equals(expr.node_type, expr.left, expr.right, resolver)
    if eq_res.outcome == TriBool.TRUE:
        return _leaf_eval(
            expr.node_type,
            TriBool.FALSE,
            "NE_FALSE",
            evidence_ids=eq_res.evidence_ids,
            conflicts=eq_res.conflicts,
        )
    if eq_res.outcome == TriBool.FALSE:
        return _leaf_eval(
            expr.node_type,
            TriBool.TRUE,
            "NE_TRUE",
            evidence_ids=eq_res.evidence_ids,
            conflicts=eq_res.conflicts,
        )
    return eq_res


def _eval_compare(expr: Compare, resolver: FieldResolver) -> PredicateEvaluation:
    left_b = _resolve_value_expr(expr.left, resolver)
    right_b = _resolve_value_expr(expr.right, resolver)
    evidence_ids = (*left_b.evidence_ids, *right_b.evidence_ids)
    conflicts = (*left_b.conflicts, *right_b.conflicts)

    if left_b.status != FieldStatus.PRESENT:
        return _leaf_eval(
            expr.node_type,
            TriBool.UNKNOWN,
            _non_present_reason(left_b),
            evidence_ids=evidence_ids,
            conflicts=conflicts,
        )
    if right_b.status != FieldStatus.PRESENT:
        return _leaf_eval(
            expr.node_type,
            TriBool.UNKNOWN,
            _non_present_reason(right_b),
            evidence_ids=evidence_ids,
            conflicts=conflicts,
        )

    lv, rv = left_b.value, right_b.value
    if _is_non_finite_float(lv) or _is_non_finite_float(rv):
        return _leaf_eval(
            expr.node_type,
            TriBool.UNKNOWN,
            "NON_FINITE_VALUE",
            evidence_ids=evidence_ids,
            conflicts=conflicts,
        )

    left_num = _as_finite_number(lv)
    right_num = _as_finite_number(rv)
    if left_num is not None and right_num is not None:
        passed = _apply_compare_op(expr.op, left_num, right_num)
        return _leaf_eval(
            expr.node_type,
            TriBool.TRUE if passed else TriBool.FALSE,
            "COMPARE_TRUE" if passed else "COMPARE_FALSE",
            evidence_ids=evidence_ids,
            conflicts=conflicts,
        )

    left_dt = _parse_utc_iso8601(lv)
    right_dt = _parse_utc_iso8601(rv)
    if left_dt is not None and right_dt is not None:
        passed = _apply_compare_op(expr.op, left_dt, right_dt)
        return _leaf_eval(
            expr.node_type,
            TriBool.TRUE if passed else TriBool.FALSE,
            "COMPARE_TRUE" if passed else "COMPARE_FALSE",
            evidence_ids=evidence_ids,
            conflicts=conflicts,
        )

    return _leaf_eval(
        expr.node_type,
        TriBool.UNKNOWN,
        "TYPE_MISMATCH",
        evidence_ids=evidence_ids,
        conflicts=conflicts,
    )


def _eval_approx_equals(expr: ApproxEquals, resolver: FieldResolver) -> PredicateEvaluation:
    left_b = _resolve_value_expr(expr.left, resolver)
    right_b = _resolve_value_expr(expr.right, resolver)
    evidence_ids = (*left_b.evidence_ids, *right_b.evidence_ids)
    conflicts = (*left_b.conflicts, *right_b.conflicts)

    if left_b.status != FieldStatus.PRESENT:
        return _leaf_eval(
            expr.node_type,
            TriBool.UNKNOWN,
            _non_present_reason(left_b),
            evidence_ids=evidence_ids,
            conflicts=conflicts,
        )
    if right_b.status != FieldStatus.PRESENT:
        return _leaf_eval(
            expr.node_type,
            TriBool.UNKNOWN,
            _non_present_reason(right_b),
            evidence_ids=evidence_ids,
            conflicts=conflicts,
        )

    lv, rv = left_b.value, right_b.value
    tol = expr.abs_tolerance
    if _is_non_finite_float(lv) or _is_non_finite_float(rv) or _is_non_finite_float(tol):
        return _leaf_eval(
            expr.node_type,
            TriBool.UNKNOWN,
            "NON_FINITE_VALUE",
            evidence_ids=evidence_ids,
            conflicts=conflicts,
        )

    tol_num = _as_finite_number(tol)
    if tol_num is None or tol_num < 0.0:
        return _leaf_eval(
            expr.node_type,
            TriBool.UNKNOWN,
            "INVALID_TOLERANCE",
            evidence_ids=evidence_ids,
            conflicts=conflicts,
        )

    left_num = _as_finite_number(lv)
    right_num = _as_finite_number(rv)
    if left_num is None or right_num is None:
        return _leaf_eval(
            expr.node_type,
            TriBool.UNKNOWN,
            "TYPE_MISMATCH",
            evidence_ids=evidence_ids,
            conflicts=conflicts,
        )

    try:
        diff = abs(left_num - right_num)
    except OverflowError:
        return _leaf_eval(
            expr.node_type,
            TriBool.UNKNOWN,
            "NUMERIC_OVERFLOW",
            evidence_ids=evidence_ids,
            conflicts=conflicts,
        )

    passed = diff <= tol_num
    return _leaf_eval(
        expr.node_type,
        TriBool.TRUE if passed else TriBool.FALSE,
        "APPROX_EQ_TRUE" if passed else "APPROX_EQ_FALSE",
        evidence_ids=evidence_ids,
        conflicts=conflicts,
    )


def _eval_in_set(expr: InSet, resolver: FieldResolver) -> PredicateEvaluation:
    binding = _resolve_value_expr(expr.ref, resolver)
    if binding.status != FieldStatus.PRESENT:
        return _leaf_eval(
            expr.node_type,
            TriBool.UNKNOWN,
            _non_present_reason(binding),
            evidence_ids=binding.evidence_ids,
            conflicts=binding.conflicts,
        )

    err_reason = _validate_eq_tree(binding.value)
    if err_reason is not None:
        return _leaf_eval(
            expr.node_type,
            TriBool.UNKNOWN,
            err_reason,
            evidence_ids=binding.evidence_ids,
            conflicts=binding.conflicts,
        )

    for candidate in expr.allowed:
        matched, cmp_reason = _strict_equal(binding.value, candidate)
        if matched is None:
            return _leaf_eval(
                expr.node_type,
                TriBool.UNKNOWN,
                cmp_reason,
                evidence_ids=binding.evidence_ids,
                conflicts=binding.conflicts,
            )
        if matched:
            return _leaf_eval(
                expr.node_type,
                TriBool.TRUE,
                "IN_SET_TRUE",
                evidence_ids=binding.evidence_ids,
                conflicts=binding.conflicts,
            )

    return _leaf_eval(
        expr.node_type,
        TriBool.FALSE,
        "IN_SET_FALSE",
        evidence_ids=binding.evidence_ids,
        conflicts=binding.conflicts,
    )


def _eval_contains(expr: Contains, resolver: FieldResolver) -> PredicateEvaluation:
    binding = _resolve_value_expr(expr.ref, resolver)
    if binding.status != FieldStatus.PRESENT:
        return _leaf_eval(
            expr.node_type,
            TriBool.UNKNOWN,
            _non_present_reason(binding),
            evidence_ids=binding.evidence_ids,
            conflicts=binding.conflicts,
        )

    if _is_non_finite_float(expr.value):
        return _leaf_eval(
            expr.node_type,
            TriBool.UNKNOWN,
            "NON_FINITE_VALUE",
            evidence_ids=binding.evidence_ids,
            conflicts=binding.conflicts,
        )

    container = binding.value
    if type(container) is str:
        if type(expr.value) is not str:
            return _leaf_eval(
                expr.node_type,
                TriBool.UNKNOWN,
                "TYPE_MISMATCH",
                evidence_ids=binding.evidence_ids,
                conflicts=binding.conflicts,
            )
        found = expr.value in container
        return _leaf_eval(
            expr.node_type,
            TriBool.TRUE if found else TriBool.FALSE,
            "CONTAINS_TRUE" if found else "CONTAINS_FALSE",
            evidence_ids=binding.evidence_ids,
            conflicts=binding.conflicts,
        )

    if isinstance(container, (list, tuple)) and type(container) in (list, tuple):
        err_reason = _validate_eq_tree(container)
        if err_reason is not None:
            return _leaf_eval(
                expr.node_type,
                TriBool.UNKNOWN,
                err_reason,
                evidence_ids=binding.evidence_ids,
                conflicts=binding.conflicts,
            )
        for element in container:
            matched, cmp_reason = _strict_equal(element, expr.value)
            if matched is None:
                return _leaf_eval(
                    expr.node_type,
                    TriBool.UNKNOWN,
                    cmp_reason,
                    evidence_ids=binding.evidence_ids,
                    conflicts=binding.conflicts,
                )
            if matched:
                return _leaf_eval(
                    expr.node_type,
                    TriBool.TRUE,
                    "CONTAINS_TRUE",
                    evidence_ids=binding.evidence_ids,
                    conflicts=binding.conflicts,
                )
        return _leaf_eval(
            expr.node_type,
            TriBool.FALSE,
            "CONTAINS_FALSE",
            evidence_ids=binding.evidence_ids,
            conflicts=binding.conflicts,
        )

    return _leaf_eval(
        expr.node_type,
        TriBool.UNKNOWN,
        "TYPE_MISMATCH",
        evidence_ids=binding.evidence_ids,
        conflicts=binding.conflicts,
    )


def _eval_starts_with(expr: StartsWith, resolver: FieldResolver) -> PredicateEvaluation:
    binding = _resolve_value_expr(expr.ref, resolver)
    if binding.status != FieldStatus.PRESENT:
        return _leaf_eval(
            expr.node_type,
            TriBool.UNKNOWN,
            _non_present_reason(binding),
            evidence_ids=binding.evidence_ids,
            conflicts=binding.conflicts,
        )

    if type(binding.value) is not str:
        return _leaf_eval(
            expr.node_type,
            TriBool.UNKNOWN,
            "TYPE_MISMATCH",
            evidence_ids=binding.evidence_ids,
            conflicts=binding.conflicts,
        )

    matched = binding.value.startswith(expr.prefix)
    return _leaf_eval(
        expr.node_type,
        TriBool.TRUE if matched else TriBool.FALSE,
        "STARTS_WITH_TRUE" if matched else "STARTS_WITH_FALSE",
        evidence_ids=binding.evidence_ids,
        conflicts=binding.conflicts,
    )


def _eval_combinator(
    node_type: str,
    items: tuple[PredicateExpr, ...],
    resolver: FieldResolver,
    *,
    is_conjunction: bool,
) -> PredicateEvaluation:
    if not items:
        return _leaf_eval(node_type, TriBool.UNKNOWN, "INVALID_PREDICATE")

    child_evals = [_evaluate_node(child, resolver) for child in items]
    outcomes = [child.outcome for child in child_evals]
    outcome = combine_and(outcomes) if is_conjunction else combine_or(outcomes)

    prefix = "ALL_OF" if is_conjunction else "ANY_OF"
    if outcome == TriBool.TRUE:
        reason_code = f"{prefix}_TRUE"
    elif outcome == TriBool.FALSE:
        reason_code = f"{prefix}_FALSE"
    else:
        reason_code = f"{prefix}_UNKNOWN"

    evidence_ids = _dedupe_sorted([eid for child in child_evals for eid in child.evidence_ids])
    conflicts = _dedupe_sorted([cid for child in child_evals for cid in child.conflicts])
    child_traces = [line for child in child_evals for line in child.trace]

    return PredicateEvaluation(
        node_type=node_type,
        outcome=outcome,
        reason_code=reason_code,
        evidence_ids=evidence_ids,
        conflicts=conflicts,
        trace=(*child_traces, f"{node_type} -> {outcome} ({reason_code})"),
    )


def _eval_not(expr: Not, resolver: FieldResolver) -> PredicateEvaluation:
    child = _evaluate_node(expr.item, resolver)
    outcome = combine_not(child.outcome)
    if outcome == TriBool.TRUE:
        reason_code = "NOT_TRUE"
    elif outcome == TriBool.FALSE:
        reason_code = "NOT_FALSE"
    else:
        reason_code = "NOT_UNKNOWN"

    return PredicateEvaluation(
        node_type=expr.node_type,
        outcome=outcome,
        reason_code=reason_code,
        evidence_ids=child.evidence_ids,
        conflicts=child.conflicts,
        trace=(*child.trace, f"not -> {outcome} ({reason_code})"),
    )


def _evaluate_node(expr: PredicateExpr, resolver: FieldResolver) -> PredicateEvaluation:
    """Recursively evaluate a bounds-checked PredicateExpr AST node."""
    if isinstance(expr, Exists):
        return _eval_exists(expr, resolver)
    if isinstance(expr, IsNull):
        return _eval_is_null(expr, resolver)
    if isinstance(expr, Equals):
        return _eval_equals(expr.node_type, expr.left, expr.right, resolver)
    if isinstance(expr, NotEquals):
        return _eval_not_equals(expr, resolver)
    if isinstance(expr, Compare):
        return _eval_compare(expr, resolver)
    if isinstance(expr, ApproxEquals):
        return _eval_approx_equals(expr, resolver)
    if isinstance(expr, InSet):
        return _eval_in_set(expr, resolver)
    if isinstance(expr, Contains):
        return _eval_contains(expr, resolver)
    if isinstance(expr, StartsWith):
        return _eval_starts_with(expr, resolver)
    if isinstance(expr, AllOf):
        return _eval_combinator(expr.node_type, expr.items, resolver, is_conjunction=True)
    if isinstance(expr, AnyOf):
        return _eval_combinator(expr.node_type, expr.items, resolver, is_conjunction=False)
    if isinstance(expr, Not):
        return _eval_not(expr, resolver)
    raise TypeError(f"Unsupported predicate AST node: {type(expr).__name__}")


def evaluate_predicate(expr: PredicateExpr, resolver: FieldResolver) -> PredicateEvaluation:
    """Evaluate a PredicateExpr against a FieldResolver, failing closed to TriBool.UNKNOWN."""
    raw_node_type = getattr(expr, "node_type", "unknown")
    node_type = raw_node_type if isinstance(raw_node_type, str) else "unknown"

    try:
        validate_predicate_bounds(expr)
    except PredicateLimitError as exc:
        return _leaf_eval(node_type, TriBool.UNKNOWN, exc.code or "PREDICATE_LIMIT_ERROR")
    except (ContractValidationError, Exception):
        return _leaf_eval(node_type, TriBool.UNKNOWN, "INVALID_PREDICATE")

    try:
        return _evaluate_node(expr, resolver)
    except Exception:
        return _leaf_eval(node_type, TriBool.UNKNOWN, "EVALUATION_ERROR")


__all__ = [
    "FieldBinding",
    "FieldResolver",
    "FieldStatus",
    "PredicateEvaluation",
    "combine_and",
    "combine_not",
    "combine_or",
    "evaluate_predicate",
]
