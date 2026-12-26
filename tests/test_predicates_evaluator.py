"""Unit, algebraic, and fail-closed tests for the pure K3 predicate evaluator."""

from __future__ import annotations

import ast
import itertools
from pathlib import Path
from typing import Any

from agentops import predicates
from agentops.contracts import (
    AllOf,
    AnyOf,
    ApproxEquals,
    Compare,
    Contains,
    Equals,
    Exists,
    FieldRef,
    InSet,
    IsNull,
    LiteralValue,
    Not,
    NotEquals,
    StartsWith,
    TriBool,
    ValueExpr,
)
from agentops.predicates import (
    FieldBinding,
    FieldResolver,
    FieldStatus,
    PredicateEvaluation,
    combine_and,
    combine_not,
    combine_or,
    evaluate_predicate,
    evaluator,
)


class MappingResolver:
    """Deterministic in-memory FieldResolver mapping (source_id, path) to FieldBinding."""

    def __init__(self, bindings: dict[tuple[str, tuple[str, ...]], Any]) -> None:
        self._bindings = bindings

    def resolve(self, ref: FieldRef) -> FieldBinding:
        key = (ref.source_id, ref.path)
        if key not in self._bindings:
            return FieldBinding(status=FieldStatus.ABSENT)
        val = self._bindings[key]
        return val  # type: ignore[no-any-return]


def _ref(source_id: str = "ledger", *segments: str) -> FieldRef:
    return FieldRef(source_id=source_id, path=segments or ("val",))


def _present(
    value: object,
    *,
    evidence_ids: tuple[str, ...] = ("ev_1",),
    conflicts: tuple[str, ...] = (),
) -> FieldBinding:
    return FieldBinding(
        status=FieldStatus.PRESENT,
        value=value,
        evidence_ids=evidence_ids,
        conflicts=conflicts,
    )


def test_k3_truth_tables_and_algebraic_laws() -> None:
    """Verify Strong Kleene truth tables and algebraic laws over all 27 TriBool triples."""
    t, f, u = TriBool.TRUE, TriBool.FALSE, TriBool.UNKNOWN

    assert combine_not(t) == f
    assert combine_not(f) == t
    assert combine_not(u) == u

    assert combine_and(()) == u
    assert combine_or(()) == u

    expected_and = {
        (t, t): t,
        (t, f): f,
        (t, u): u,
        (f, t): f,
        (f, f): f,
        (f, u): f,
        (u, t): u,
        (u, f): f,
        (u, u): u,
    }
    expected_or = {
        (t, t): t,
        (t, f): t,
        (t, u): t,
        (f, t): t,
        (f, f): f,
        (f, u): u,
        (u, t): t,
        (u, f): u,
        (u, u): u,
    }
    for (a, b), ans in expected_and.items():
        assert combine_and((a, b)) == ans
    for (a, b), ans in expected_or.items():
        assert combine_or((a, b)) == ans

    for a, b, c in itertools.product(TriBool, repeat=3):
        # Commutativity & idempotency
        assert combine_and((a, b)) == combine_and((b, a))
        assert combine_or((a, b)) == combine_or((b, a))
        assert combine_and((a, a)) == a
        assert combine_or((a, a)) == a
        assert combine_not(combine_not(a)) == a

        # Associativity
        assert combine_and((combine_and((a, b)), c)) == combine_and((a, combine_and((b, c))))
        assert combine_or((combine_or((a, b)), c)) == combine_or((a, combine_or((b, c))))

        # De Morgan's laws
        assert combine_not(combine_and((a, b))) == combine_or((combine_not(a), combine_not(b)))
        assert combine_not(combine_or((a, b))) == combine_and((combine_not(a), combine_not(b)))

        # Identity & annihilator
        assert combine_and((a, t)) == a
        assert combine_and((a, f)) == f
        assert combine_or((a, f)) == a
        assert combine_or((a, t)) == t


def test_field_status_matrix_and_exists_vs_is_null_vs_ne() -> None:
    """Verify PRESENT(None), ABSENT, UNAVAILABLE, CONFLICT, and INVALID semantics."""
    resolver = MappingResolver(
        {
            ("ledger", ("null_field",)): _present(None, evidence_ids=("ev_null",)),
            ("ledger", ("zero_field",)): _present(0, evidence_ids=("ev_zero",)),
            ("ledger", ("absent_default",)): FieldBinding(status=FieldStatus.ABSENT),
            ("ledger", ("unavail",)): FieldBinding(
                status=FieldStatus.UNAVAILABLE,
                evidence_ids=("ev_stale",),
                reason_code="EVIDENCE_STALE",
            ),
            ("ledger", ("conflict",)): FieldBinding(
                status=FieldStatus.CONFLICT,
                evidence_ids=("ev_a", "ev_b"),
                conflicts=("field:conflict",),
            ),
            ("ledger", ("invalid",)): FieldBinding(status=FieldStatus.INVALID),
        }
    )

    # Exists: PRESENT(None) -> TRUE, ABSENT -> FALSE, others -> UNKNOWN
    ex_null = evaluate_predicate(Exists(ref=_ref("ledger", "null_field")), resolver)
    assert ex_null.outcome == TriBool.TRUE
    assert ex_null.reason_code == "FIELD_EXISTS"

    ex_abs = evaluate_predicate(Exists(ref=_ref("ledger", "absent_default")), resolver)
    assert ex_abs.outcome == TriBool.FALSE
    assert ex_abs.reason_code == "FIELD_ABSENT"

    ex_unavail = evaluate_predicate(Exists(ref=_ref("ledger", "unavail")), resolver)
    assert ex_unavail.outcome == TriBool.UNKNOWN
    assert ex_unavail.reason_code == "EVIDENCE_STALE"

    ex_conf = evaluate_predicate(Exists(ref=_ref("ledger", "conflict")), resolver)
    assert ex_conf.outcome == TriBool.UNKNOWN
    assert ex_conf.reason_code == "CONTRADICTORY_EVIDENCE"
    assert ex_conf.conflicts == ("field:conflict",)

    ex_inv = evaluate_predicate(Exists(ref=_ref("ledger", "invalid")), resolver)
    assert ex_inv.outcome == TriBool.UNKNOWN
    assert ex_inv.reason_code == "FIELD_INVALID"

    # IsNull: PRESENT(None) -> TRUE, PRESENT(0) -> FALSE, ABSENT -> UNKNOWN
    assert (
        evaluate_predicate(IsNull(ref=_ref("ledger", "null_field")), resolver).outcome
        == TriBool.TRUE
    )
    assert (
        evaluate_predicate(IsNull(ref=_ref("ledger", "zero_field")), resolver).outcome
        == TriBool.FALSE
    )
    is_null_abs = evaluate_predicate(IsNull(ref=_ref("ledger", "absent_default")), resolver)
    assert is_null_abs.outcome == TriBool.UNKNOWN
    assert is_null_abs.reason_code == "FIELD_ABSENT"

    # NotEquals on ABSENT must stay UNKNOWN (never collapse to TRUE).
    ne_abs = evaluate_predicate(
        NotEquals(left=_ref("ledger", "absent_default"), right=LiteralValue(value="ERR")),
        resolver,
    )
    assert ne_abs.outcome == TriBool.UNKNOWN
    assert ne_abs.reason_code == "FIELD_ABSENT"


def test_strict_equality_traps_and_cycle_guards() -> None:
    """Verify bool/int/str separation, sequence equality, NaN rejection, and cycle safety."""
    deep_2000: list[Any] = [1]
    for _ in range(2000):
        deep_2000 = [deep_2000]

    cyclic_a: list[Any] = []
    cyclic_a.append(cyclic_a)
    cyclic_b: list[Any] = []
    cyclic_b.append(cyclic_b)

    resolver = MappingResolver(
        {
            ("s", ("bool_t",)): _present(True),
            ("s", ("bool_f",)): _present(False),
            ("s", ("int_1",)): _present(1),
            ("s", ("float_1",)): _present(1.0),
            ("s", ("str_1",)): _present("1"),
            ("s", ("none",)): _present(None),
            ("s", ("list_bool",)): _present([True]),
            ("s", ("list_mixed",)): _present(["a", 1.0]),
            ("s", ("list_len3",)): _present([1, 2, 3]),
            ("s", ("nan",)): _present(float("nan")),
            ("s", ("inf",)): _present(float("inf")),
            ("s", ("list_nan",)): _present([1, float("nan")]),
            ("s", ("dict_v",)): _present({"k": 1}),
            ("s", ("obj_v",)): _present(object()),
            ("s", ("deep_2000",)): _present(deep_2000),
            ("s", ("cyc_a",)): _present(cyclic_a),
            ("s", ("cyc_b",)): _present(cyclic_b),
        }
    )

    # False traps (no bool==int, no int==str)
    for left, right in (
        (_ref("s", "bool_t"), LiteralValue(value=1)),
        (_ref("s", "bool_f"), LiteralValue(value=0)),
        (_ref("s", "bool_t"), LiteralValue(value=1.0)),
        (_ref("s", "list_bool"), LiteralValue(value=(1,))),
        (_ref("s", "int_1"), LiteralValue(value="1")),
        (_ref("s", "list_mixed"), LiteralValue(value="a1")),
        (_ref("s", "list_len3"), LiteralValue(value=(1, 2))),
        (_ref("s", "none"), LiteralValue(value=False)),
    ):
        res = evaluate_predicate(Equals(left=left, right=right), resolver)
        assert res.outcome == TriBool.FALSE
        ne_res = evaluate_predicate(NotEquals(left=left, right=right), resolver)
        assert ne_res.outcome == TriBool.TRUE

    # True cases (int == float, tuple == list, None == None, bool == bool)
    true_pairs: tuple[tuple[ValueExpr, ValueExpr], ...] = (
        (_ref("s", "int_1"), _ref("s", "float_1")),
        (_ref("s", "list_mixed"), LiteralValue(value=("a", 1))),
        (_ref("s", "none"), LiteralValue(value=None)),
        (_ref("s", "bool_t"), LiteralValue(value=True)),
    )
    for eq_left, eq_right in true_pairs:
        res = evaluate_predicate(Equals(left=eq_left, right=eq_right), resolver)
        assert res.outcome == TriBool.TRUE
        ne_res = evaluate_predicate(NotEquals(left=eq_left, right=eq_right), resolver)
        assert ne_res.outcome == TriBool.FALSE

    # Non-finite values -> UNKNOWN("NON_FINITE_VALUE")
    for ref_key in ("nan", "inf", "list_nan"):
        res = evaluate_predicate(
            Equals(left=_ref("s", ref_key), right=_ref("s", ref_key)), resolver
        )
        assert res.outcome == TriBool.UNKNOWN
        assert res.reason_code == "NON_FINITE_VALUE"

    # Unsupported runtime types -> UNKNOWN("UNSUPPORTED_VALUE_TYPE")
    for ref_key in ("dict_v", "obj_v"):
        res = evaluate_predicate(
            Equals(left=_ref("s", ref_key), right=_ref("s", ref_key)), resolver
        )
        assert res.outcome == TriBool.UNKNOWN
        assert res.reason_code == "UNSUPPORTED_VALUE_TYPE"

    # Deep 2000-level and cyclic lists -> fail closed without RecursionError or hang
    for left_key, right_key in (("deep_2000", "deep_2000"), ("cyc_a", "cyc_b"), ("cyc_a", "cyc_a")):
        res = evaluate_predicate(
            Equals(left=_ref("s", left_key), right=_ref("s", right_key)), resolver
        )
        assert res.outcome == TriBool.UNKNOWN
        assert res.reason_code == "COMPARISON_LIMIT_EXCEEDED"

    # Right-side non-PRESENT -> UNKNOWN preserving reason
    assert (
        evaluate_predicate(
            Equals(left=LiteralValue(value=1), right=_ref("s", "missing")),
            MappingResolver({}),
        ).reason_code
        == "FIELD_ABSENT"
    )


def test_compare_numeric_and_utc_iso8601_semantics() -> None:
    """Verify ordered Compare for numbers, strict UTC ISO-8601 strings, and mismatches."""
    resolver = MappingResolver(
        {
            ("s", ("n10",)): _present(10),
            ("s", ("n20",)): _present(20.0),
            ("s", ("bool_t",)): _present(True),
            ("s", ("nan",)): _present(float("nan")),
            ("s", ("ts_z",)): _present("2026-12-24T12:00:00Z"),
            ("s", ("ts_frac",)): _present("2026-12-24T12:00:00.500000+00:00"),
            ("s", ("ts_neg0",)): _present("2026-12-24T12:00:00-00:00"),
            ("s", ("ts_naive",)): _present("2026-01-01T00:00:00"),
            ("s", ("ts_ist",)): _present("2026-01-01T05:30:00+05:30"),
            ("s", ("date_only",)): _present("2026-01-01"),
            ("s", ("bad_date",)): _present("2026-02-30T00:00:00Z"),
            ("s", ("absent",)): FieldBinding(status=FieldStatus.ABSENT),
        }
    )

    assert (
        evaluate_predicate(
            Compare(op="lt", left=_ref("s", "n10"), right=_ref("s", "n20")), resolver
        ).outcome
        == TriBool.TRUE
    )
    assert (
        evaluate_predicate(
            Compare(op="lte", left=_ref("s", "n10"), right=LiteralValue(value=10.0)), resolver
        ).outcome
        == TriBool.TRUE
    )
    assert (
        evaluate_predicate(
            Compare(op="gt", left=_ref("s", "n20"), right=_ref("s", "n10")), resolver
        ).outcome
        == TriBool.TRUE
    )
    assert (
        evaluate_predicate(
            Compare(op="gte", left=_ref("s", "n10"), right=_ref("s", "n20")), resolver
        ).outcome
        == TriBool.FALSE
    )

    # Strict chronological UTC timestamp ordering (NOT lexicographic!).
    assert (
        evaluate_predicate(
            Compare(op="lt", left=_ref("s", "ts_z"), right=_ref("s", "ts_frac")), resolver
        ).outcome
        == TriBool.TRUE
    )
    assert (
        evaluate_predicate(
            Compare(op="lte", left=_ref("s", "ts_z"), right=_ref("s", "ts_neg0")), resolver
        ).outcome
        == TriBool.TRUE
    )
    assert (
        evaluate_predicate(
            Compare(op="gte", left=_ref("s", "ts_z"), right=_ref("s", "ts_frac")), resolver
        ).outcome
        == TriBool.FALSE
    )

    # Reject non-finite, type mismatches, non-UTC, naive, date-only, and invalid dates.
    nan_cmp = evaluate_predicate(
        Compare(op="lt", left=_ref("s", "nan"), right=LiteralValue(value=1)), resolver
    )
    assert nan_cmp.outcome == TriBool.UNKNOWN
    assert nan_cmp.reason_code == "NON_FINITE_VALUE"

    for bad_pair in (
        (_ref("s", "bool_t"), LiteralValue(value=1)),
        (_ref("s", "n10"), LiteralValue(value="10")),
        (_ref("s", "ts_naive"), _ref("s", "ts_z")),
        (_ref("s", "ts_ist"), _ref("s", "ts_z")),
        (_ref("s", "date_only"), _ref("s", "ts_z")),
        (_ref("s", "bad_date"), _ref("s", "ts_z")),
    ):
        res = evaluate_predicate(Compare(op="lt", left=bad_pair[0], right=bad_pair[1]), resolver)
        assert res.outcome == TriBool.UNKNOWN
        assert res.reason_code == "TYPE_MISMATCH"

    # Unresolved left or right -> UNKNOWN
    assert (
        evaluate_predicate(
            Compare(op="lt", left=_ref("s", "absent"), right=LiteralValue(value=1)), resolver
        ).outcome
        == TriBool.UNKNOWN
    )
    assert (
        evaluate_predicate(
            Compare(op="lt", left=LiteralValue(value=1), right=_ref("s", "absent")), resolver
        ).outcome
        == TriBool.UNKNOWN
    )


def test_approx_equals_in_set_contains_and_starts_with() -> None:
    """Verify ApproxEquals boundary/overflow plus InSet, Contains, and StartsWith nodes."""
    resolver = MappingResolver(
        {
            ("s", ("a",)): _present(10.0),
            ("s", ("b",)): _present(10.25),
            ("s", ("huge",)): _present(10**400),
            ("s", ("nan",)): _present(float("nan")),
            ("s", ("bool_t",)): _present(True),
            ("s", ("int_1",)): _present(1),
            ("s", ("str_val",)): _present("settled_txn"),
            ("s", ("txn_id",)): _present("txn_123"),
            ("s", ("tags",)): _present(["paid", 1, 2]),
            ("s", ("tags_nan",)): _present([1, float("nan")]),
            ("s", ("dict_v",)): _present({"k": 1}),
            ("s", ("deep_2000",)): _present([[[1]]]),
            ("s", ("absent",)): FieldBinding(status=FieldStatus.ABSENT),
        }
    )

    # ApproxEquals boundary & overflow
    assert (
        evaluate_predicate(
            ApproxEquals(left=_ref("s", "a"), right=_ref("s", "b"), abs_tolerance=0.25), resolver
        ).outcome
        == TriBool.TRUE
    )
    assert (
        evaluate_predicate(
            ApproxEquals(left=_ref("s", "a"), right=_ref("s", "b"), abs_tolerance=0.24), resolver
        ).outcome
        == TriBool.FALSE
    )
    assert (
        evaluate_predicate(
            ApproxEquals(left=_ref("s", "int_1"), right=LiteralValue(value=1.0), abs_tolerance=0.0),
            resolver,
        ).outcome
        == TriBool.TRUE
    )
    overflow_res = evaluate_predicate(
        ApproxEquals(left=_ref("s", "huge"), right=LiteralValue(value=1.0), abs_tolerance=1.0),
        resolver,
    )
    assert overflow_res.outcome == TriBool.UNKNOWN
    assert overflow_res.reason_code == "NUMERIC_OVERFLOW"
    assert (
        evaluate_predicate(
            ApproxEquals(left=_ref("s", "nan"), right=LiteralValue(value=1.0), abs_tolerance=0.1),
            resolver,
        ).outcome
        == TriBool.UNKNOWN
    )
    assert (
        evaluate_predicate(
            ApproxEquals(
                left=_ref("s", "bool_t"), right=LiteralValue(value=1.0), abs_tolerance=0.1
            ),
            resolver,
        ).reason_code
        == "TYPE_MISMATCH"
    )
    assert (
        evaluate_predicate(
            ApproxEquals(
                left=_ref("s", "absent"), right=LiteralValue(value=1.0), abs_tolerance=0.1
            ),
            resolver,
        ).outcome
        == TriBool.UNKNOWN
    )
    assert (
        evaluate_predicate(
            ApproxEquals(
                left=LiteralValue(value=1.0), right=_ref("s", "absent"), abs_tolerance=0.1
            ),
            resolver,
        ).outcome
        == TriBool.UNKNOWN
    )

    # Bypass tolerance validator via model_construct -> fail closed INVALID_TOLERANCE
    bad_tol_node = ApproxEquals.model_construct(
        node_type="approx_eq",
        left=_ref("s", "a"),
        right=_ref("s", "b"),
        abs_tolerance=-1.0,
    )
    bad_tol_res = evaluate_predicate(bad_tol_node, resolver)
    assert bad_tol_res.outcome == TriBool.UNKNOWN
    assert bad_tol_res.reason_code == "INVALID_TOLERANCE"

    # InSet
    deep_list: list[Any] = [1]
    for _ in range(100):
        deep_list = [deep_list]
    deep_resolver = MappingResolver({("s", ("deep",)): _present(deep_list)})
    assert (
        evaluate_predicate(InSet(ref=_ref("s", "deep"), allowed=(1,)), deep_resolver).reason_code
        == "COMPARISON_LIMIT_EXCEEDED"
    )
    assert (
        evaluate_predicate(InSet(ref=_ref("s", "bool_t"), allowed=(1, 2)), resolver).outcome
        == TriBool.FALSE
    )
    assert (
        evaluate_predicate(InSet(ref=_ref("s", "int_1"), allowed=(1.0, 2.0)), resolver).outcome
        == TriBool.TRUE
    )
    assert (
        evaluate_predicate(InSet(ref=_ref("s", "tags_nan"), allowed=(1,)), resolver).reason_code
        == "NON_FINITE_VALUE"
    )
    assert (
        evaluate_predicate(InSet(ref=_ref("s", "dict_v"), allowed=(1,)), resolver).reason_code
        == "UNSUPPORTED_VALUE_TYPE"
    )
    tampered_inset = InSet.model_construct(
        node_type="in_set", ref=_ref("s", "int_1"), allowed=(float("nan"),)
    )
    assert evaluate_predicate(tampered_inset, resolver).reason_code == "NON_FINITE_VALUE"
    assert (
        evaluate_predicate(InSet(ref=_ref("s", "absent"), allowed=(1,)), resolver).outcome
        == TriBool.UNKNOWN
    )

    # Contains
    tampered_contains_nan = Contains.model_construct(
        node_type="contains", ref=_ref("s", "tags"), value=float("nan")
    )
    assert evaluate_predicate(tampered_contains_nan, resolver).reason_code == "NON_FINITE_VALUE"
    tampered_contains_obj = Contains.model_construct(
        node_type="contains", ref=_ref("s", "tags"), value=object()
    )
    assert (
        evaluate_predicate(tampered_contains_obj, resolver).reason_code == "UNSUPPORTED_VALUE_TYPE"
    )
    assert (
        evaluate_predicate(Contains(ref=_ref("s", "tags"), value=True), resolver).outcome
        == TriBool.FALSE
    )
    assert (
        evaluate_predicate(Contains(ref=_ref("s", "tags"), value=1.0), resolver).outcome
        == TriBool.TRUE
    )
    assert (
        evaluate_predicate(Contains(ref=_ref("s", "tags"), value=99), resolver).outcome
        == TriBool.FALSE
    )
    assert (
        evaluate_predicate(Contains(ref=_ref("s", "str_val"), value="ttl"), resolver).outcome
        == TriBool.TRUE
    )
    assert (
        evaluate_predicate(Contains(ref=_ref("s", "str_val"), value="xyz"), resolver).outcome
        == TriBool.FALSE
    )
    assert (
        evaluate_predicate(Contains(ref=_ref("s", "str_val"), value=1), resolver).reason_code
        == "TYPE_MISMATCH"
    )
    assert (
        evaluate_predicate(Contains(ref=_ref("s", "int_1"), value=1), resolver).reason_code
        == "TYPE_MISMATCH"
    )
    assert (
        evaluate_predicate(Contains(ref=_ref("s", "tags_nan"), value=1), resolver).reason_code
        == "NON_FINITE_VALUE"
    )
    assert (
        evaluate_predicate(Contains(ref=_ref("s", "absent"), value=1), resolver).outcome
        == TriBool.UNKNOWN
    )

    # StartsWith
    assert (
        evaluate_predicate(StartsWith(ref=_ref("s", "txn_id"), prefix="txn_"), resolver).outcome
        == TriBool.TRUE
    )
    assert (
        evaluate_predicate(StartsWith(ref=_ref("s", "txn_id"), prefix="inv_"), resolver).outcome
        == TriBool.FALSE
    )
    assert (
        evaluate_predicate(StartsWith(ref=_ref("s", "int_1"), prefix="1"), resolver).reason_code
        == "TYPE_MISMATCH"
    )
    assert (
        evaluate_predicate(StartsWith(ref=_ref("s", "absent"), prefix="1"), resolver).outcome
        == TriBool.UNKNOWN
    )


def test_non_short_circuiting_combinators_not_and_determinism() -> None:
    """Verify AllOf/AnyOf evaluate all children, dedupe metadata, and are deterministic."""
    resolver = MappingResolver(
        {
            ("s", ("missing",)): FieldBinding(
                status=FieldStatus.UNAVAILABLE,
                evidence_ids=("ev_2",),
                reason_code="EVIDENCE_STALE",
            ),
            ("s", ("wrong",)): _present("FAILED", evidence_ids=("ev_1", "ev_2")),
            ("s", ("ok",)): _present("SETTLED", evidence_ids=("ev_3",)),
            ("s", ("conflict",)): FieldBinding(
                status=FieldStatus.CONFLICT,
                evidence_ids=("ev_4", "ev_1"),
                conflicts=("c2", "c1", "c2"),
            ),
        }
    )

    all_of_false = AllOf(
        items=(
            Equals(left=_ref("s", "missing"), right=LiteralValue(value="A")),
            Equals(left=_ref("s", "wrong"), right=LiteralValue(value="B")),
        )
    )
    res_all_false = evaluate_predicate(all_of_false, resolver)
    assert res_all_false.outcome == TriBool.FALSE
    assert res_all_false.reason_code == "ALL_OF_FALSE"
    assert res_all_false.evidence_ids == ("ev_1", "ev_2")
    assert len(res_all_false.trace) == 3
    assert "EVIDENCE_STALE" in res_all_false.trace[0]
    assert "EQ_FALSE" in res_all_false.trace[1]

    any_of_true = AnyOf(
        items=(
            Equals(left=_ref("s", "conflict"), right=LiteralValue(value="A")),
            Equals(left=_ref("s", "ok"), right=LiteralValue(value="SETTLED")),
        )
    )
    res_any_true = evaluate_predicate(any_of_true, resolver)
    assert res_any_true.outcome == TriBool.TRUE
    assert res_any_true.reason_code == "ANY_OF_TRUE"
    assert res_any_true.evidence_ids == ("ev_1", "ev_3", "ev_4")
    assert res_any_true.conflicts == ("c1", "c2")
    assert len(res_any_true.trace) == 3

    # Unknown and True branches for AllOf / AnyOf / Not
    all_of_unknown = AllOf(
        items=(
            Equals(left=_ref("s", "ok"), right=LiteralValue(value="SETTLED")),
            Equals(left=_ref("s", "missing"), right=LiteralValue(value="A")),
        )
    )
    assert evaluate_predicate(all_of_unknown, resolver).outcome == TriBool.UNKNOWN

    all_of_true = AllOf(items=(Equals(left=_ref("s", "ok"), right=LiteralValue(value="SETTLED")),))
    assert evaluate_predicate(all_of_true, resolver).outcome == TriBool.TRUE

    any_of_false = AnyOf(
        items=(Equals(left=_ref("s", "wrong"), right=LiteralValue(value="SETTLED")),)
    )
    assert evaluate_predicate(any_of_false, resolver).outcome == TriBool.FALSE

    any_of_unknown = AnyOf(
        items=(Equals(left=_ref("s", "missing"), right=LiteralValue(value="A")),)
    )
    assert evaluate_predicate(any_of_unknown, resolver).outcome == TriBool.UNKNOWN

    assert evaluate_predicate(Not(item=all_of_true), resolver).outcome == TriBool.FALSE
    assert evaluate_predicate(Not(item=any_of_false), resolver).outcome == TriBool.TRUE
    not_unk = evaluate_predicate(Not(item=any_of_unknown), resolver)
    assert not_unk.outcome == TriBool.UNKNOWN
    assert not_unk.reason_code == "NOT_UNKNOWN"

    # Determinism check
    assert evaluate_predicate(any_of_true, resolver) == evaluate_predicate(any_of_true, resolver)


def test_fail_closed_resolver_errors_invalid_bindings_and_tampered_ast() -> None:
    """Verify INV-10 fail-closed behavior on exceptions, bad bindings, and bypassed AST bounds."""

    class ChaosResolver:
        def resolve(self, ref: FieldRef) -> FieldBinding:
            if ref.path == ("boom",):
                raise RuntimeError("boom")
            if ref.path == ("bad_type",):
                return "not_a_binding"  # type: ignore[return-value]
            if ref.path == ("bad_status",):
                return FieldBinding(status="BOGUS")  # type: ignore[arg-type]
            return _present("OK", evidence_ids=("ev_ok",))

    resolver: FieldResolver = ChaosResolver()
    expr = AllOf(
        items=(
            Equals(left=_ref("s", "boom"), right=LiteralValue(value="X")),
            Equals(left=_ref("s", "bad_type"), right=LiteralValue(value="X")),
            Equals(left=_ref("s", "bad_status"), right=LiteralValue(value="X")),
            Equals(left=_ref("s", "good"), right=LiteralValue(value="OK")),
        )
    )
    res = evaluate_predicate(expr, resolver)
    assert res.outcome == TriBool.UNKNOWN
    assert res.evidence_ids == ("ev_ok",)
    assert any("RESOLVER_ERROR" in line for line in res.trace)
    assert any("INVALID_BINDING" in line for line in res.trace)
    assert any("EQ_TRUE" in line for line in res.trace)

    # Bypass AST depth bound via model_construct -> fail closed PREDICATE_DEPTH_EXCEEDED
    deep_node: Any = Exists(ref=_ref("s", "good"))
    for _ in range(11):
        deep_node = Not.model_construct(node_type="not", item=deep_node)
    deep_res = evaluate_predicate(deep_node, resolver)
    assert deep_res.outcome == TriBool.UNKNOWN
    assert deep_res.reason_code == "PREDICATE_DEPTH_EXCEEDED"

    # Empty AllOf bypassed via model_construct -> fail closed (never vacuous TRUE)
    empty_all = AllOf.model_construct(node_type="all_of", items=())
    empty_res = evaluate_predicate(empty_all, resolver)
    assert empty_res.outcome == TriBool.UNKNOWN
    assert empty_res.reason_code == "INVALID_PREDICATE"

    # Completely invalid AST object -> fail closed EVALUATION_ERROR
    bad_ast_res = evaluate_predicate("not_an_ast", resolver)  # type: ignore[arg-type]
    assert bad_ast_res.outcome == TriBool.UNKNOWN
    assert bad_ast_res.reason_code == "EVALUATION_ERROR"

    # Non-PredicateExpr inner node failing closed inside _evaluate_node -> EVALUATION_ERROR
    bad_inner = Not.model_construct(node_type="not", item="corrupt")
    bad_inner_res = evaluate_predicate(bad_inner, resolver)
    assert bad_inner_res.outcome == TriBool.UNKNOWN
    assert bad_inner_res.reason_code == "EVALUATION_ERROR"


def test_predicates_package_purity_and_public_exports() -> None:
    """Verify pure imports (no I/O/sqlite3/random/wall-clock) and public __all__."""
    expected_exports = {
        "FieldStatus",
        "FieldBinding",
        "FieldResolver",
        "PredicateEvaluation",
        "combine_and",
        "combine_or",
        "combine_not",
        "evaluate_predicate",
    }
    assert set(predicates.__all__) == expected_exports
    assert set(evaluator.__all__) == expected_exports
    for name in expected_exports:
        assert getattr(predicates, name) is getattr(evaluator, name)

    forbidden_modules = {
        "sqlite3",
        "random",
        "os",
        "pathlib",
        "io",
        "subprocess",
        "socket",
        "urllib",
        "http",
        "pydantic",
        "time",
    }
    allowed_stdlib = {
        "__future__",
        "collections.abc",
        "dataclasses",
        "datetime",
        "enum",
        "math",
        "re",
        "typing",
    }

    pkg_dir = Path(__file__).resolve().parent.parent / "src" / "agentops" / "predicates"
    for py_file in sorted(pkg_dir.glob("*.py")):
        source = py_file.read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name in allowed_stdlib
                    assert alias.name not in forbidden_modules
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                root = node.module.split(".", 1)[0]
                assert root not in forbidden_modules
                assert node.module in allowed_stdlib or root == "agentops"
                if root == "agentops":
                    assert node.module in ("agentops.contracts", "agentops.predicates.evaluator")
            elif isinstance(node, ast.Attribute) and node.attr in ("now", "utcnow", "sleep"):
                raise AssertionError(f"Forbidden impure attribute call {node.attr!r} in {py_file}")
            elif isinstance(node, ast.Name) and node.id in {"eval", "exec", "open", "compile"}:
                raise AssertionError(f"Forbidden builtin {node.id!r} in {py_file}")

    assert isinstance(
        PredicateEvaluation(node_type="eq", outcome=TriBool.TRUE, reason_code="OK"),
        PredicateEvaluation,
    )
