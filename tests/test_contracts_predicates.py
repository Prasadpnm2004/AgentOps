"""Unit and adversarial tests for the AgentOps safe allowlisted predicate AST."""

from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from agentops import contracts
from agentops.contracts import (
    MAX_CONTRACT_BYTES,
    MAX_PATH_SEGMENTS,
    MAX_PREDICATE_DEPTH,
    MAX_PREDICATE_NODES,
    MAX_SET_SIZE,
    MAX_STRING_LENGTH,
    PREDICATE_ADAPTER,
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
    PredicateStats,
    StartsWith,
    measure_predicate_stats,
    parse_predicate_json,
    predicates,
    validate_predicate_bounds,
)


def _sample_ref(source_id: str = "payments.ledger", *segments: str) -> FieldRef:
    return FieldRef(source_id=source_id, path=segments or ("status",))


def test_all_predicate_and_value_nodes_json_round_trip() -> None:
    """Verify construction and JSON round-trip across all 12 predicate and 2 value nodes."""
    ref = _sample_ref("crm:v2", "account", "tier-level")
    lit_scalar = LiteralValue(value="gold")
    lit_tuple = LiteralValue(value=("silver", "gold"))

    nodes: tuple[PredicateExpr, ...] = (
        Equals(left=ref, right=lit_scalar),
        NotEquals(left=ref, right=LiteralValue(value=None)),
        Compare(op="lt", left=_sample_ref("db_1-primary", "amount"), right=LiteralValue(value=100)),
        Compare(op="lte", left=ref, right=lit_scalar),
        Compare(op="gt", left=ref, right=LiteralValue(value=1.5)),
        Compare(op="gte", left=ref, right=LiteralValue(value=0)),
        ApproxEquals(
            left=_sample_ref("ledger", "total"),
            right=LiteralValue(value=99.95),
            abs_tolerance=0.01,
        ),
        Exists(ref=ref),
        IsNull(ref=_sample_ref("ledger", "error_code")),
        InSet(ref=ref, allowed=("gold", "platinum")),
        Contains(ref=_sample_ref("ledger", "tags"), value="settled"),
        StartsWith(ref=_sample_ref("ledger", "txn_id"), prefix="txn_"),
        AllOf(items=(Exists(ref=ref), Equals(left=ref, right=lit_tuple))),
        AnyOf(items=(IsNull(ref=ref), NotEquals(left=ref, right=lit_scalar))),
        Not(item=Exists(ref=ref)),
    )

    for node in nodes:
        raw_json = node.model_dump_json()
        parsed = parse_predicate_json(raw_json)
        assert parsed == node
        assert parse_predicate_json(raw_json.encode("utf-8")) == node


def test_exact_scalar_type_preservation_across_json_round_trip() -> None:
    """Verify bool, int, float, str, None, and mixed flat tuples retain exact runtime types."""
    ref = _sample_ref()
    scalars: tuple[str | int | float | bool | None, ...] = (
        True,
        False,
        1,
        0,
        -42,
        1.0,
        1.5,
        "123",
        None,
    )

    for scalar in scalars:
        expr = Equals(left=ref, right=LiteralValue(value=scalar))
        restored = parse_predicate_json(expr.model_dump_json())
        assert isinstance(restored, Equals)
        assert isinstance(restored.right, LiteralValue)
        assert restored.right.value == scalar
        assert type(restored.right.value) is type(scalar)

    mixed_expr = Equals(left=ref, right=LiteralValue(value=scalars))
    restored_mixed = parse_predicate_json(mixed_expr.model_dump_json())
    assert isinstance(restored_mixed, Equals)
    assert isinstance(restored_mixed.right, LiteralValue)
    assert isinstance(restored_mixed.right.value, tuple)
    assert [type(item) for item in restored_mixed.right.value] == [type(item) for item in scalars]


def test_reject_non_finite_floats_and_invalid_tolerances() -> None:
    """Reject NaN/Infinity in Python and JSON, plus negative/bool/non-finite tolerances."""
    ref = _sample_ref()

    for bad_float in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValidationError):
            LiteralValue(value=bad_float)
        with pytest.raises(ValidationError):
            LiteralValue(value=(1.0, bad_float))
        with pytest.raises(ValidationError):
            InSet(ref=ref, allowed=(bad_float,))
        with pytest.raises(ValidationError):
            Contains(ref=ref, value=bad_float)
        with pytest.raises(ValidationError):
            ApproxEquals(left=ref, right=LiteralValue(value=1.0), abs_tolerance=bad_float)

    for bad_json_const in ("NaN", "Infinity", "-Infinity"):
        payload = json.dumps(
            {
                "node_type": "eq",
                "left": {"node_type": "field_ref", "source_id": "s1", "path": ["x"]},
                "right": {"node_type": "literal", "value": "__CONST__"},
            }
        ).replace('"__CONST__"', bad_json_const)
        with pytest.raises(ContractValidationError) as exc_info:
            parse_predicate_json(payload)
        assert exc_info.value.code == "NON_FINITE_NUMBER"

    with pytest.raises(ValidationError):
        ApproxEquals(left=ref, right=LiteralValue(value=1.0), abs_tolerance=-0.1)
    with pytest.raises(ValidationError):
        ApproxEquals(left=ref, right=LiteralValue(value=1.0), abs_tolerance=True)
    with pytest.raises(ValidationError):
        ApproxEquals(left=ref, right=LiteralValue(value=1.0), abs_tolerance=False)

    zero_int_tol = ApproxEquals(left=ref, right=LiteralValue(value=1.0), abs_tolerance=0)
    assert zero_int_tol.abs_tolerance == 0.0


def test_reject_type_coercion_and_invalid_scalar_containers() -> None:
    """Verify strict typing rejects coercion, dicts, lists in Python, and nested tuples."""
    ref = _sample_ref()

    with pytest.raises(ValidationError):
        StartsWith(ref=ref, prefix=123)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        Compare(op="lt", left=ref, right="10")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        LiteralValue(value={"nested": "dict"})  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        LiteralValue(value=[1, 2])  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        LiteralValue(value=(1, (2, 3)))  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        InSet(ref=ref, allowed=["a", "b"])  # type: ignore[arg-type]

    bad_prefix_json = (
        '{"node_type": "starts_with", '
        '"ref": {"node_type": "field_ref", "source_id": "s1", "path": ["k"]}, '
        '"prefix": 123}'
    )
    bad_dict_json = (
        '{"node_type": "eq", '
        '"left": {"node_type": "field_ref", "source_id": "s1", "path": ["k"]}, '
        '"right": {"node_type": "literal", "value": {"a": 1}}}'
    )
    bad_tol_json = (
        '{"node_type": "approx_eq", '
        '"left": {"node_type": "field_ref", "source_id": "s1", "path": ["k"]}, '
        '"right": {"node_type": "literal", "value": 1.0}, '
        '"abs_tolerance": true}'
    )
    for bad_json in (
        bad_prefix_json,
        '{"node_type": "literal", "value": true}',
        bad_dict_json,
        bad_tol_json,
    ):
        with pytest.raises(ContractValidationError) as exc_info:
            parse_predicate_json(bad_json)
        assert exc_info.value.code == "INVALID_PREDICATE_SCHEMA"


def test_field_ref_source_id_and_path_validation() -> None:
    """Validate safe source_id and path segment allowlists including newline anchoring."""
    valid = FieldRef(
        source_id="db_1-primary.crm:v2",
        path=("_leading", "a-b_1", "z" * 64),
    )
    assert valid.source_id == "db_1-primary.crm:v2"

    max_path = FieldRef(source_id="s1", path=tuple(f"seg_{i}" for i in range(MAX_PATH_SEGMENTS)))
    assert len(max_path.path) == MAX_PATH_SEGMENTS

    bad_sources = (
        "",
        "..",
        "a..b",
        "__sys",
        "bad/src",
        "src\n",
        ".hidden",
        "a b",
        "s" * 129,
    )
    for bad_source in bad_sources:
        with pytest.raises(ValidationError):
            FieldRef(source_id=bad_source, path=("ok",))

    bad_segments = (
        "",
        "__class__",
        "__dict__",
        "__init",
        "a.b",
        "../x",
        "status\n",
        "a b",
        "-leading",
        "x" * 65,
    )
    for bad_segment in bad_segments:
        with pytest.raises(ValidationError):
            FieldRef(source_id="s1", path=(bad_segment,))

    with pytest.raises(ValidationError):
        FieldRef(source_id="s1", path=())
    with pytest.raises(ValidationError):
        FieldRef(source_id="s1", path=tuple(f"seg_{i}" for i in range(MAX_PATH_SEGMENTS + 1)))


def test_measure_predicate_stats_and_static_bounds() -> None:
    """Verify exact iterative depth/node counting and limits on direct construction & JSON."""
    ref = _sample_ref("s1", "k")
    eq = Equals(left=ref, right=LiteralValue(value=1))
    exists = Exists(ref=ref)
    neg = Not(item=exists)
    combined = AllOf(items=(eq, AnyOf(items=(neg, IsNull(ref=ref)))))

    assert PredicateStats(depth=1, node_count=3) == measure_predicate_stats(eq)
    assert PredicateStats(depth=1, node_count=2) == measure_predicate_stats(exists)
    assert PredicateStats(depth=2, node_count=3) == measure_predicate_stats(neg)
    assert PredicateStats(depth=4, node_count=10) == measure_predicate_stats(combined)

    # Exact MAX_PREDICATE_DEPTH == 10 passes; depth == 11 fails in Python and JSON.
    depth_10: PredicateExpr = exists
    for _ in range(MAX_PREDICATE_DEPTH - 1):
        depth_10 = Not(item=depth_10)
    assert measure_predicate_stats(depth_10) == PredicateStats(
        depth=MAX_PREDICATE_DEPTH,
        node_count=MAX_PREDICATE_DEPTH + 1,
    )
    assert parse_predicate_json(depth_10.model_dump_json()) == depth_10

    with pytest.raises(PredicateLimitError) as depth_exc:
        Not(item=depth_10)
    assert depth_exc.value.code == "PREDICATE_DEPTH_EXCEEDED"

    depth_11_json = '{"node_type":"not","item":' + depth_10.model_dump_json() + "}"
    with pytest.raises(PredicateLimitError) as json_depth_exc:
        parse_predicate_json(depth_11_json)
    assert json_depth_exc.value.code == "PREDICATE_DEPTH_EXCEEDED"

    # Exact MAX_PREDICATE_NODES == 100 passes (1 + 33*3 = 100); 101 fails (1 + 32*3 + 2*2 = 101).
    eq_items = tuple(Equals(left=ref, right=LiteralValue(value=i)) for i in range(33))
    exact_100 = AllOf(items=eq_items)
    assert measure_predicate_stats(exact_100) == PredicateStats(
        depth=2,
        node_count=MAX_PREDICATE_NODES,
    )
    assert parse_predicate_json(exact_100.model_dump_json()) == exact_100

    over_101_items: tuple[PredicateExpr, ...] = (*eq_items[:32], exists, IsNull(ref=ref))
    with pytest.raises(PredicateLimitError) as node_exc:
        AnyOf(items=over_101_items)
    assert node_exc.value.code == "PREDICATE_NODE_LIMIT_EXCEEDED"

    over_101_json = json.dumps(
        {
            "node_type": "any_of",
            "items": [item.model_dump() for item in over_101_items],
        }
    )
    with pytest.raises(PredicateLimitError) as json_node_exc:
        parse_predicate_json(over_101_json)
    assert json_node_exc.value.code == "PREDICATE_NODE_LIMIT_EXCEEDED"


def test_custom_bounds_and_invalid_bound_configs() -> None:
    """Verify tightened caller bounds enforce caps and invalid/loosened caps are rejected."""
    ref = _sample_ref("s1", "k")
    expr = Not(item=AllOf(items=(Exists(ref=ref), Exists(ref=ref))))  # depth=3, node_count=6

    assert validate_predicate_bounds(expr, max_depth=3, max_nodes=6) == expr
    assert (
        parse_predicate_json(expr.model_dump_json(), max_bytes=512, max_depth=3, max_nodes=6)
        == expr
    )

    with pytest.raises(PredicateLimitError) as exc_depth:
        validate_predicate_bounds(expr, max_depth=2, max_nodes=10)
    assert exc_depth.value.code == "PREDICATE_DEPTH_EXCEEDED"

    with pytest.raises(PredicateLimitError) as exc_nodes:
        validate_predicate_bounds(expr, max_depth=5, max_nodes=5)
    assert exc_nodes.value.code == "PREDICATE_NODE_LIMIT_EXCEEDED"

    for bad_kw in (
        {"max_depth": 0},
        {"max_depth": MAX_PREDICATE_DEPTH + 1},
        {"max_depth": True},
        {"max_nodes": 0},
        {"max_nodes": MAX_PREDICATE_NODES + 1},
        {"max_nodes": False},
    ):
        with pytest.raises(ContractValidationError) as bound_exc:
            validate_predicate_bounds(expr, **bad_kw)
        assert bound_exc.value.code == "INVALID_PREDICATE_BOUNDS"

    for bad_parse_kw in (
        {"max_bytes": 0},
        {"max_bytes": MAX_CONTRACT_BYTES + 1},
        {"max_bytes": True},
    ):
        with pytest.raises(ContractValidationError) as parse_bound_exc:
            parse_predicate_json(expr.model_dump_json(), **bad_parse_kw)
        assert parse_bound_exc.value.code == "INVALID_PREDICATE_BOUNDS"


def test_dos_bombs_oversized_payloads_and_malformed_json() -> None:
    """Reject 500-level JSON bombs, recursion bombs, oversized UTF-8 payloads, and bad JSON."""
    # 500 nested Not objects (~12 KB, well below 64 KiB byte cap).
    bomb = '{"node_type":"exists","ref":{"node_type":"field_ref","source_id":"s1","path":["k"]}}'
    for _ in range(500):
        bomb = '{"node_type":"not","item":' + bomb + "}"
    assert len(bomb.encode("utf-8")) < MAX_CONTRACT_BYTES

    with pytest.raises(PredicateLimitError) as bomb_exc:
        parse_predicate_json(bomb)
    assert bomb_exc.value.code == "PREDICATE_DEPTH_EXCEEDED"

    # Deeply nested JSON lists must also trigger raw container depth check before Pydantic.
    nested_lists = "1"
    for _ in range(30):
        nested_lists = "[" + nested_lists + "]"
    list_bomb = '{"node_type":"not","extra":' + nested_lists + "}"
    with pytest.raises(PredicateLimitError) as list_bomb_exc:
        parse_predicate_json(list_bomb)
    assert list_bomb_exc.value.code == "PREDICATE_DEPTH_EXCEEDED"

    # Extreme nesting triggering json.loads RecursionError (5000 levels, ~30 KB < 64 KiB).
    extreme_bomb = '{"a":' * 5000 + "1" + "}" * 5000
    assert len(extreme_bomb.encode("utf-8")) < MAX_CONTRACT_BYTES
    with pytest.raises(PredicateLimitError) as rec_exc:
        parse_predicate_json(extreme_bomb)
    assert rec_exc.value.code == "PREDICATE_DEPTH_EXCEEDED"

    # Multi-byte UTF-8 string whose char len <= MAX_CONTRACT_BYTES but bytes > MAX_CONTRACT_BYTES.
    multibyte_str = "\u00e9" * 35000  # 35,000 chars, 70,000 UTF-8 bytes
    assert len(multibyte_str) < MAX_CONTRACT_BYTES
    assert len(multibyte_str.encode("utf-8")) > MAX_CONTRACT_BYTES
    with pytest.raises(PredicateLimitError) as bytes_exc:
        parse_predicate_json(multibyte_str)
    assert bytes_exc.value.code == "PREDICATE_BYTE_LIMIT_EXCEEDED"

    with pytest.raises(ContractValidationError) as utf8_exc:
        parse_predicate_json(b"\xff\xfe\xfd")
    assert utf8_exc.value.code == "INVALID_PREDICATE_ENCODING"

    with pytest.raises(ContractValidationError) as syntax_exc:
        parse_predicate_json("{invalid")
    assert syntax_exc.value.code == "INVALID_PREDICATE_JSON"

    for non_obj in ("[]", '"hi"', "42", "null"):
        with pytest.raises(ContractValidationError) as root_exc:
            parse_predicate_json(non_obj)
        assert root_exc.value.code == "INVALID_PREDICATE_SCHEMA"


def test_length_limits_extra_fields_unknown_nodes_and_immutability() -> None:
    """Verify length caps, extra='forbid', unknown discriminator, and frozen=True."""
    ref = _sample_ref()

    # Exact boundary sizes pass.
    max_str = "a" * MAX_STRING_LENGTH
    assert LiteralValue(value=max_str).value == max_str
    assert StartsWith(ref=ref, prefix=max_str).prefix == max_str
    max_tuple = tuple(range(MAX_SET_SIZE))
    assert len(InSet(ref=ref, allowed=max_tuple).allowed) == MAX_SET_SIZE
    lit_max_tuple = LiteralValue(value=max_tuple)
    assert isinstance(lit_max_tuple.value, tuple)
    assert len(lit_max_tuple.value) == MAX_SET_SIZE

    # Exceeding boundary sizes or violating non-empty minimums fails.
    too_long_str = "a" * (MAX_STRING_LENGTH + 1)
    too_long_tuple = tuple(range(MAX_SET_SIZE + 1))

    with pytest.raises(ValidationError):
        LiteralValue(value=too_long_str)
    with pytest.raises(ValidationError):
        StartsWith(ref=ref, prefix=too_long_str)
    with pytest.raises(ValidationError):
        LiteralValue(value=too_long_tuple)
    with pytest.raises(ValidationError):
        InSet(ref=ref, allowed=too_long_tuple)
    with pytest.raises(ValidationError):
        InSet(ref=ref, allowed=())
    with pytest.raises(ValidationError):
        AllOf(items=())
    with pytest.raises(ValidationError):
        AnyOf(items=())

    # Extra fields and unknown node_type fail.
    with pytest.raises(ValidationError):
        Exists(ref=ref, unexpected="x")  # type: ignore[call-arg]
    with pytest.raises(ContractValidationError) as unknown_exc:
        parse_predicate_json('{"node_type": "regex_eval", "pattern": ".*"}')
    assert unknown_exc.value.code == "INVALID_PREDICATE_SCHEMA"

    # Frozen immutability rejects mutation.
    cmp_node = Compare(op="lt", left=ref, right=LiteralValue(value=10))
    with pytest.raises(ValidationError):
        cmp_node.op = "gt"
    with pytest.raises(ValidationError):
        ref.source_id = "other"


def test_predicates_public_exports_and_json_schema() -> None:
    """Verify agentops.contracts re-exports predicates cleanly and JSON schema builds."""
    expected_predicate_symbols = {
        "MAX_PREDICATE_DEPTH",
        "MAX_PREDICATE_NODES",
        "MAX_PATH_SEGMENTS",
        "MAX_SET_SIZE",
        "MAX_STRING_LENGTH",
        "MAX_CONTRACT_BYTES",
        "SAFE_SEGMENT_RE",
        "SAFE_SOURCE_ID_RE",
        "StrictScalar",
        "FieldRef",
        "LiteralValue",
        "ValueExpr",
        "Equals",
        "NotEquals",
        "Compare",
        "ApproxEquals",
        "Exists",
        "IsNull",
        "InSet",
        "Contains",
        "StartsWith",
        "AllOf",
        "AnyOf",
        "Not",
        "PredicateExpr",
        "PREDICATE_ADAPTER",
        "PredicateStats",
        "measure_predicate_stats",
        "validate_predicate_bounds",
        "parse_predicate_json",
    }

    assert set(predicates.__all__) == expected_predicate_symbols
    assert expected_predicate_symbols <= set(contracts.__all__)
    for name in expected_predicate_symbols:
        assert getattr(contracts, name) is getattr(predicates, name)

    schema = PREDICATE_ADAPTER.json_schema()
    assert "$defs" in schema
    assert "discriminator" in schema
    assert "oneOf" in schema


def test_reject_excessive_integer_literal_json() -> None:
    """Regression test for KI-015: >4300-digit JSON integer raises PredicateLimitError."""
    huge_int_json = (
        '{"node_type":"eq",'
        '"left":{"node_type":"field_ref","source_id":"s1","path":["n"]},'
        '"right":{"node_type":"literal","value":' + ("9" * 5000) + "}}"
    )
    with pytest.raises(PredicateLimitError) as exc_info:
        parse_predicate_json(huge_int_json)
    assert exc_info.value.code == "PREDICATE_INT_LIMIT_EXCEEDED"


def test_reject_duplicate_json_keys() -> None:
    """Regression test for KI-016: duplicate JSON keys fail closed at root and nested objects."""
    root_dup_json = (
        '{"node_type":"exists",'
        '"ref":{"node_type":"field_ref","source_id":"s1","path":["k"]},'
        '"node_type":"is_null"}'
    )
    with pytest.raises(ContractValidationError) as root_exc:
        parse_predicate_json(root_dup_json)
    assert root_exc.value.code == "DUPLICATE_JSON_KEY"

    nested_dup_json = (
        '{"node_type":"exists",'
        '"ref":{"node_type":"field_ref","source_id":"s1","source_id":"s2","path":["k"]}}'
    )
    with pytest.raises(ContractValidationError) as nested_exc:
        parse_predicate_json(nested_dup_json)
    assert nested_exc.value.code == "DUPLICATE_JSON_KEY"
