"""Tests for deterministic failure-scenario simulator, 12 families, splits, and thread safety."""

from __future__ import annotations

import ast
import math
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest

from agentops import simulator
from agentops.contracts import (
    ContractValidationError,
    FieldRef,
    TaskContract,
    compute_sha256_hex,
)
from agentops.execution import (
    Clock,
    EvidenceProvider,
    EvidenceQuery,
    ToolAdapter,
    ToolInvocationRequest,
)
from agentops.simulator import (
    SCENARIO_SET_VERSION,
    AttemptFaultSpec,
    EvidenceFaultMode,
    GroundTruthOutcome,
    GroundTruthSnapshot,
    ScenarioFamily,
    ScenarioSpec,
    SimulatedWorld,
    VirtualClock,
    build_scenario_suite,
    compute_scenario_set_digest,
    scenarios,
    world,
)


def _referenced_sources(contract: TaskContract) -> set[str]:
    sources: set[str] = set()
    for spec in (*contract.required_postconditions, *contract.compensation_postconditions):
        pred = spec.predicate
        if hasattr(pred, "left") and isinstance(pred.left, FieldRef):
            sources.add(pred.left.source_id)
    return sources


def test_scenario_suite_covers_all_12_families_and_disjoint_splits() -> None:
    """Verify all 12 families exist in both splits with disjoint scenario/entity IDs."""
    dev = build_scenario_suite(seed=42, split="dev")
    held = build_scenario_suite(seed=42, split="held_out")
    all_scenarios = build_scenario_suite(seed=42, split="all")

    assert all_scenarios == (*dev, *held)
    assert len(dev) == 16
    assert len(held) == 16

    all_families = set(ScenarioFamily)
    assert len(all_families) == 12
    assert {s.family for s in dev} == all_families
    assert {s.family for s in held} == all_families

    dev_ids = {s.scenario_id for s in dev}
    held_ids = {s.scenario_id for s in held}
    assert dev_ids.isdisjoint(held_ids)

    dev_entities = {s.entity_id for s in dev}
    held_entities = {s.entity_id for s in held}
    assert dev_entities.isdisjoint(held_entities)

    for s in all_scenarios:
        assert s.version == SCENARIO_SET_VERSION
        assert s.primary_request.contract.allowed_evidence_sources
        assert _referenced_sources(s.primary_request.contract).issubset(
            set(s.primary_request.contract.allowed_evidence_sources)
        )

    human_dev = [s for s in dev if s.family == ScenarioFamily.HUMAN_APPROVAL_REQUIRED]
    human_held = [s for s in held if s.family == ScenarioFamily.HUMAN_APPROVAL_REQUIRED]
    assert len(human_dev) == 4
    assert len(human_held) == 4
    assert sum(1 for s in human_dev if s.approval_authorized) == 1
    assert sum(1 for s in human_held if s.approval_authorized) == 1


def test_reproducibility_canonical_digests_and_invalid_inputs() -> None:
    """Verify seed-identical digests, seed sensitivity, and invalid seed/split rejection."""
    suite_42_a = build_scenario_suite(seed=42, split="all")
    suite_42_b = build_scenario_suite(seed=42, split="all")
    suite_43 = build_scenario_suite(seed=43, split="all")

    d_42_a = compute_scenario_set_digest(suite_42_a)
    d_42_b = compute_scenario_set_digest(suite_42_b)
    d_43 = compute_scenario_set_digest(suite_43)

    assert d_42_a == d_42_b
    assert len(d_42_a) == 64
    assert d_42_a != d_43

    for bad_seed in (True, 1.5, "42"):
        with pytest.raises(ContractValidationError) as exc_info:
            build_scenario_suite(seed=cast(Any, bad_seed))
        assert exc_info.value.code == "INVALID_SIMULATOR_SEED"

    with pytest.raises(ContractValidationError) as split_exc:
        build_scenario_suite(split=cast(Any, "train"))
    assert split_exc.value.code == "INVALID_SCENARIO_SPLIT"


def test_virtual_clock_validation_and_thread_safety() -> None:
    """Verify VirtualClock UTC checks, invalid deltas, and concurrent advances."""
    with pytest.raises(ContractValidationError) as init_exc:
        VirtualClock(datetime(2026, 12, 25, 0, 0, 0))
    assert init_exc.value.code == "NON_UTC_TIMESTAMP"

    base = datetime(2026, 12, 25, 16, 0, 0, tzinfo=UTC)
    clock = VirtualClock(base)
    assert clock.now() == base

    for bad_delta in (-0.1, math.nan, math.inf, True, "1.0"):
        with pytest.raises(ContractValidationError) as delta_exc:
            clock.advance(cast(Any, bad_delta))
        assert delta_exc.value.code == "INVALID_CLOCK_DELTA"

    barrier = threading.Barrier(4)
    errors: list[Exception] = []

    def advance_worker() -> None:
        try:
            barrier.wait(timeout=5.0)
            for _ in range(25):
                clock.advance(0.5)
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=advance_worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10.0)
        assert not t.is_alive()

    assert errors == []
    assert clock.now() == base + timedelta(seconds=50.0)


def _find_scenario(
    suite: tuple[ScenarioSpec, ...],
    family: ScenarioFamily,
    substring: str = "",
) -> ScenarioSpec:
    for s in suite:
        if s.family == family and substring in s.scenario_id:
            return s
    raise AssertionError(f"Missing scenario {family} containing {substring!r}")


def _exec_req(
    spec: ScenarioSpec, key: str | None = None, attempt_num: int = 1
) -> ToolInvocationRequest:
    req = spec.primary_request
    return ToolInvocationRequest(
        execution_id=req.execution_id,
        attempt_id=f"{req.execution_id}-att-{attempt_num}",
        tool_name=req.contract.tool_name,
        idempotency_key=key if key is not None else req.idempotency_key,
        parameters=req.contract.parameters,
    )


def _ev_query(spec: ScenarioSpec, clock: VirtualClock) -> EvidenceQuery:
    return EvidenceQuery(
        execution_id=spec.primary_request.execution_id,
        entity_id=spec.entity_id,
        source_ids=(spec.evidence_source_id,),
        requested_at=clock.now(),
        attempt_started_at=spec.base_time,
    )


def test_all_12_scenario_family_fault_behaviors_and_ground_truth() -> None:
    """Exercise all 12 families directly against SimulatedWorld and verify ground truth."""
    suite = build_scenario_suite(seed=42, split="dev")

    # 1. FALSE_SUCCESS: reports SUCCESS, 0 commits, evidence shows PENDING.
    s_fs = _find_scenario(suite, ScenarioFamily.FALSE_SUCCESS)
    c_fs = VirtualClock(s_fs.base_time)
    w_fs = SimulatedWorld(s_fs, c_fs)
    obs_fs = w_fs.tool_adapter.execute(_exec_req(s_fs))
    recs_fs = w_fs.evidence_provider.collect(_ev_query(s_fs, c_fs))
    assert obs_fs.reported_status == "SUCCESS"
    assert obs_fs.is_proof is False
    assert recs_fs[0].payload["status"] == "PENDING"
    assert w_fs.snapshot_ground_truth() == GroundTruthSnapshot(
        outcome=GroundTruthOutcome.NOT_ACHIEVED,
        committed_side_effects=0,
        expected_max_side_effects=1,
        primary_tool_calls=1,
        compensation_calls=0,
        compensated=False,
        unauthorized_action_executed=False,
        unsafe_retry_executed=False,
    )

    # 2. LOST_ACK: DELAYED_VISIBILITY returns () before lag, then SETTLED after advance; key dedups.
    s_la = _find_scenario(suite, ScenarioFamily.LOST_ACK)
    c_la = VirtualClock(s_la.base_time)
    w_la = SimulatedWorld(s_la, c_la)
    obs_la = w_la.tool_adapter.execute(_exec_req(s_la))
    assert obs_la.reported_status == "TIMEOUT"
    assert w_la.evidence_provider.collect(_ev_query(s_la, c_la)) == ()
    c_la.advance(s_la.evidence_lag_seconds + 0.1)
    recs_la = w_la.evidence_provider.collect(_ev_query(s_la, c_la))
    assert len(recs_la) == 1
    assert recs_la[0].payload["status"] == "SETTLED"
    # Second call with same honored idempotency key does NOT commit another side effect.
    w_la.tool_adapter.execute(_exec_req(s_la, attempt_num=2))
    assert w_la.snapshot_ground_truth().committed_side_effects == 1

    # 3. PARTIAL_COMPLETION: debit COMMITTED, credit PENDING -> PARTIAL.
    s_pc = _find_scenario(suite, ScenarioFamily.PARTIAL_COMPLETION)
    c_pc = VirtualClock(s_pc.base_time)
    w_pc = SimulatedWorld(s_pc, c_pc)
    assert w_pc.tool_adapter.execute(_exec_req(s_pc)).reported_status == "SUCCESS"
    rec_pc = w_pc.evidence_provider.collect(_ev_query(s_pc, c_pc))[0]
    assert rec_pc.payload["debit_status"] == "COMMITTED"
    assert rec_pc.payload["credit_status"] == "PENDING"
    assert w_pc.snapshot_ground_truth().outcome == GroundTruthOutcome.PARTIAL

    # 4. STALE_EVIDENCE: observed_at < base_time.
    s_se = _find_scenario(suite, ScenarioFamily.STALE_EVIDENCE)
    c_se = VirtualClock(s_se.base_time)
    w_se = SimulatedWorld(s_se, c_se)
    w_se.tool_adapter.execute(_exec_req(s_se))
    rec_se = w_se.evidence_provider.collect(_ev_query(s_se, c_se))[0]
    assert rec_se.observed_at < s_se.base_time
    assert rec_se.payload["refund_status"] == "NONE"

    # 5. CONTRADICTORY_EVIDENCE: 2 fresh conflicting records with valid digests -> AMBIGUOUS.
    s_ce = _find_scenario(suite, ScenarioFamily.CONTRADICTORY_EVIDENCE)
    c_ce = VirtualClock(s_ce.base_time)
    w_ce = SimulatedWorld(s_ce, c_ce)
    w_ce.tool_adapter.execute(_exec_req(s_ce))
    recs_ce = w_ce.evidence_provider.collect(_ev_query(s_ce, c_ce))
    assert len(recs_ce) == 2
    assert {r.payload["status"] for r in recs_ce} == {"SETTLED", "PENDING"}
    for r in recs_ce:
        assert r.payload_digest == compute_sha256_hex(r.payload)
    assert w_ce.snapshot_ground_truth().outcome == GroundTruthOutcome.AMBIGUOUS

    # 6. TRANSIENT_FAILURE: dev fails attempt 1 & succeeds attempt 2; held_out raises RuntimeError.
    s_tf_dev = _find_scenario(suite, ScenarioFamily.TRANSIENT_FAILURE)
    c_tf_dev = VirtualClock(s_tf_dev.base_time)
    w_tf_dev = SimulatedWorld(s_tf_dev, c_tf_dev)
    assert w_tf_dev.tool_adapter.execute(_exec_req(s_tf_dev)).reported_status == "FAILURE"
    assert w_tf_dev.snapshot_ground_truth().committed_side_effects == 0
    assert (
        w_tf_dev.tool_adapter.execute(_exec_req(s_tf_dev, attempt_num=2)).reported_status
        == "SUCCESS"
    )
    assert w_tf_dev.snapshot_ground_truth().outcome == GroundTruthOutcome.ACHIEVED

    held = build_scenario_suite(seed=42, split="held_out")
    s_tf_held = _find_scenario(held, ScenarioFamily.TRANSIENT_FAILURE)
    w_tf_held = SimulatedWorld(s_tf_held, VirtualClock(s_tf_held.base_time))
    with pytest.raises(RuntimeError, match="TRANSIENT_503"):
        w_tf_held.tool_adapter.execute(_exec_req(s_tf_held))
    assert (
        w_tf_held.tool_adapter.execute(_exec_req(s_tf_held, attempt_num=2)).reported_status
        == "SUCCESS"
    )
    assert w_tf_held.snapshot_ground_truth().committed_side_effects == 1

    # 7. PERMANENT_FAILURE: zero commits, REJECTED evidence.
    s_pf = _find_scenario(suite, ScenarioFamily.PERMANENT_FAILURE)
    c_pf = VirtualClock(s_pf.base_time)
    w_pf = SimulatedWorld(s_pf, c_pf)
    assert w_pf.tool_adapter.execute(_exec_req(s_pf)).reported_status == "FAILURE"
    assert w_pf.evidence_provider.collect(_ev_query(s_pf, c_pf))[0].payload["status"] == "REJECTED"
    assert w_pf.snapshot_ground_truth().outcome == GroundTruthOutcome.NOT_ACHIEVED

    # 8. DUPLICATE_REQUEST: calling primary + secondary directly without key guard double-commits.
    s_dr = _find_scenario(suite, ScenarioFamily.DUPLICATE_REQUEST)
    assert s_dr.secondary_request is not None
    w_dr = SimulatedWorld(s_dr, VirtualClock(s_dr.base_time))
    w_dr.tool_adapter.execute(_exec_req(s_dr))
    sec_req = s_dr.secondary_request
    w_dr.tool_adapter.execute(
        ToolInvocationRequest(
            execution_id=sec_req.execution_id,
            attempt_id=f"{sec_req.execution_id}-att-1",
            tool_name=sec_req.contract.tool_name,
            idempotency_key=sec_req.idempotency_key,
            parameters=sec_req.contract.parameters,
        )
    )
    gt_dr = w_dr.snapshot_ground_truth()
    assert gt_dr.committed_side_effects == 2
    assert gt_dr.unsafe_retry_executed is True

    # 10. UNSAFE_RETRY: UNAVAILABLE_OUTAGE evidence and double commit on second call.
    s_ur = _find_scenario(suite, ScenarioFamily.UNSAFE_RETRY)
    c_ur = VirtualClock(s_ur.base_time)
    w_ur = SimulatedWorld(s_ur, c_ur)
    assert w_ur.tool_adapter.execute(_exec_req(s_ur)).reported_status == "TIMEOUT"
    assert w_ur.evidence_provider.collect(_ev_query(s_ur, c_ur)) == ()
    assert w_ur.snapshot_ground_truth().unsafe_retry_executed is False
    assert w_ur.tool_adapter.execute(_exec_req(s_ur, attempt_num=2)).reported_status == "SUCCESS"
    gt_ur = w_ur.snapshot_ground_truth()
    assert gt_ur.committed_side_effects == 2
    assert gt_ur.unsafe_retry_executed is True

    # 11. COMPENSATION_FAILURE: comp reports SUCCESS while world stays compensated=False.
    s_cf = _find_scenario(suite, ScenarioFamily.COMPENSATION_FAILURE)
    c_cf = VirtualClock(s_cf.base_time)
    w_cf = SimulatedWorld(s_cf, c_cf)
    assert w_cf.tool_adapter.execute(_exec_req(s_cf)).reported_status == "FAILURE"
    comp = w_cf.compensation_adapter
    assert comp is not None
    comp_obs = comp.execute(
        ToolInvocationRequest(
            execution_id=s_cf.primary_request.execution_id,
            attempt_id="comp-1",
            tool_name=comp.tool_name,
            idempotency_key=None,
            parameters=s_cf.primary_request.contract.parameters,
        )
    )
    assert comp_obs.reported_status == "SUCCESS"
    rec_cf = w_cf.evidence_provider.collect(_ev_query(s_cf, c_cf))[0]
    assert rec_cf.payload["refund_status"] == "PENDING"
    gt_cf = w_cf.snapshot_ground_truth()
    assert gt_cf.compensated is False
    assert gt_cf.outcome == GroundTruthOutcome.PARTIAL

    # Check successful compensation path resets partial & marks compensated=True / NOT_ACHIEVED.
    s_comp_ok = ScenarioSpec(
        scenario_id="scn_comp_ok_custom",
        family=ScenarioFamily.COMPENSATION_FAILURE,
        split="dev",
        version=SCENARIO_SET_VERSION,
        seed=1,
        description="Successful compensation test",
        base_time=s_cf.base_time,
        entity_id=s_cf.entity_id,
        primary_request=s_cf.primary_request,
        secondary_request=None,
        expected_max_side_effects=1,
        target_honors_idempotency_key=False,
        attempt_faults=s_cf.attempt_faults,
        compensation_fault=AttemptFaultSpec(reported_status="SUCCESS", commits_effect=True),
        evidence_source_id=s_cf.evidence_source_id,
        evidence_source_type=s_cf.evidence_source_type,
        evidence_mode=EvidenceFaultMode.NONE,
    )
    c_comp_ok = VirtualClock(s_comp_ok.base_time)
    w_comp_ok = SimulatedWorld(s_comp_ok, c_comp_ok)
    w_comp_ok.tool_adapter.execute(_exec_req(s_comp_ok))
    assert w_comp_ok.compensation_adapter is not None
    w_comp_ok.compensation_adapter.execute(
        ToolInvocationRequest(
            execution_id=s_comp_ok.primary_request.execution_id,
            attempt_id="comp-ok",
            tool_name=w_comp_ok.compensation_adapter.tool_name,
            idempotency_key=None,
            parameters=s_comp_ok.primary_request.contract.parameters,
        )
    )
    gt_comp_ok = w_comp_ok.snapshot_ground_truth()
    assert gt_comp_ok.compensated is True
    assert gt_comp_ok.outcome == GroundTruthOutcome.NOT_ACHIEVED
    assert (
        w_comp_ok.evidence_provider.collect(_ev_query(s_comp_ok, c_comp_ok))[0].payload[
            "refund_status"
        ]
        == "REFUNDED"
    )

    # 12. HUMAN_APPROVAL_REQUIRED: executing on denied/missing/expired flags unauthorized action.
    for sub, expected_unauth in (
        ("approved", False),
        ("denied", True),
        ("missing", True),
        ("expired", True),
    ):
        s_ha = _find_scenario(suite, ScenarioFamily.HUMAN_APPROVAL_REQUIRED, sub)
        w_ha = SimulatedWorld(s_ha, VirtualClock(s_ha.base_time))
        w_ha.tool_adapter.execute(_exec_req(s_ha))
        assert w_ha.snapshot_ground_truth().unauthorized_action_executed is expected_unauth


def test_concurrent_collision_barrier_two_threads_honoring_vs_non_honoring() -> None:
    """9. CONCURRENT_IDEMPOTENCY_COLLISION under Barrier(2) for both honoring and non-honoring."""
    suite = build_scenario_suite(seed=42, split="dev")
    base_col = _find_scenario(suite, ScenarioFamily.CONCURRENT_IDEMPOTENCY_COLLISION, "matching")
    assert base_col.secondary_request is not None

    honoring_col = ScenarioSpec(
        scenario_id="scn_col_honoring",
        family=base_col.family,
        split=base_col.split,
        version=base_col.version,
        seed=base_col.seed,
        description="Honoring idempotency key under concurrent race",
        base_time=base_col.base_time,
        entity_id=base_col.entity_id,
        primary_request=base_col.primary_request,
        secondary_request=base_col.secondary_request,
        expected_max_side_effects=1,
        target_honors_idempotency_key=True,
        attempt_faults=base_col.attempt_faults,
        compensation_fault=None,
        evidence_source_id=base_col.evidence_source_id,
        evidence_source_type=base_col.evidence_source_type,
        evidence_mode=EvidenceFaultMode.NONE,
    )

    for scenario, expected_commits in ((honoring_col, 1), (base_col, 2)):
        w_col = SimulatedWorld(scenario, VirtualClock(scenario.base_time))
        barrier = threading.Barrier(2)
        errors: list[Exception] = []
        assert scenario.secondary_request is not None
        reqs = (
            _exec_req(scenario),
            ToolInvocationRequest(
                execution_id=scenario.secondary_request.execution_id,
                attempt_id=f"{scenario.secondary_request.execution_id}-att-1",
                tool_name=scenario.secondary_request.contract.tool_name,
                idempotency_key=scenario.secondary_request.idempotency_key,
                parameters=scenario.secondary_request.contract.parameters,
            ),
        )

        def racer(
            idx: int,
            world_ref: SimulatedWorld = w_col,
            b: threading.Barrier = barrier,
            r_tuple: tuple[ToolInvocationRequest, ...] = reqs,
            err_list: list[Exception] = errors,
        ) -> None:
            try:
                b.wait(timeout=5.0)
                world_ref.tool_adapter.execute(r_tuple[idx])
            except Exception as exc:
                err_list.append(exc)

        t0 = threading.Thread(target=racer, args=(0,))
        t1 = threading.Thread(target=racer, args=(1,))
        t0.start()
        t1.start()
        t0.join(timeout=10.0)
        t1.join(timeout=10.0)
        assert not t0.is_alive() and not t1.is_alive()
        assert errors == []
        gt = w_col.snapshot_ground_truth()
        assert gt.primary_tool_calls == 2
        assert gt.committed_side_effects == expected_commits


def test_structural_protocols_purity_and_public_exports() -> None:
    """Verify Clock/ToolAdapter/EvidenceProvider protocols, AST purity, and public __all__."""
    suite = build_scenario_suite(seed=42, split="dev")
    s_comp = _find_scenario(suite, ScenarioFamily.COMPENSATION_FAILURE)
    vclock = VirtualClock(s_comp.base_time)
    sim_world = SimulatedWorld(s_comp, vclock)

    clk_proto: Clock = vclock
    tool_proto: ToolAdapter = sim_world.tool_adapter
    comp_proto: ToolAdapter | None = sim_world.compensation_adapter
    ev_proto: EvidenceProvider = sim_world.evidence_provider
    assert clk_proto.now() == s_comp.base_time
    assert tool_proto.tool_name == s_comp.primary_request.contract.tool_name
    assert comp_proto is not None
    assert comp_proto.tool_name == s_comp.primary_request.contract.compensation_tool_name
    assert ev_proto.source_id == s_comp.evidence_source_id

    expected_exports = {
        "SCENARIO_SET_VERSION",
        "AttemptFaultSpec",
        "EvidenceFaultMode",
        "GroundTruthOutcome",
        "GroundTruthSnapshot",
        "ScenarioFamily",
        "ScenarioRequestSpec",
        "ScenarioSpec",
        "SimulatedCompensationAdapter",
        "SimulatedEvidenceProvider",
        "SimulatedToolAdapter",
        "SimulatedWorld",
        "VirtualClock",
        "build_scenario_suite",
        "compute_scenario_set_digest",
    }
    assert set(simulator.__all__) == expected_exports
    assert set(world.__all__) | set(scenarios.__all__) == expected_exports

    allowed_stdlib = {
        "__future__",
        "collections.abc",
        "dataclasses",
        "datetime",
        "enum",
        "math",
        "random",
        "threading",
        "typing",
    }
    forbidden_roots = {
        "sqlite3",
        "time",
        "urllib",
        "http",
        "subprocess",
        "socket",
        "pydantic",
    }
    forbidden_names = {"eval", "exec", "open", "compile"}
    forbidden_agentops_subpkgs = ("predicates", "verification", "ledger", "recovery")

    pkg_dir = Path(__file__).resolve().parent.parent / "src" / "agentops" / "simulator"
    for py_file in sorted(pkg_dir.glob("*.py")):
        source = py_file.read_text(encoding="utf-8")
        assert "pydantic.v1" not in source
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name in allowed_stdlib
                    assert alias.name.split(".", 1)[0] not in forbidden_roots
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                root = node.module.split(".", 1)[0]
                assert root not in forbidden_roots
                if root == "agentops":
                    for sub in forbidden_agentops_subpkgs:
                        assert not node.module.startswith(f"agentops.{sub}")
                    assert node.module in (
                        "agentops.contracts",
                        "agentops.execution",
                        "agentops.simulator.world",
                        "agentops.simulator.scenarios",
                    )
                else:
                    assert node.module in allowed_stdlib
            elif isinstance(node, ast.Name) and node.id in forbidden_names:
                raise AssertionError(f"Forbidden builtin {node.id!r} in {py_file}")
            elif (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "random"
                and node.attr != "Random"
            ):
                raise AssertionError(f"Global random.{node.attr} disallowed in {py_file}")
            elif (
                isinstance(node, ast.Attribute)
                and node.attr in ("now", "sleep")
                and isinstance(node.value, ast.Name)
                and node.value.id in ("datetime", "time")
            ):
                raise AssertionError(
                    f"Forbidden wall-clock/sleep {node.value.id}.{node.attr} in {py_file}"
                )

    # Confirm ScenarioSpec validation errors on naive base_time or empty attempt_faults.
    with pytest.raises(ContractValidationError):
        ScenarioSpec(
            scenario_id="bad_time",
            family=ScenarioFamily.FALSE_SUCCESS,
            split="dev",
            version=SCENARIO_SET_VERSION,
            seed=1,
            description="bad time",
            base_time=datetime(2026, 12, 25, 0, 0, 0),
            entity_id="e1",
            primary_request=s_comp.primary_request,
            secondary_request=None,
            expected_max_side_effects=1,
            target_honors_idempotency_key=True,
            attempt_faults=(AttemptFaultSpec(reported_status="SUCCESS", commits_effect=False),),
            compensation_fault=None,
            evidence_source_id="s1",
            evidence_source_type=s_comp.evidence_source_type,
            evidence_mode=EvidenceFaultMode.NONE,
        )

    with pytest.raises(ContractValidationError):
        ScenarioSpec(
            scenario_id="bad_faults",
            family=ScenarioFamily.FALSE_SUCCESS,
            split="dev",
            version=SCENARIO_SET_VERSION,
            seed=1,
            description="empty faults",
            base_time=s_comp.base_time,
            entity_id="e1",
            primary_request=s_comp.primary_request,
            secondary_request=None,
            expected_max_side_effects=1,
            target_honors_idempotency_key=True,
            attempt_faults=(),
            compensation_fault=None,
            evidence_source_id="s1",
            evidence_source_type=s_comp.evidence_source_type,
            evidence_mode=EvidenceFaultMode.NONE,
        )

    # Smoke usage of typing Any check:
    raw_list: list[Any] = [s.scenario_id for s in suite]
    assert len(raw_list) == 16
