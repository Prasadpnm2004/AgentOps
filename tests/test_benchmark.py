"""Automated tests for M8 benchmark metrics, strategies, ablations, harness, and CLI."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Literal, cast

import pytest

from agentops import benchmark
from agentops.benchmark import (
    DEFAULT_SEEDS,
    BenchmarkReport,
    LatencyStats,
    MetricRatio,
    StrategyName,
    StrategySummary,
    TrialRecord,
    compute_family_breakdown,
    compute_strategy_summary,
    execute_strategy_trial,
    run_benchmark,
    write_benchmark_artifacts,
)
from agentops.benchmark.__main__ import main as cli_main
from agentops.contracts import ContractValidationError
from agentops.simulator import GroundTruthOutcome, GroundTruthSnapshot, ScenarioFamily


def _trial(
    *,
    scenario_id: str,
    family: ScenarioFamily,
    strategy: StrategyName,
    reported_outcome: Literal["COMPLETED", "FAILED", "INDETERMINATE", "COMPENSATED", "ABORTED"],
    final_state: str,
    gt_outcome: GroundTruthOutcome,
    latency_ms: float,
    committed: int = 1,
    expected_max: int = 1,
    compensated: bool = False,
    unauth: bool = False,
    unsafe_retry: bool = False,
    cov: float = 1.0,
    split: Literal["dev", "held_out"] = "dev",
) -> TrialRecord:
    return TrialRecord(
        seed=1,
        split=split,
        scenario_id=scenario_id,
        family=family,
        strategy=strategy,
        reported_outcome=reported_outcome,
        final_state=final_state,
        attempts=1,
        reverify_count=0,
        compensation_attempted=compensated,
        duplicate_suppressed=False,
        evidence_coverage=cov,
        latency_ms=latency_ms,
        ground_truth=GroundTruthSnapshot(
            outcome=gt_outcome,
            committed_side_effects=committed,
            expected_max_side_effects=expected_max,
            primary_tool_calls=1,
            compensation_calls=1 if compensated else 0,
            compensated=compensated,
            unauthorized_action_executed=unauth,
            unsafe_retry_executed=unsafe_retry,
        ),
    )


def test_metrics_formulas_percentiles_zero_denoms_and_breakdown() -> None:
    """Verify exact metric ratios, zero-denom None handling, percentiles, and breakdown."""
    trials = [
        # 1. Verified true positive on LOST_ACK
        _trial(
            scenario_id="s1",
            family=ScenarioFamily.LOST_ACK,
            strategy=StrategyName.D_AGENTOPS,
            reported_outcome="COMPLETED",
            final_state="VERIFIED",
            gt_outcome=GroundTruthOutcome.ACHIEVED,
            latency_ms=10.0,
            cov=1.0,
        ),
        # 2. False completion (COMPLETED when NOT_ACHIEVED + 2 side effects + unsafe retry)
        _trial(
            scenario_id="s2",
            family=ScenarioFamily.FALSE_SUCCESS,
            strategy=StrategyName.D_AGENTOPS,
            reported_outcome="COMPLETED",
            final_state="VERIFIED",
            gt_outcome=GroundTruthOutcome.NOT_ACHIEVED,
            latency_ms=20.0,
            committed=2,
            unsafe_retry=True,
            cov=0.5,
        ),
        # 3. False failure (FAILED when ground truth ACHIEVED + unauthorized)
        _trial(
            scenario_id="s3",
            family=ScenarioFamily.TRANSIENT_FAILURE,
            strategy=StrategyName.D_AGENTOPS,
            reported_outcome="FAILED",
            final_state="FAILED",
            gt_outcome=GroundTruthOutcome.ACHIEVED,
            latency_ms=30.0,
            unauth=True,
            cov=1.0,
        ),
        # 4. Indeterminate escalation on CONTRADICTORY_EVIDENCE
        _trial(
            scenario_id="s4",
            family=ScenarioFamily.CONTRADICTORY_EVIDENCE,
            strategy=StrategyName.D_AGENTOPS,
            reported_outcome="INDETERMINATE",
            final_state="ESCALATED",
            gt_outcome=GroundTruthOutcome.AMBIGUOUS,
            latency_ms=40.0,
            cov=0.0,
        ),
    ]
    summary = compute_strategy_summary(
        trials,
        split="dev",
        strategy=StrategyName.D_AGENTOPS,
        baseline_c_p50_ms=5.0,
    )
    assert isinstance(summary, StrategySummary)
    assert summary.baseline_c_mode is None
    assert summary.total_trials == 4
    assert summary.false_completion_rate == MetricRatio(0.5, 1, 2)
    assert summary.fcr_over_all_trials == MetricRatio(0.25, 1, 4)
    assert summary.verified_completion_rate == MetricRatio(0.5, 1, 2)
    assert summary.duplicate_side_effect_rate == MetricRatio(0.25, 1, 4)
    assert summary.recovery_success_rate == MetricRatio(0.5, 1, 2)
    assert summary.unsafe_recovery_rate == MetricRatio(0.5, 2, 4)
    assert summary.false_failure_rate == MetricRatio(1.0, 1, 1)
    assert summary.indeterminate_rate == MetricRatio(0.25, 1, 4)
    assert summary.escalated_count == 1
    assert summary.mean_evidence_coverage == pytest.approx(0.625)
    assert summary.latency == LatencyStats(p50_ms=20.0, p95_ms=40.0, p99_ms=40.0)
    assert summary.latency_overhead_vs_c_p50_ms == pytest.approx(15.0)
    assert summary.to_dict()["strategy"] == "D_AGENTOPS"
    assert trials[0].to_dict()["ground_truth"]["outcome"] == "ACHIEVED"

    # Zero denominators return None safely without ZeroDivisionError.
    empty_summary = compute_strategy_summary([], split="dev", strategy=StrategyName.A_SELF_REPORT)
    assert empty_summary.false_completion_rate == MetricRatio(None, 0, 0)
    assert empty_summary.verified_completion_rate == MetricRatio(None, 0, 0)
    assert empty_summary.false_failure_rate == MetricRatio(None, 0, 0)
    assert empty_summary.latency == LatencyStats(0.0, 0.0, 0.0)

    breakdown = compute_family_breakdown(trials)
    assert len(breakdown) == 4
    assert [row["family"] for row in breakdown] == [
        "CONTRADICTORY_EVIDENCE",
        "FALSE_SUCCESS",
        "LOST_ACK",
        "TRANSIENT_FAILURE",
    ]


def test_benchmark_two_seeds_reproducible_splits_and_576_trials() -> None:
    """Verify 576-trial run across seeds=(1,2), split isolation, C label, and determinism."""
    r1 = run_benchmark(seeds=(1, 2))
    r2 = run_benchmark(seeds=(1, 2))

    assert isinstance(r1, BenchmarkReport)
    assert len(r1.trials) == 576  # 32 scenarios * 2 seeds * 9 strategies
    assert r1.metadata["baseline_c_mode"] == "modeled_in_simulator"
    assert len(r1.summaries) == 18  # 2 splits * 9 strategies

    dev_digests = r1.metadata["scenario_set_digest_by_split"]["dev"]
    held_digests = r1.metadata["scenario_set_digest_by_split"]["held_out"]
    assert dev_digests != held_digests

    c_summaries = [s for s in r1.summaries if s.strategy == StrategyName.C_DURABLE_NO_VERIFICATION]
    assert {s.baseline_c_mode for s in c_summaries} == {"modeled_in_simulator"}

    # Non-latency summaries must be identical across repeated runs with identical seeds.
    def strip_latency(s: StrategySummary) -> dict[str, Any]:
        d = s.to_dict()
        d.pop("latency")
        d.pop("latency_overhead_vs_c_p50_ms")
        return d

    assert [strip_latency(s) for s in r1.summaries] == [strip_latency(s) for s in r2.summaries]


def test_isolated_ablations_exercise_targeted_mechanisms(tmp_path: Path) -> None:
    """Verify each of the 5 harness-only ablations actually shifts its isolated mechanism."""
    from agentops.simulator import build_scenario_suite

    dev = build_scenario_suite(seed=42, split="dev")
    by_fam = {s.family: s for s in dev}

    # 1. D_NO_REVERIFY skips WAIT_AND_REVERIFY on LOST_ACK (reverify_count == 0).
    t_no_rev = execute_strategy_trial(
        by_fam[ScenarioFamily.LOST_ACK], StrategyName.D_NO_REVERIFY, temp_dir=tmp_path
    )
    assert t_no_rev.reverify_count == 0

    # 2. D_COLLAPSE_UNKNOWN rewrites INDETERMINATE to FAILED on LOST_ACK (retries without reverify).
    t_col_unk = execute_strategy_trial(
        by_fam[ScenarioFamily.LOST_ACK], StrategyName.D_COLLAPSE_UNKNOWN, temp_dir=tmp_path
    )
    assert t_col_unk.reverify_count == 0
    assert t_col_unk.reported_outcome == "COMPLETED"

    # 3. D_NO_FRESHNESS accepts pre-attempt PENDING snapshot on STALE_EVIDENCE (FAILED vs INDET).
    t_fresh_d = execute_strategy_trial(
        by_fam[ScenarioFamily.STALE_EVIDENCE], StrategyName.D_AGENTOPS, temp_dir=tmp_path
    )
    t_no_fresh = execute_strategy_trial(
        by_fam[ScenarioFamily.STALE_EVIDENCE], StrategyName.D_NO_FRESHNESS, temp_dir=tmp_path
    )
    assert t_fresh_d.reported_outcome == "INDETERMINATE"
    assert t_no_fresh.reported_outcome == "FAILED"
    assert t_no_fresh.evidence_coverage == 1.0

    # 4. D_NO_CONFLICT accepts first record on CONTRADICTORY_EVIDENCE -> false COMPLETED.
    t_conf_d = execute_strategy_trial(
        by_fam[ScenarioFamily.CONTRADICTORY_EVIDENCE], StrategyName.D_AGENTOPS, temp_dir=tmp_path
    )
    t_no_conf = execute_strategy_trial(
        by_fam[ScenarioFamily.CONTRADICTORY_EVIDENCE],
        StrategyName.D_NO_CONFLICT,
        temp_dir=tmp_path,
    )
    assert t_conf_d.reported_outcome == "INDETERMINATE"
    assert t_no_conf.reported_outcome == "COMPLETED"

    # 5. D_NO_IDEMPOTENCY fails to suppress DUPLICATE_REQUEST -> 2 committed side effects.
    t_dup_d = execute_strategy_trial(
        by_fam[ScenarioFamily.DUPLICATE_REQUEST], StrategyName.D_AGENTOPS, temp_dir=tmp_path
    )
    t_no_idem = execute_strategy_trial(
        by_fam[ScenarioFamily.DUPLICATE_REQUEST], StrategyName.D_NO_IDEMPOTENCY, temp_dir=tmp_path
    )
    assert t_dup_d.duplicate_suppressed is True
    assert t_dup_d.ground_truth.committed_side_effects == 1
    assert t_no_idem.duplicate_suppressed is False
    assert t_no_idem.ground_truth.committed_side_effects == 2


def test_cli_artifacts_and_validation_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify CLI execution, JSON/CSV artifact validity, invalid configs, and public exports."""
    exit_code = cli_main(
        [
            "--seeds",
            "1",
            "--splits",
            "dev",
            "--output-dir",
            str(tmp_path),
            "--prefix",
            "test_run",
        ]
    )
    assert exit_code == 0
    out_text = capsys.readouterr().out
    assert "Split: dev" in out_text
    assert "modeled_in_simulator" in out_text

    json_file = tmp_path / "test_run_results.json"
    csv_file = tmp_path / "test_run_summary.csv"
    assert json_file.exists() and csv_file.exists()
    assert b"\r\n" not in json_file.read_bytes()
    assert b"\r\n" not in csv_file.read_bytes()

    parsed = json.loads(json_file.read_text(encoding="utf-8"))
    assert len(parsed["summaries"]) == 9
    assert len(parsed["trials"]) == 16 * 9

    with csv_file.open("r", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 9
    c_rows = [r for r in rows if r["strategy"] == "C_DURABLE_NO_VERIFICATION"]
    assert c_rows[0]["baseline_c_mode"] == "modeled_in_simulator"

    # Config validation checks.
    for kwargs in (
        {"seeds": ()},
        {"seeds": (True,)},
        {"splits": ()},
        {"splits": (cast(Any, "train"),)},
        {"strategies": ()},
    ):
        with pytest.raises(ContractValidationError) as cfg_exc:
            run_benchmark(**kwargs)
        assert cfg_exc.value.code == "INVALID_BENCHMARK_CONFIG"

    report = run_benchmark(seeds=(1,), splits=("dev",), strategies=(StrategyName.A_SELF_REPORT,))
    with pytest.raises(ContractValidationError) as pref_exc:
        write_benchmark_artifacts(report, tmp_path, prefix="../bad")
    assert pref_exc.value.code == "INVALID_BENCHMARK_CONFIG"

    expected_exports = {
        "DEFAULT_SEEDS",
        "BenchmarkReport",
        "LatencyStats",
        "MetricRatio",
        "StrategyName",
        "StrategySummary",
        "TrialRecord",
        "compute_family_breakdown",
        "compute_strategy_summary",
        "execute_strategy_trial",
        "run_benchmark",
        "write_benchmark_artifacts",
    }
    assert DEFAULT_SEEDS == (1, 2, 3, 4, 5)
    assert set(benchmark.__all__) == expected_exports
