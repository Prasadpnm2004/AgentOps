"""Multi-seed reproducible benchmark harness and JSON/CSV report writer."""

from __future__ import annotations

import csv
import json
import platform
import sqlite3
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from agentops.benchmark.metrics import (
    StrategyName,
    StrategySummary,
    TrialRecord,
    compute_family_breakdown,
    compute_strategy_summary,
)
from agentops.benchmark.strategies import execute_strategy_trial
from agentops.contracts import SAFE_ID_RE, ContractValidationError
from agentops.simulator import (
    SCENARIO_SET_VERSION,
    build_scenario_suite,
    compute_scenario_set_digest,
)

DEFAULT_SEEDS: tuple[int, ...] = (1, 2, 3, 4, 5)


@dataclass(frozen=True, slots=True)
class BenchmarkReport:
    """Complete machine-readable benchmark run output across splits, strategies, and trials."""

    metadata: dict[str, Any]
    summaries: tuple[StrategySummary, ...]
    family_breakdown: tuple[dict[str, Any], ...]
    trials: tuple[TrialRecord, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize complete benchmark report to a JSON-compatible dictionary."""
        return {
            "metadata": self.metadata,
            "summaries": [s.to_dict() for s in self.summaries],
            "family_breakdown": list(self.family_breakdown),
            "trials": [t.to_dict() for t in self.trials],
        }


def _best_effort_git_commit() -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except Exception:
        return "unknown"
    sha = proc.stdout.strip()
    if proc.returncode == 0 and sha:
        return sha
    return "uncommitted_head"


def run_benchmark(
    *,
    seeds: Sequence[int] = DEFAULT_SEEDS,
    splits: Sequence[Literal["dev", "held_out"]] = ("dev", "held_out"),
    strategies: Sequence[StrategyName] | None = None,
) -> BenchmarkReport:
    """Run deterministic multi-seed benchmark across requested splits and strategies."""
    if not seeds or any(type(s) is not int for s in seeds):
        raise ContractValidationError(
            "seeds must be a non-empty sequence of exact ints",
            code="INVALID_BENCHMARK_CONFIG",
        )
    if not splits or any(sp not in ("dev", "held_out") for sp in splits):
        raise ContractValidationError(
            "splits must be a non-empty sequence of 'dev' and/or 'held_out'",
            code="INVALID_BENCHMARK_CONFIG",
        )

    dedup_splits: list[Literal["dev", "held_out"]] = []
    for sp in splits:
        if sp not in dedup_splits:
            dedup_splits.append(sp)

    active_strategies: tuple[StrategyName, ...] = (
        tuple(StrategyName) if strategies is None else tuple(strategies)
    )
    if not active_strategies or any(not isinstance(st, StrategyName) for st in active_strategies):
        raise ContractValidationError(
            "strategies must be a non-empty sequence of StrategyName values",
            code="INVALID_BENCHMARK_CONFIG",
        )

    digest_by_split: dict[str, dict[str, str]] = {sp: {} for sp in dedup_splits}
    all_trials: list[TrialRecord] = []

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        for sp in dedup_splits:
            for seed in seeds:
                suite = build_scenario_suite(seed=seed, split=sp)
                digest_by_split[sp][str(seed)] = compute_scenario_set_digest(suite)
                for spec in suite:
                    for strat in active_strategies:
                        all_trials.append(execute_strategy_trial(spec, strat, temp_dir=tmp_path))

    summaries: list[StrategySummary] = []
    for sp in dedup_splits:
        c_p50_ms: float | None = None
        if StrategyName.C_DURABLE_NO_VERIFICATION in active_strategies:
            c_summary = compute_strategy_summary(
                all_trials,
                split=sp,
                strategy=StrategyName.C_DURABLE_NO_VERIFICATION,
                baseline_c_p50_ms=None,
            )
            c_p50_ms = c_summary.latency.p50_ms

        for strat in active_strategies:
            summaries.append(
                compute_strategy_summary(
                    all_trials,
                    split=sp,
                    strategy=strat,
                    baseline_c_p50_ms=c_p50_ms,
                )
            )

    breakdown = compute_family_breakdown(all_trials)
    metadata: dict[str, Any] = {
        "scenario_set_version": SCENARIO_SET_VERSION,
        "scenario_set_digest_by_split": digest_by_split,
        "seeds": list(seeds),
        "splits": dedup_splits,
        "strategies": [st.value for st in active_strategies],
        "python_version": platform.python_version(),
        "sqlite_version": sqlite3.sqlite_version,
        "platform": platform.platform(),
        "git_commit": _best_effort_git_commit(),
        "baseline_c_mode": "modeled_in_simulator",
        "latency_percentile_method": "nearest_rank",
        "generated_at_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
    }

    return BenchmarkReport(
        metadata=metadata,
        summaries=tuple(summaries),
        family_breakdown=tuple(breakdown),
        trials=tuple(all_trials),
    )


def _fmt_ratio(val: float | None) -> str:
    return "" if val is None else f"{val:.6f}"


def write_benchmark_artifacts(
    report: BenchmarkReport,
    output_dir: Path,
    *,
    prefix: str = "m8_v1",
) -> tuple[Path, Path]:
    """Persist machine-readable JSON and CSV benchmark artifacts with LF endings."""
    if SAFE_ID_RE.match(prefix) is None or prefix.startswith("__") or ".." in prefix:
        raise ContractValidationError(
            f"Invalid artifact filename prefix: {prefix!r}",
            code="INVALID_BENCHMARK_CONFIG",
        )

    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / f"{prefix}_results.json"
    csv_path = output_dir / f"{prefix}_summary.csv"

    json_text = json.dumps(report.to_dict(), indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    json_path.write_bytes(json_text.encode("utf-8"))

    fieldnames = [
        "split",
        "strategy",
        "baseline_c_mode",
        "total_trials",
        "fcr",
        "fcr_num",
        "fcr_den",
        "fcr_all",
        "vcr",
        "vcr_num",
        "vcr_den",
        "dser",
        "dser_num",
        "dser_den",
        "rsr",
        "rsr_num",
        "rsr_den",
        "urr",
        "urr_num",
        "urr_den",
        "ffr",
        "ffr_num",
        "ffr_den",
        "ir",
        "ir_num",
        "ir_den",
        "escalated_count",
        "mean_evidence_coverage",
        "p50_ms",
        "p95_ms",
        "p99_ms",
        "overhead_vs_c_p50_ms",
    ]

    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        for s in report.summaries:
            writer.writerow(
                {
                    "split": s.split,
                    "strategy": s.strategy.value,
                    "baseline_c_mode": s.baseline_c_mode or "",
                    "total_trials": s.total_trials,
                    "fcr": _fmt_ratio(s.false_completion_rate.value),
                    "fcr_num": s.false_completion_rate.numerator,
                    "fcr_den": s.false_completion_rate.denominator,
                    "fcr_all": _fmt_ratio(s.fcr_over_all_trials.value),
                    "vcr": _fmt_ratio(s.verified_completion_rate.value),
                    "vcr_num": s.verified_completion_rate.numerator,
                    "vcr_den": s.verified_completion_rate.denominator,
                    "dser": _fmt_ratio(s.duplicate_side_effect_rate.value),
                    "dser_num": s.duplicate_side_effect_rate.numerator,
                    "dser_den": s.duplicate_side_effect_rate.denominator,
                    "rsr": _fmt_ratio(s.recovery_success_rate.value),
                    "rsr_num": s.recovery_success_rate.numerator,
                    "rsr_den": s.recovery_success_rate.denominator,
                    "urr": _fmt_ratio(s.unsafe_recovery_rate.value),
                    "urr_num": s.unsafe_recovery_rate.numerator,
                    "urr_den": s.unsafe_recovery_rate.denominator,
                    "ffr": _fmt_ratio(s.false_failure_rate.value),
                    "ffr_num": s.false_failure_rate.numerator,
                    "ffr_den": s.false_failure_rate.denominator,
                    "ir": _fmt_ratio(s.indeterminate_rate.value),
                    "ir_num": s.indeterminate_rate.numerator,
                    "ir_den": s.indeterminate_rate.denominator,
                    "escalated_count": s.escalated_count,
                    "mean_evidence_coverage": f"{s.mean_evidence_coverage:.6f}",
                    "p50_ms": f"{s.latency.p50_ms:.4f}",
                    "p95_ms": f"{s.latency.p95_ms:.4f}",
                    "p99_ms": f"{s.latency.p99_ms:.4f}",
                    "overhead_vs_c_p50_ms": (
                        f"{s.latency_overhead_vs_c_p50_ms:.4f}"
                        if s.latency_overhead_vs_c_p50_ms is not None
                        else ""
                    ),
                }
            )

    return json_path, csv_path


__all__ = [
    "DEFAULT_SEEDS",
    "BenchmarkReport",
    "run_benchmark",
    "write_benchmark_artifacts",
]
