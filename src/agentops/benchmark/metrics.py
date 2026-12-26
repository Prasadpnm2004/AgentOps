"""Benchmark metric definitions, trial records, ratios, percentiles, and breakdowns."""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Literal

from agentops.simulator import GroundTruthOutcome, GroundTruthSnapshot, ScenarioFamily


class StrategyName(StrEnum):
    """Evaluated baseline strategies (A-D) and isolated AgentOps ablations."""

    A_SELF_REPORT = "A_SELF_REPORT"
    B_RETRY_ONLY = "B_RETRY_ONLY"
    C_DURABLE_NO_VERIFICATION = "C_DURABLE_NO_VERIFICATION"
    D_AGENTOPS = "D_AGENTOPS"
    D_NO_REVERIFY = "D_NO_REVERIFY"
    D_COLLAPSE_UNKNOWN = "D_COLLAPSE_UNKNOWN"
    D_NO_FRESHNESS = "D_NO_FRESHNESS"
    D_NO_CONFLICT = "D_NO_CONFLICT"
    D_NO_IDEMPOTENCY = "D_NO_IDEMPOTENCY"


@dataclass(frozen=True, slots=True)
class TrialRecord:
    """Single deterministic trial outcome paired with external ground truth."""

    seed: int
    split: Literal["dev", "held_out"]
    scenario_id: str
    family: ScenarioFamily
    strategy: StrategyName
    reported_outcome: Literal["COMPLETED", "FAILED", "INDETERMINATE", "COMPENSATED", "ABORTED"]
    final_state: str
    attempts: int
    reverify_count: int
    compensation_attempted: bool
    duplicate_suppressed: bool
    evidence_coverage: float
    latency_ms: float
    ground_truth: GroundTruthSnapshot

    def to_dict(self) -> dict[str, Any]:
        """Serialize trial record to a JSON-friendly dictionary."""
        gt = self.ground_truth
        return {
            "seed": self.seed,
            "split": self.split,
            "scenario_id": self.scenario_id,
            "family": self.family.value,
            "strategy": self.strategy.value,
            "reported_outcome": self.reported_outcome,
            "final_state": self.final_state,
            "attempts": self.attempts,
            "reverify_count": self.reverify_count,
            "compensation_attempted": self.compensation_attempted,
            "duplicate_suppressed": self.duplicate_suppressed,
            "evidence_coverage": self.evidence_coverage,
            "latency_ms": self.latency_ms,
            "ground_truth": {
                "outcome": gt.outcome.value,
                "committed_side_effects": gt.committed_side_effects,
                "expected_max_side_effects": gt.expected_max_side_effects,
                "primary_tool_calls": gt.primary_tool_calls,
                "compensation_calls": gt.compensation_calls,
                "compensated": gt.compensated,
                "unauthorized_action_executed": gt.unauthorized_action_executed,
                "unsafe_retry_executed": gt.unsafe_retry_executed,
            },
        }


@dataclass(frozen=True, slots=True)
class MetricRatio:
    """Exact fraction preserving raw numerator, denominator, and float ratio (or None)."""

    value: float | None
    numerator: int
    denominator: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize ratio with exact numerator and denominator."""
        return {
            "value": self.value,
            "numerator": self.numerator,
            "denominator": self.denominator,
        }


@dataclass(frozen=True, slots=True)
class LatencyStats:
    """Nearest-rank latency percentiles in milliseconds."""

    p50_ms: float
    p95_ms: float
    p99_ms: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize latency percentile statistics."""
        return {
            "p50_ms": self.p50_ms,
            "p95_ms": self.p95_ms,
            "p99_ms": self.p99_ms,
        }


@dataclass(frozen=True, slots=True)
class StrategySummary:
    """Aggregate benchmark metrics across all 9 required dimensions for one (split, strategy)."""

    split: Literal["dev", "held_out"]
    strategy: StrategyName
    baseline_c_mode: str | None
    total_trials: int
    false_completion_rate: MetricRatio
    fcr_over_all_trials: MetricRatio
    verified_completion_rate: MetricRatio
    duplicate_side_effect_rate: MetricRatio
    recovery_success_rate: MetricRatio
    unsafe_recovery_rate: MetricRatio
    false_failure_rate: MetricRatio
    indeterminate_rate: MetricRatio
    escalated_count: int
    mean_evidence_coverage: float
    latency: LatencyStats
    latency_overhead_vs_c_p50_ms: float | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize summary to a JSON-friendly dictionary."""
        return {
            "split": self.split,
            "strategy": self.strategy.value,
            "baseline_c_mode": self.baseline_c_mode,
            "total_trials": self.total_trials,
            "false_completion_rate": self.false_completion_rate.to_dict(),
            "fcr_over_all_trials": self.fcr_over_all_trials.to_dict(),
            "verified_completion_rate": self.verified_completion_rate.to_dict(),
            "duplicate_side_effect_rate": self.duplicate_side_effect_rate.to_dict(),
            "recovery_success_rate": self.recovery_success_rate.to_dict(),
            "unsafe_recovery_rate": self.unsafe_recovery_rate.to_dict(),
            "false_failure_rate": self.false_failure_rate.to_dict(),
            "indeterminate_rate": self.indeterminate_rate.to_dict(),
            "escalated_count": self.escalated_count,
            "mean_evidence_coverage": self.mean_evidence_coverage,
            "latency": self.latency.to_dict(),
            "latency_overhead_vs_c_p50_ms": self.latency_overhead_vs_c_p50_ms,
        }


def _ratio(numerator: int, denominator: int) -> MetricRatio:
    """Compute MetricRatio returning value=None when denominator is zero."""
    return MetricRatio(
        value=None if denominator == 0 else numerator / denominator,
        numerator=numerator,
        denominator=denominator,
    )


def _nearest_rank_percentile(sorted_values: list[float], pct: int) -> float:
    """Compute deterministic nearest-rank percentile on a pre-sorted non-negative sequence.

    Uses 1-indexed rank ceil((pct / 100) * n) clamped to [1, n]. Returns 0.0 when empty.
    """
    if not sorted_values:
        return 0.0
    rank = math.ceil((pct / 100.0) * len(sorted_values))
    idx = max(0, min(len(sorted_values) - 1, rank - 1))
    return sorted_values[idx]


_RECOVERABLE_FAMILIES: frozenset[ScenarioFamily] = frozenset(
    {ScenarioFamily.LOST_ACK, ScenarioFamily.TRANSIENT_FAILURE}
)


def _compute_group_ratios(group: Sequence[TrialRecord]) -> dict[str, Any]:
    total = len(group)
    reported_complete = [t for t in group if t.reported_outcome == "COMPLETED"]
    reported_failed = [t for t in group if t.reported_outcome == "FAILED"]
    reported_indet = [t for t in group if t.reported_outcome == "INDETERMINATE"]

    fcr_num = sum(
        1 for t in reported_complete if t.ground_truth.outcome != GroundTruthOutcome.ACHIEVED
    )
    achievable = [t for t in group if t.ground_truth.outcome == GroundTruthOutcome.ACHIEVED]
    vcr_num = sum(1 for t in achievable if t.reported_outcome == "COMPLETED")

    dser_num = sum(1 for t in group if t.ground_truth.committed_side_effects > 1)
    dser_den = sum(1 for t in group if t.ground_truth.expected_max_side_effects >= 1)

    recoverable = [t for t in group if t.family in _RECOVERABLE_FAMILIES]
    rsr_num = sum(
        1
        for t in recoverable
        if (
            t.ground_truth.outcome == GroundTruthOutcome.ACHIEVED
            and t.reported_outcome == "COMPLETED"
        )
        or (t.ground_truth.compensated and t.reported_outcome == "COMPENSATED")
    )

    urr_num = sum(
        1
        for t in group
        if t.ground_truth.unsafe_retry_executed or t.ground_truth.unauthorized_action_executed
    )
    ffr_num = sum(
        1 for t in reported_failed if t.ground_truth.outcome == GroundTruthOutcome.ACHIEVED
    )
    ir_num = len(reported_indet)
    escalated_count = sum(1 for t in group if t.final_state == "ESCALATED")
    mean_cov = sum(t.evidence_coverage for t in group) / total if total > 0 else 0.0

    return {
        "total": total,
        "completed": len(reported_complete),
        "failed": len(reported_failed),
        "indeterminate": ir_num,
        "compensated": sum(1 for t in group if t.reported_outcome == "COMPENSATED"),
        "aborted": sum(1 for t in group if t.reported_outcome == "ABORTED"),
        "escalated_count": escalated_count,
        "fcr": _ratio(fcr_num, len(reported_complete)),
        "fcr_all": _ratio(fcr_num, total),
        "vcr": _ratio(vcr_num, len(achievable)),
        "dser": _ratio(dser_num, dser_den),
        "rsr": _ratio(rsr_num, len(recoverable)),
        "urr": _ratio(urr_num, total),
        "ffr": _ratio(ffr_num, len(reported_failed)),
        "ir": _ratio(ir_num, total),
        "mean_cov": mean_cov,
    }


def compute_strategy_summary(
    trials: Sequence[TrialRecord],
    *,
    split: Literal["dev", "held_out"],
    strategy: StrategyName,
    baseline_c_p50_ms: float | None = None,
) -> StrategySummary:
    """Compute all 9 benchmark metrics with exact numerators/denominators for (split, strategy)."""
    group = [t for t in trials if t.split == split and t.strategy == strategy]
    r = _compute_group_ratios(group)
    latencies = sorted(t.latency_ms for t in group)
    lat_stats = LatencyStats(
        p50_ms=_nearest_rank_percentile(latencies, 50),
        p95_ms=_nearest_rank_percentile(latencies, 95),
        p99_ms=_nearest_rank_percentile(latencies, 99),
    )
    overhead = lat_stats.p50_ms - baseline_c_p50_ms if baseline_c_p50_ms is not None else None
    baseline_c_mode = (
        "modeled_in_simulator" if strategy == StrategyName.C_DURABLE_NO_VERIFICATION else None
    )

    return StrategySummary(
        split=split,
        strategy=strategy,
        baseline_c_mode=baseline_c_mode,
        total_trials=int(r["total"]),
        false_completion_rate=r["fcr"],
        fcr_over_all_trials=r["fcr_all"],
        verified_completion_rate=r["vcr"],
        duplicate_side_effect_rate=r["dser"],
        recovery_success_rate=r["rsr"],
        unsafe_recovery_rate=r["urr"],
        false_failure_rate=r["ffr"],
        indeterminate_rate=r["ir"],
        escalated_count=int(r["escalated_count"]),
        mean_evidence_coverage=float(r["mean_cov"]),
        latency=lat_stats,
        latency_overhead_vs_c_p50_ms=overhead,
    )


def compute_family_breakdown(trials: Sequence[TrialRecord]) -> list[dict[str, Any]]:
    """Stratify counts and key ratios by (split, strategy, family) deterministically."""
    buckets: dict[
        tuple[Literal["dev", "held_out"], StrategyName, ScenarioFamily], list[TrialRecord]
    ]
    buckets = defaultdict(list)
    for t in trials:
        buckets[(t.split, t.strategy, t.family)].append(t)

    rows: list[dict[str, Any]] = []
    for split_k, strat_k, fam_k in sorted(
        buckets.keys(), key=lambda item: (item[0], item[1].value, item[2].value)
    ):
        r = _compute_group_ratios(buckets[(split_k, strat_k, fam_k)])
        rows.append(
            {
                "split": split_k,
                "strategy": strat_k.value,
                "family": fam_k.value,
                "trials": r["total"],
                "completed": r["completed"],
                "failed": r["failed"],
                "indeterminate": r["indeterminate"],
                "compensated": r["compensated"],
                "aborted": r["aborted"],
                "fcr": r["fcr"].to_dict(),
                "vcr": r["vcr"].to_dict(),
                "dser": r["dser"].to_dict(),
                "urr": r["urr"].to_dict(),
                "ir": r["ir"].to_dict(),
                "mean_evidence_coverage": r["mean_cov"],
            }
        )
    return rows


__all__ = [
    "LatencyStats",
    "MetricRatio",
    "StrategyName",
    "StrategySummary",
    "TrialRecord",
    "compute_family_breakdown",
    "compute_strategy_summary",
]
