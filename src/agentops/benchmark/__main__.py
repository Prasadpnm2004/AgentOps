"""CLI entrypoint for reproducible AgentOps benchmark runs."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from pathlib import Path
from typing import Literal, cast

from agentops.benchmark.harness import run_benchmark, write_benchmark_artifacts
from agentops.benchmark.metrics import MetricRatio, StrategyName, StrategySummary


def _format_pct(ratio: MetricRatio) -> str:
    if ratio.value is None:
        return "N/A (0/0)"
    return f"{ratio.value * 100:5.1f}% ({ratio.numerator}/{ratio.denominator})"


def _print_split_table(split: str, summaries: list[StrategySummary]) -> None:
    print(f"\n=== Split: {split} ===")
    header = (
        f"{'Strategy':<28} {'FCR':<15} {'VCR':<15} {'DSER':<14} "
        f"{'RSR':<14} {'URR':<14} {'FFR':<14} {'IR':<14} {'Cov':>6} {'p50(ms)':>8}"
    )
    print(header)
    print("-" * len(header))
    for s in summaries:
        tag = "*" if s.baseline_c_mode == "modeled_in_simulator" else ""
        print(
            f"{s.strategy.value + tag:<28} "
            f"{_format_pct(s.false_completion_rate):<15} "
            f"{_format_pct(s.verified_completion_rate):<15} "
            f"{_format_pct(s.duplicate_side_effect_rate):<14} "
            f"{_format_pct(s.recovery_success_rate):<14} "
            f"{_format_pct(s.unsafe_recovery_rate):<14} "
            f"{_format_pct(s.false_failure_rate):<14} "
            f"{_format_pct(s.indeterminate_rate):<14} "
            f"{s.mean_evidence_coverage:>6.3f} "
            f"{s.latency.p50_ms:>8.3f}"
        )


def main(argv: Sequence[str] | None = None) -> int:
    """Parse CLI flags, execute benchmark, persist artifacts, and print summary."""
    parser = argparse.ArgumentParser(description="Run deterministic AgentOps M8 benchmark")
    parser.add_argument("--seeds", default="1,2,3,4,5", help="Comma-separated integer seeds")
    parser.add_argument("--splits", default="dev,held_out", help="Comma-separated splits")
    parser.add_argument("--output-dir", default="docs/benchmarks", help="Output directory path")
    parser.add_argument("--prefix", default="m8_v1", help="Artifact filename prefix")
    args = parser.parse_args(argv)

    seeds = tuple(int(tok.strip()) for tok in args.seeds.split(",") if tok.strip())
    splits = tuple(
        cast(Literal["dev", "held_out"], tok.strip())
        for tok in args.splits.split(",")
        if tok.strip()
    )
    report = run_benchmark(seeds=seeds, splits=splits)
    json_path, csv_path = write_benchmark_artifacts(
        report, Path(args.output_dir), prefix=args.prefix
    )

    print(
        f"Benchmark completed: {len(report.trials)} trials | "
        f"scenario_set_version={report.metadata['scenario_set_version']} | "
        f"seeds={report.metadata['seeds']}"
    )
    for sp in report.metadata["splits"]:
        split_rows = [s for s in report.summaries if s.split == sp]
        _print_split_table(str(sp), split_rows)

    c_mode_tag = (
        f"{StrategyName.C_DURABLE_NO_VERIFICATION.value}: baseline_c_mode=modeled_in_simulator"
    )
    print(f"\n* {c_mode_tag}")
    print(f"Wrote JSON: {json_path}")
    print(f"Wrote CSV:  {csv_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
