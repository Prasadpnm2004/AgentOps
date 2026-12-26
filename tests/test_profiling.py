"""Automated tests for M11 CPU, memory, and SQLite-WAL profiling harness."""

from __future__ import annotations

import json
import tracemalloc
from pathlib import Path
from typing import Any, cast

import pytest

from agentops.benchmark import profiling
from agentops.benchmark.profiling import (
    MemoryProfile,
    ProfileReport,
    ProfileStageResult,
    WalTelemetry,
    run_profile_suite,
    write_profile_artifact,
)
from agentops.benchmark.profiling import main as profile_cli_main
from agentops.contracts import ContractValidationError


def test_run_profile_suite_stages_invariants_memory_and_wal(tmp_path: Path) -> None:
    """Fast run_profile_suite verifies all stages, percentile order, memory, and WAL stats."""
    was_tracing = tracemalloc.is_tracing()
    report = run_profile_suite(iterations=3, chain_sizes=(10, 50))
    assert tracemalloc.is_tracing() is was_tracing

    assert isinstance(report, ProfileReport)
    assert isinstance(report.memory, MemoryProfile)
    assert isinstance(report.wal_telemetry, WalTelemetry)

    assert report.metadata["iterations"] == 3
    assert report.metadata["chain_sizes"] == [10, 50]
    assert report.metadata["latency_percentile_method"] == "nearest_rank"
    assert str(report.metadata["generated_at_utc"]).endswith("Z")
    assert "measurement_only_not_production_default" in str(report.metadata["durability_note"])

    stages_by_name = {s.stage: s for s in report.stages}
    expected_stages = {
        "contract_parse_json",
        "predicate_eval_depth_1",
        "predicate_eval_depth_10",
        "verification_engine_postcondition",
        "secret_redaction_nested",
        "sqlite_raw_wal_full_commit",
        "sqlite_raw_wal_normal_commit",
        "sqlite_raw_memory_commit",
        "ledger_init_schema_file_wal",
        "ledger_register_and_append_file_wal",
        "ledger_append_event_file_wal",
        "ledger_register_and_append_memory",
        "ledger_verify_chain_10",
        "ledger_verify_chain_50",
        "runner_e2e_happy_path_file_wal",
        "runner_e2e_happy_path_open_file_wal",
        "runner_e2e_lost_ack_file_wal",
        "runner_e2e_happy_path_memory",
        "runner_e2e_concurrent_collision_wal",
        "runner_e2e_concurrent_collision_no_idempotency_wal",
    }
    assert expected_stages <= set(stages_by_name)

    normal_stage = stages_by_name["sqlite_raw_wal_normal_commit"]
    assert normal_stage.label == "measurement_only_not_production_default"
    assert stages_by_name["sqlite_raw_wal_full_commit"].label is None

    for stage in report.stages:
        assert isinstance(stage, ProfileStageResult)
        assert stage.samples == 3
        assert stage.warmup == 0
        assert 0.0 <= stage.min_ms <= stage.p50_ms <= stage.p95_ms <= stage.p99_ms <= stage.max_ms
        assert stage.min_ms <= stage.mean_ms <= stage.max_ms
        if stage.event_count is not None:
            assert stage.event_count > 0
            assert stage.ms_per_event is not None and stage.ms_per_event >= 0.0

    # Memory stats check.
    assert report.memory.runner_10x_peak_kib >= 0.0
    assert report.memory.verify_chain_1000_peak_kib >= 0.0
    if report.memory.process_peak_rss_mib is not None:
        assert report.memory.process_peak_rss_mib > 0.0

    # WAL telemetry check.
    wal = report.wal_telemetry
    assert wal.events_written == 100
    assert wal.db_bytes > 0
    assert wal.wal_bytes_before_close >= 0
    assert wal.shm_bytes_before_close >= 0
    assert wal.wal_bytes_after_checkpoint == 0
    assert wal.wal_bytes_after_close == 0
    assert wal.shm_bytes_after_close == 0

    # Verify JSON artifact writer enforces LF endings and creates parent directories.
    out_file = write_profile_artifact(report, tmp_path / "nested" / "profile.json")
    raw_bytes = out_file.read_bytes()
    assert b"\r\n" not in raw_bytes
    assert raw_bytes.endswith(b"\n")
    parsed = json.loads(raw_bytes.decode("utf-8"))
    assert len(parsed["stages"]) == len(report.stages)


def test_profiling_cli_validation_and_source_boundaries(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify CLI execution, config error codes, baseline artifact, and _conn boundary."""
    cli_out = tmp_path / "cli_out" / "prof.json"
    exit_code = profile_cli_main(
        [
            "--iterations",
            "2",
            "--chain-sizes",
            "10",
            "--output",
            str(cli_out),
        ]
    )
    assert exit_code == 0
    stdout_text = capsys.readouterr().out
    assert "sqlite_raw_wal_normal_commit [meas-only]" in stdout_text
    assert "Memory: runner_10x_peak=" in stdout_text
    assert "WAL (100 events):" in stdout_text
    assert cli_out.exists()
    assert b"\r\n" not in cli_out.read_bytes()

    # Invalid configuration validation checks.
    for bad_iters in (0, -2, True, cast(Any, 1.5)):
        with pytest.raises(ContractValidationError) as exc_info:
            run_profile_suite(iterations=bad_iters, chain_sizes=(10,))
        assert exc_info.value.code == "INVALID_PROFILE_CONFIG"

    for bad_sizes in ((), (0,), (-1,), (True,), cast(Any, "100")):
        with pytest.raises(ContractValidationError) as exc_info:
            run_profile_suite(iterations=2, chain_sizes=bad_sizes)
        assert exc_info.value.code == "INVALID_PROFILE_CONFIG"

    for bad_cli_sizes in ("", "abc", "10,0"):
        with pytest.raises(ContractValidationError) as exc_info:
            profile_cli_main(["--iterations", "2", "--chain-sizes", bad_cli_sizes])
        assert exc_info.value.code == "INVALID_PROFILE_CONFIG"

    report = run_profile_suite(iterations=1, chain_sizes=(5,))
    for bad_path in (Path("../escape.json"), Path(".."), Path(".")):
        with pytest.raises(ContractValidationError) as path_exc:
            write_profile_artifact(report, bad_path)
        assert path_exc.value.code == "INVALID_PROFILE_CONFIG"

    # Never access private _conn inside profiling module.
    profiling_src = Path(profiling.__file__).read_text(encoding="utf-8")
    assert "._conn" not in profiling_src

    expected_exports = {
        "MemoryProfile",
        "ProfileReport",
        "ProfileStageResult",
        "WalTelemetry",
        "main",
        "run_profile_suite",
        "write_profile_artifact",
    }
    assert set(profiling.__all__) == expected_exports


def test_committed_m11_profile_v1_artifact_integrity() -> None:
    """Verify generated docs/benchmarks/m11_profile_v1.json matches required baseline format."""
    artifact = Path(__file__).resolve().parents[1] / "docs" / "benchmarks" / "m11_profile_v1.json"
    assert artifact.exists()
    raw = artifact.read_bytes()
    assert b"\r\n" not in raw
    assert raw.endswith(b"\n")
    data = json.loads(raw.decode("utf-8"))
    assert data["metadata"]["iterations"] == 50
    assert data["metadata"]["chain_sizes"] == [100, 1000]
    assert data["metadata"]["latency_percentile_method"] == "nearest_rank"
    assert data["memory"]["runner_10x_peak_kib"] >= 0.0
    assert data["memory"]["verify_chain_1000_peak_kib"] >= 0.0
    assert data["wal_telemetry"]["events_written"] == 100
    assert len(data["stages"]) >= 15
