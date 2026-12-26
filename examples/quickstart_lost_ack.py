"""Standalone AgentOps walkthrough demonstrating LOST_ACK verification and re-verification."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import cast

from agentops.contracts import ExecutionState
from agentops.execution import Clock, ToolAdapterRegistry
from agentops.ledger import SQLiteEventLedger
from agentops.recovery import ExecutionRunner, RecoveryPolicyEngine
from agentops.simulator import (
    ScenarioFamily,
    SimulatedWorld,
    VirtualClock,
    build_scenario_suite,
)
from agentops.verification import EvidenceProviderRegistry, VerificationEngine


def _advance_clock(clock: VirtualClock, seconds: float) -> None:
    clock.advance(seconds)


def main() -> int:
    """Execute a self-contained LOST_ACK run against a temporary WAL ledger."""
    lost_ack = next(
        spec
        for spec in build_scenario_suite(seed=1, split="dev")
        if spec.family == ScenarioFamily.LOST_ACK
    )
    req = lost_ack.primary_request
    clock = VirtualClock(lost_ack.base_time)
    world = SimulatedWorld(lost_ack, clock)

    tool_registry = ToolAdapterRegistry((world.tool_adapter,))
    verifier = VerificationEngine(
        provider_registry=EvidenceProviderRegistry((world.evidence_provider,)),
        clock=cast(Clock, clock),
    )
    policy = RecoveryPolicyEngine()

    with tempfile.TemporaryDirectory() as tmp_dir:
        db_path = Path(tmp_dir) / "quickstart_lost_ack.db"
        with SQLiteEventLedger(db_path, busy_timeout_ms=5000, clock=cast(Clock, clock)) as ledger:
            runner = ExecutionRunner(
                tool_registry=tool_registry,
                verifier=verifier,
                policy=policy,
                ledger=ledger,
                clock=cast(Clock, clock),
                sleeper=lambda secs: _advance_clock(clock, secs),
            )
            result = runner.run(
                execution_id=req.execution_id,
                contract=req.contract,
                entity_id=req.entity_id,
                idempotency_key=req.idempotency_key,
                approvals=req.approvals,
            )
            chain = ledger.verify_chain()

    gt = world.snapshot_ground_truth()
    assert result.final_state == ExecutionState.VERIFIED
    assert result.attempts == 1
    assert result.reverify_count >= 1
    assert chain.valid is True
    assert gt.committed_side_effects == 1

    print(f"scenario_id={lost_ack.scenario_id} family={lost_ack.family.value}")
    print(f"tool_name={req.contract.tool_name} execution_id={req.execution_id}")
    print(f"final_state={result.final_state.value}")
    print(f"attempts={result.attempts} reverify_count={result.reverify_count}")
    print(
        f"committed_side_effects={gt.committed_side_effects} "
        f"unsafe_retry={gt.unsafe_retry_executed}"
    )
    print(f"chain_valid={chain.valid} checked_events={chain.checked_events}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
