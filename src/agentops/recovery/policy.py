"""Deterministic bounded recovery policy engine (pure, no I/O, no clock, no RNG)."""

from __future__ import annotations

import math
from dataclasses import dataclass

from agentops.contracts import (
    SAFE_ID_RE,
    ContractValidationError,
    ExecutionState,
    IdempotencyStrategy,
    InvalidStateTransitionError,
    RecoveryActionType,
    RecoveryDecision,
    SideEffectClass,
    TaskContract,
    ToolObservation,
    VerificationResult,
    VerificationVerdict,
)
from agentops.execution import ALLOWED_TRANSITIONS

_SUPPORTED_POLICY_STATES: frozenset[ExecutionState] = frozenset(
    {ExecutionState.VERIFYING, ExecutionState.INDETERMINATE}
)


def _is_valid_safe_id(value: object) -> bool:
    """Validate an identifier against SAFE_ID_RE without dunders or traversal."""
    return (
        isinstance(value, str)
        and not value.startswith("__")
        and ".." not in value
        and SAFE_ID_RE.match(value) is not None
    )


def _validate_non_negative_delay(value: object, field_name: str) -> float:
    """Validate a finite non-negative non-bool delay bound."""
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        raise ContractValidationError(
            f"{field_name} must be a finite float >= 0.0, got {value!r}",
            code="INVALID_POLICY_CONFIG",
        )
    if value < 0.0:
        raise ContractValidationError(
            f"{field_name} must be >= 0.0, got {value!r}",
            code="INVALID_POLICY_CONFIG",
        )
    return float(value)


@dataclass(frozen=True, slots=True)
class RecoveryPolicyConfig:
    """Deterministic backoff and ablation toggles for RecoveryPolicyEngine."""

    base_reverify_delay_seconds: float = 1.0
    max_reverify_delay_seconds: float = 30.0
    base_retry_delay_seconds: float = 1.0
    max_retry_delay_seconds: float = 30.0
    allow_reverify: bool = True

    def __post_init__(self) -> None:
        base_rev = _validate_non_negative_delay(
            self.base_reverify_delay_seconds, "base_reverify_delay_seconds"
        )
        max_rev = _validate_non_negative_delay(
            self.max_reverify_delay_seconds, "max_reverify_delay_seconds"
        )
        base_ret = _validate_non_negative_delay(
            self.base_retry_delay_seconds, "base_retry_delay_seconds"
        )
        max_ret = _validate_non_negative_delay(
            self.max_retry_delay_seconds, "max_retry_delay_seconds"
        )
        if type(self.allow_reverify) is not bool:
            raise ContractValidationError(
                f"allow_reverify must be a bool, got {self.allow_reverify!r}",
                code="INVALID_POLICY_CONFIG",
            )
        if max_rev < base_rev:
            raise ContractValidationError(
                "max_reverify_delay_seconds must be >= base_reverify_delay_seconds",
                code="INVALID_POLICY_CONFIG",
            )
        if max_ret < base_ret:
            raise ContractValidationError(
                "max_retry_delay_seconds must be >= base_retry_delay_seconds",
                code="INVALID_POLICY_CONFIG",
            )


@dataclass(frozen=True, slots=True)
class RecoveryContext:
    """Immutable snapshot evaluated by RecoveryPolicyEngine to choose next action."""

    execution_id: str
    contract: TaskContract
    current_state: ExecutionState
    attempt_count: int
    reverify_count: int
    elapsed_seconds: float
    has_valid_idempotency_key: bool
    verification: VerificationResult
    observation: ToolObservation | None = None


def _is_safe_to_retry(contract: TaskContract, has_valid_idempotency_key: bool) -> bool:
    """Determine whether re-dispatching the primary action is safe per INV-04/INV-05."""
    if contract.side_effect_class == SideEffectClass.READ_ONLY:
        return True
    if contract.side_effect_class == SideEffectClass.EXTERNAL_IRREVERSIBLE:
        return False
    return (
        contract.idempotency_strategy
        in (IdempotencyStrategy.IDEMPOTENCY_KEY, IdempotencyStrategy.NATURAL_UNIQUE_KEY)
        and has_valid_idempotency_key
    )


def _compute_backoff_delay(
    *,
    count: int,
    base: float,
    cap: float,
    remaining_seconds: float,
) -> float:
    """Compute overflow-safe deterministic exponential backoff clamped to remaining deadline."""
    if base <= 0.0 or cap <= 0.0:
        return 0.0
    raw = float(cap) if count >= 63 else min(float(cap), float(base) * (2.0**count))
    return min(raw, max(0.0, remaining_seconds))


def _format_observation_note(observation: ToolObservation | None) -> str:
    """Format non-proof observation context for audit explanation without overriding verdict."""
    if observation is None:
        return ""
    return f" (tool_observation reported_status={observation.reported_status})"


class RecoveryPolicyEngine:
    """Deterministic, bounded recovery policy selector enforcing INV-04/05/07/08/10."""

    def __init__(self, config: RecoveryPolicyConfig | None = None) -> None:
        """Initialize the policy engine with validated deterministic configuration."""
        if config is None:
            resolved = RecoveryPolicyConfig()
        elif isinstance(config, RecoveryPolicyConfig):
            resolved = config
        else:
            raise ContractValidationError(
                f"config must be RecoveryPolicyConfig or None, got {type(config).__name__}",
                code="INVALID_POLICY_CONFIG",
            )
        self._config: RecoveryPolicyConfig = resolved

    @property
    def config(self) -> RecoveryPolicyConfig:
        """Return the immutable policy configuration."""
        return self._config

    def _validate_context(self, context: RecoveryContext) -> None:
        if not isinstance(context, RecoveryContext):
            raise ContractValidationError(
                "context must be a RecoveryContext",
                code="INVALID_RECOVERY_CONTEXT",
            )
        if context.current_state not in _SUPPORTED_POLICY_STATES:
            raise InvalidStateTransitionError(
                f"Recovery policy cannot decide from state {context.current_state.value}",
                code="UNSUPPORTED_POLICY_STATE",
            )
        if not _is_valid_safe_id(context.execution_id):
            raise ContractValidationError(
                f"Unsafe or invalid execution_id: {context.execution_id!r}",
                code="INVALID_RECOVERY_CONTEXT",
            )
        if not isinstance(context.contract, TaskContract):
            raise ContractValidationError(
                "context.contract must be a TaskContract",
                code="INVALID_RECOVERY_CONTEXT",
            )
        if not isinstance(context.verification, VerificationResult):
            raise ContractValidationError(
                "context.verification must be a VerificationResult",
                code="INVALID_RECOVERY_CONTEXT",
            )
        if context.verification.execution_id != context.execution_id:
            raise ContractValidationError(
                f"verification.execution_id {context.verification.execution_id!r} != "
                f"context.execution_id {context.execution_id!r}",
                code="INVALID_RECOVERY_CONTEXT",
            )
        if type(context.attempt_count) is not int or context.attempt_count < 0:
            raise ContractValidationError(
                f"attempt_count must be an int >= 0, got {context.attempt_count!r}",
                code="INVALID_RECOVERY_CONTEXT",
            )
        if type(context.reverify_count) is not int or context.reverify_count < 0:
            raise ContractValidationError(
                f"reverify_count must be an int >= 0, got {context.reverify_count!r}",
                code="INVALID_RECOVERY_CONTEXT",
            )
        if (
            isinstance(context.elapsed_seconds, bool)
            or not isinstance(context.elapsed_seconds, int | float)
            or not math.isfinite(context.elapsed_seconds)
            or context.elapsed_seconds < 0.0
        ):
            raise ContractValidationError(
                f"elapsed_seconds must be a finite number >= 0.0, got {context.elapsed_seconds!r}",
                code="INVALID_RECOVERY_CONTEXT",
            )
        if type(context.has_valid_idempotency_key) is not bool:
            raise ContractValidationError(
                "has_valid_idempotency_key must be a bool",
                code="INVALID_RECOVERY_CONTEXT",
            )
        if context.observation is not None and not isinstance(context.observation, ToolObservation):
            raise ContractValidationError(
                "context.observation must be a ToolObservation or None",
                code="INVALID_RECOVERY_CONTEXT",
            )

    def decide(self, context: RecoveryContext) -> RecoveryDecision:
        """Select a bounded, transition-legal RecoveryDecision from verification outcome."""
        self._validate_context(context)

        contract = context.contract
        state = context.current_state
        ver = context.verification
        obs_note = _format_observation_note(context.observation)

        remaining_seconds = max(0.0, contract.max_elapsed_seconds - float(context.elapsed_seconds))
        within_deadline = float(context.elapsed_seconds) <= contract.max_elapsed_seconds
        attempts_remaining = context.attempt_count < contract.max_attempts
        reverify_remaining = (
            self._config.allow_reverify and context.reverify_count < contract.max_reverify_attempts
        )
        safe_retry = _is_safe_to_retry(contract, context.has_valid_idempotency_key)

        decision: RecoveryDecision
        if ver.verifier_error is not None or ver.reason_code == "VERIFIER_ERROR":
            decision = RecoveryDecision(
                execution_id=context.execution_id,
                action=RecoveryActionType.ESCALATE,
                reason_code="VERIFIER_ERROR_ESCALATED",
                policy_rule_id="POL-002",
                delay_seconds=0.0,
                requires_approval=False,
                next_state=ExecutionState.ESCALATED,
                explanation=f"Escalated fail-closed on verifier error{obs_note}.",
            )
        elif ver.verdict == VerificationVerdict.VERIFIED:
            if state == ExecutionState.VERIFYING:
                decision = RecoveryDecision(
                    execution_id=context.execution_id,
                    action=RecoveryActionType.COMPLETE,
                    reason_code="VERIFIED_SUCCESS",
                    policy_rule_id="POL-001",
                    delay_seconds=0.0,
                    requires_approval=False,
                    next_state=ExecutionState.VERIFIED,
                    explanation=f"All required postconditions verified{obs_note}.",
                )
            else:
                decision = RecoveryDecision(
                    execution_id=context.execution_id,
                    action=RecoveryActionType.ESCALATE,
                    reason_code="INVALID_STATE_FOR_VERIFIED",
                    policy_rule_id="POL-000",
                    delay_seconds=0.0,
                    requires_approval=False,
                    next_state=ExecutionState.ESCALATED,
                    explanation=(
                        "Escalated because VERIFIED cannot transition directly from INDETERMINATE"
                        f"{obs_note}."
                    ),
                )
        elif (
            ver.verdict == VerificationVerdict.INDETERMINATE
            and ver.reason_code == "CONTRADICTORY_EVIDENCE"
        ):
            if within_deadline and reverify_remaining:
                delay = _compute_backoff_delay(
                    count=context.reverify_count,
                    base=self._config.base_reverify_delay_seconds,
                    cap=self._config.max_reverify_delay_seconds,
                    remaining_seconds=remaining_seconds,
                )
                decision = RecoveryDecision(
                    execution_id=context.execution_id,
                    action=RecoveryActionType.WAIT_AND_REVERIFY,
                    reason_code="REVERIFY_CONFLICT",
                    policy_rule_id="POL-003",
                    delay_seconds=delay,
                    requires_approval=False,
                    next_state=ExecutionState.WAIT_REVERIFY,
                    explanation=(
                        "Waiting to re-verify contradictory evidence without retrying side effect"
                        f"{obs_note}."
                    ),
                )
            else:
                decision = RecoveryDecision(
                    execution_id=context.execution_id,
                    action=RecoveryActionType.ESCALATE,
                    reason_code="CONFLICT_ESCALATED",
                    policy_rule_id="POL-003",
                    delay_seconds=0.0,
                    requires_approval=False,
                    next_state=ExecutionState.ESCALATED,
                    explanation=(
                        "Escalated contradictory evidence after reverify or deadline exhaustion"
                        f"{obs_note}."
                    ),
                )
        elif ver.verdict == VerificationVerdict.INDETERMINATE:
            if within_deadline and reverify_remaining:
                delay = _compute_backoff_delay(
                    count=context.reverify_count,
                    base=self._config.base_reverify_delay_seconds,
                    cap=self._config.max_reverify_delay_seconds,
                    remaining_seconds=remaining_seconds,
                )
                decision = RecoveryDecision(
                    execution_id=context.execution_id,
                    action=RecoveryActionType.WAIT_AND_REVERIFY,
                    reason_code="INDETERMINATE_WAIT_REVERIFY",
                    policy_rule_id="POL-004a",
                    delay_seconds=delay,
                    requires_approval=False,
                    next_state=ExecutionState.WAIT_REVERIFY,
                    explanation=(
                        "Scheduling bounded re-verification for indeterminate outcome without "
                        f"re-dispatch{obs_note}."
                    ),
                )
            elif within_deadline and attempts_remaining and safe_retry:
                retry_count = max(0, context.attempt_count - 1)
                delay = _compute_backoff_delay(
                    count=retry_count,
                    base=self._config.base_retry_delay_seconds,
                    cap=self._config.max_retry_delay_seconds,
                    remaining_seconds=remaining_seconds,
                )
                decision = RecoveryDecision(
                    execution_id=context.execution_id,
                    action=RecoveryActionType.RETRY,
                    reason_code="INDETERMINATE_IDEMPOTENT_RETRY",
                    policy_rule_id="POL-004b",
                    delay_seconds=delay,
                    requires_approval=contract.requires_human_approval,
                    next_state=ExecutionState.RETRY_SCHEDULED,
                    explanation=(
                        "Scheduling bounded retry for indeterminate outcome under verified "
                        f"idempotency strategy{obs_note}."
                    ),
                )
            else:
                decision = RecoveryDecision(
                    execution_id=context.execution_id,
                    action=RecoveryActionType.ESCALATE,
                    reason_code="INDETERMINATE_UNSAFE_TO_RETRY",
                    policy_rule_id="POL-004c",
                    delay_seconds=0.0,
                    requires_approval=False,
                    next_state=ExecutionState.ESCALATED,
                    explanation=(
                        "Escalating indeterminate outcome because retry is unsafe or budgets are "
                        f"exhausted{obs_note}."
                    ),
                )
        elif state == ExecutionState.INDETERMINATE:
            decision = RecoveryDecision(
                execution_id=context.execution_id,
                action=RecoveryActionType.ESCALATE,
                reason_code="INVALID_STATE_FOR_FAILED",
                policy_rule_id="POL-000",
                delay_seconds=0.0,
                requires_approval=False,
                next_state=ExecutionState.ESCALATED,
                explanation=(
                    "Escalated because FAILED/COMPENSATING cannot transition directly from "
                    f"INDETERMINATE{obs_note}."
                ),
            )
        elif contract.idempotency_strategy == IdempotencyStrategy.COMPENSATABLE:
            decision = RecoveryDecision(
                execution_id=context.execution_id,
                action=RecoveryActionType.COMPENSATE,
                reason_code="FAILED_COMPENSATE",
                policy_rule_id="POL-005a",
                delay_seconds=0.0,
                requires_approval=contract.requires_human_approval,
                next_state=ExecutionState.COMPENSATING,
                explanation=(
                    f"Triggering declared compensation action for failed execution{obs_note}."
                ),
            )
        elif within_deadline and attempts_remaining and safe_retry:
            retry_count = max(0, context.attempt_count - 1)
            delay = _compute_backoff_delay(
                count=retry_count,
                base=self._config.base_retry_delay_seconds,
                cap=self._config.max_retry_delay_seconds,
                remaining_seconds=remaining_seconds,
            )
            decision = RecoveryDecision(
                execution_id=context.execution_id,
                action=RecoveryActionType.RETRY,
                reason_code="FAILED_SAFE_RETRY",
                policy_rule_id="POL-005b",
                delay_seconds=delay,
                requires_approval=contract.requires_human_approval,
                next_state=ExecutionState.RETRY_SCHEDULED,
                explanation=f"Scheduling bounded safe retry for failed postcondition{obs_note}.",
            )
        else:
            decision = RecoveryDecision(
                execution_id=context.execution_id,
                action=RecoveryActionType.FAIL,
                reason_code="FAILED_NO_RECOVERY",
                policy_rule_id="POL-005c",
                delay_seconds=0.0,
                requires_approval=False,
                next_state=ExecutionState.FAILED,
                explanation=(
                    "Finalizing FAILED because no safe retry/compensation or budget remains"
                    f"{obs_note}."
                ),
            )

        if decision.next_state not in ALLOWED_TRANSITIONS[context.current_state]:
            raise InvalidStateTransitionError(
                f"Policy rule {decision.policy_rule_id} proposed illegal transition "
                f"{context.current_state.value} -> {decision.next_state.value}",
                code="POLICY_ILLEGAL_TRANSITION",
            )
        return decision


__all__ = [
    "RecoveryContext",
    "RecoveryPolicyConfig",
    "RecoveryPolicyEngine",
]
