"""Unit tests for AgentOps core contracts: Pydantic v2, enums, constants, and errors."""

from __future__ import annotations

import json
from enum import StrEnum

import pydantic
from packaging.version import Version

from agentops import contracts
from agentops.contracts import (
    HIGH_RISK_LEVELS,
    TERMINAL_EXECUTION_STATES,
    UNTRUSTED_EVIDENCE_SOURCE_TYPES,
    AgentOpsError,
    ConditionKind,
    ContractValidationError,
    EvidenceSourceType,
    ExecutionState,
    IdempotencyConflictError,
    IdempotencyStrategy,
    InvalidStateTransitionError,
    LedgerIntegrityError,
    PredicateEvaluationError,
    PredicateLimitError,
    RecoveryActionType,
    RiskLevel,
    SideEffectClass,
    TriBool,
    UnauthorizedActionError,
    VerificationVerdict,
    enums,
    errors,
)


def test_pydantic_v2_installed_and_supported() -> None:
    """Verify Pydantic >=2.12,<3 (V2 API) is installed inside .venv."""
    parsed = Version(pydantic.__version__)
    assert parsed.major == 2
    assert (parsed.major, parsed.minor) >= (2, 12)
    assert hasattr(pydantic, "BaseModel")
    assert hasattr(pydantic, "ConfigDict")


def test_all_enums_exact_members_and_str_values() -> None:
    """Verify all 9 domain StrEnums have exact members, values, and JSON serialization."""
    expected_enums: dict[type[StrEnum], tuple[str, ...]] = {
        SideEffectClass: (
            "READ_ONLY",
            "IDEMPOTENT_WRITE",
            "NON_IDEMPOTENT_WRITE",
            "EXTERNAL_IRREVERSIBLE",
        ),
        RiskLevel: ("LOW", "MEDIUM", "HIGH", "CRITICAL"),
        IdempotencyStrategy: (
            "NOT_APPLICABLE",
            "IDEMPOTENCY_KEY",
            "NATURAL_UNIQUE_KEY",
            "COMPENSATABLE",
            "NONE_REQUIRES_APPROVAL",
        ),
        EvidenceSourceType: (
            "INDEPENDENT_SYSTEM_OF_RECORD",
            "AUDIT_LOG",
            "SECONDARY_REPLICA",
            "TOOL_SELF_REPORT",
            "AGENT_CLAIM",
        ),
        TriBool: ("TRUE", "FALSE", "UNKNOWN"),
        VerificationVerdict: ("VERIFIED", "FAILED", "INDETERMINATE"),
        ExecutionState: (
            "PENDING",
            "PRECHECK",
            "AWAITING_APPROVAL",
            "DISPATCHING",
            "VERIFYING",
            "VERIFIED",
            "FAILED",
            "INDETERMINATE",
            "RETRY_SCHEDULED",
            "WAIT_REVERIFY",
            "COMPENSATING",
            "COMPENSATED",
            "ESCALATED",
            "ABORTED",
        ),
        RecoveryActionType: (
            "COMPLETE",
            "FAIL",
            "WAIT_AND_REVERIFY",
            "RETRY",
            "COMPENSATE",
            "REQUEST_APPROVAL",
            "ESCALATE",
            "ABORT",
        ),
        ConditionKind: (
            "PRECONDITION",
            "POSTCONDITION",
            "COMPENSATION_POSTCONDITION",
        ),
    }

    assert len(expected_enums) == 9
    for enum_cls, expected_members in expected_enums.items():
        assert issubclass(enum_cls, StrEnum)
        assert tuple(member.name for member in enum_cls) == expected_members
        for member in enum_cls:
            assert isinstance(member, str)
            assert member.value == member.name
            assert str(member) == member.value
            assert json.loads(json.dumps(member)) == member.value


def test_terminal_execution_states_exclude_indeterminate() -> None:
    """Verify terminal execution states match architecture and exclude INDETERMINATE."""
    expected_terminal = frozenset(
        {
            ExecutionState.VERIFIED,
            ExecutionState.FAILED,
            ExecutionState.COMPENSATED,
            ExecutionState.ESCALATED,
            ExecutionState.ABORTED,
        }
    )
    assert expected_terminal == TERMINAL_EXECUTION_STATES

    non_terminal = (
        ExecutionState.PENDING,
        ExecutionState.PRECHECK,
        ExecutionState.AWAITING_APPROVAL,
        ExecutionState.DISPATCHING,
        ExecutionState.VERIFYING,
        ExecutionState.INDETERMINATE,
        ExecutionState.RETRY_SCHEDULED,
        ExecutionState.WAIT_REVERIFY,
        ExecutionState.COMPENSATING,
    )
    for state in non_terminal:
        assert state not in TERMINAL_EXECUTION_STATES
    assert set(ExecutionState) == set(TERMINAL_EXECUTION_STATES) | set(non_terminal)


def test_high_risk_and_untrusted_source_sets() -> None:
    """Verify HIGH_RISK_LEVELS and UNTRUSTED_EVIDENCE_SOURCE_TYPES membership."""
    assert frozenset({RiskLevel.HIGH, RiskLevel.CRITICAL}) == HIGH_RISK_LEVELS
    assert RiskLevel.LOW not in HIGH_RISK_LEVELS
    assert RiskLevel.MEDIUM not in HIGH_RISK_LEVELS

    assert (
        frozenset(
            {
                EvidenceSourceType.TOOL_SELF_REPORT,
                EvidenceSourceType.AGENT_CLAIM,
            }
        )
        == UNTRUSTED_EVIDENCE_SOURCE_TYPES
    )
    assert EvidenceSourceType.INDEPENDENT_SYSTEM_OF_RECORD not in UNTRUSTED_EVIDENCE_SOURCE_TYPES
    assert EvidenceSourceType.AUDIT_LOG not in UNTRUSTED_EVIDENCE_SOURCE_TYPES
    assert EvidenceSourceType.SECONDARY_REPLICA not in UNTRUSTED_EVIDENCE_SOURCE_TYPES


def test_error_hierarchy_and_attributes() -> None:
    """Verify AgentOpsError and all 7 direct subclasses preserve message, code, and inheritance."""
    base_default = AgentOpsError("msg")
    assert isinstance(base_default, Exception)
    assert base_default.message == "msg"
    assert base_default.code is None
    assert str(base_default) == "msg"

    base_coded = AgentOpsError("msg", code="E_TEST")
    assert base_coded.message == "msg"
    assert base_coded.code == "E_TEST"
    assert str(base_coded) == "msg"

    subclasses: tuple[type[AgentOpsError], ...] = (
        ContractValidationError,
        PredicateLimitError,
        PredicateEvaluationError,
        InvalidStateTransitionError,
        UnauthorizedActionError,
        IdempotencyConflictError,
        LedgerIntegrityError,
    )
    assert len(subclasses) == 7

    for err_cls in subclasses:
        assert issubclass(err_cls, AgentOpsError)
        assert issubclass(err_cls, Exception)
        assert AgentOpsError in err_cls.__bases__

        err_no_code = err_cls("failure detail")
        assert err_no_code.message == "failure detail"
        assert err_no_code.code is None
        assert str(err_no_code) == "failure detail"

        code_val = f"E_{err_cls.__name__}"
        try:
            raise err_cls("coded failure", code=code_val)
        except AgentOpsError as caught:
            assert type(caught) is err_cls
            assert caught.message == "coded failure"
            assert caught.code == code_val
            assert str(caught) == "coded failure"


def test_contracts_public_exports() -> None:
    """Verify agentops.contracts.__all__ matches all enums, constants, and errors."""
    expected_enums_and_consts = {
        "SideEffectClass",
        "RiskLevel",
        "IdempotencyStrategy",
        "EvidenceSourceType",
        "TriBool",
        "VerificationVerdict",
        "ExecutionState",
        "RecoveryActionType",
        "ConditionKind",
        "TERMINAL_EXECUTION_STATES",
        "HIGH_RISK_LEVELS",
        "UNTRUSTED_EVIDENCE_SOURCE_TYPES",
    }
    expected_errors = {
        "AgentOpsError",
        "ContractValidationError",
        "PredicateLimitError",
        "PredicateEvaluationError",
        "InvalidStateTransitionError",
        "UnauthorizedActionError",
        "IdempotencyConflictError",
        "LedgerIntegrityError",
    }
    expected_all = expected_enums_and_consts | expected_errors

    assert set(enums.__all__) == expected_enums_and_consts
    assert set(errors.__all__) == expected_errors
    assert expected_all <= set(contracts.__all__)

    for name in expected_enums_and_consts:
        assert getattr(contracts, name) is getattr(enums, name)
    for name in expected_errors:
        assert getattr(contracts, name) is getattr(errors, name)
