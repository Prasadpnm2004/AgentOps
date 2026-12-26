"""Evidence provenance verification engine and provider allowlist registry."""

from __future__ import annotations

import math
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import TypeGuard

from agentops.contracts import (
    SAFE_ID_RE,
    UNTRUSTED_EVIDENCE_SOURCE_TYPES,
    AllOf,
    AnyOf,
    ApproxEquals,
    Compare,
    ConditionEvaluationResult,
    ConditionSpec,
    Contains,
    ContractValidationError,
    Equals,
    EvidenceRecord,
    Exists,
    FieldRef,
    InSet,
    IsNull,
    Not,
    NotEquals,
    PredicateExpr,
    SideEffectClass,
    StartsWith,
    TaskContract,
    TriBool,
    ValueExpr,
    VerificationResult,
    VerificationVerdict,
    compute_sha256_hex,
)
from agentops.execution import Clock, EvidenceProvider, EvidenceQuery
from agentops.predicates import (
    FieldBinding,
    FieldResolver,
    FieldStatus,
    combine_and,
    evaluate_predicate,
)

_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=UTC)
_MAX_VALUE_DEPTH: int = 64
_MAX_VALUE_ITEMS: int = 10_000

_REASON_PRIORITY: tuple[str, ...] = (
    "SOURCE_SPOOFING_REJECTED",
    "UNTRUSTED_SOURCE_TYPE",
    "DIGEST_MISMATCH",
    "EXECUTION_ID_MISMATCH",
    "ENTITY_ID_MISMATCH",
    "NON_UTC_TIMESTAMP",
    "FUTURE_EVIDENCE",
    "STALE_EVIDENCE",
    "PRE_EXISTING_EVIDENCE",
    "INVALID_EVIDENCE_RECORD",
    "PROVIDER_ERROR",
    "PROVIDER_NOT_REGISTERED",
    "SOURCE_NOT_ALLOWED",
)


def _is_valid_source_id(source_id: object) -> bool:
    """Validate an evidence provider identifier against SAFE_ID_RE without dunders/traversal."""
    return (
        isinstance(source_id, str)
        and not source_id.startswith("__")
        and ".." not in source_id
        and SAFE_ID_RE.match(source_id) is not None
    )


def _is_utc_datetime(value: object) -> TypeGuard[datetime]:
    """Return True if value is a timezone-aware UTC datetime."""
    return (
        isinstance(value, datetime)
        and value.tzinfo is not None
        and value.utcoffset() == timedelta(0)
    )


def _pick_priority_reason(reasons: set[str]) -> str:
    """Select the highest-priority deterministic diagnostic reason code."""
    for code in _REASON_PRIORITY:
        if code in reasons:
            return code
    return "MISSING_EVIDENCE"


def _collect_source_ids(conditions: tuple[ConditionSpec, ...]) -> tuple[str, ...]:
    """Iteratively gather sorted unique FieldRef.source_id values across conditions."""
    sources: set[str] = set()
    stack: list[PredicateExpr] = [cond.predicate for cond in conditions]

    while stack:
        node = stack.pop()
        if isinstance(node, Not):
            stack.append(node.item)
        elif isinstance(node, (AllOf, AnyOf)):
            stack.extend(node.items)
        elif isinstance(node, (Equals, NotEquals, Compare, ApproxEquals)):
            val: ValueExpr
            for val in (node.left, node.right):
                if isinstance(val, FieldRef):
                    sources.add(val.source_id)
        elif isinstance(node, (Exists, IsNull, InSet, Contains, StartsWith)):
            sources.add(node.ref.source_id)

    return tuple(sorted(sources))


def _contains_constant_only_comparison(expr: PredicateExpr) -> bool:
    """Return True if expr contains any binary comparison lacking a FieldRef operand."""
    stack: list[PredicateExpr] = [expr]
    while stack:
        node = stack.pop()
        if isinstance(node, Not):
            stack.append(node.item)
        elif isinstance(node, (AllOf, AnyOf)):
            stack.extend(node.items)
        elif isinstance(node, (Equals, NotEquals, Compare, ApproxEquals)) and (
            not isinstance(node.left, FieldRef) and not isinstance(node.right, FieldRef)
        ):
            return True
    return False


def _is_supported_json_value(value: object) -> bool:
    """Return True if value is an exact JSON-compatible Python type."""
    return (
        value is None
        or type(value) is bool
        or type(value) is int
        or type(value) is float
        or type(value) is str
        or type(value) is list
        or type(value) is tuple
        or type(value) is dict
    )


def _validate_evidence_value_tree(value: object) -> str | None:
    """Iteratively validate an extracted evidence value for finiteness, type, and depth."""
    stack: list[tuple[object, int]] = [(value, 1)]
    steps = 0

    while stack:
        current, depth = stack.pop()
        steps += 1
        if depth > _MAX_VALUE_DEPTH or steps > _MAX_VALUE_ITEMS:
            return "COMPARISON_LIMIT_EXCEEDED"
        if type(current) is float and not math.isfinite(current):
            return "NON_FINITE_VALUE"
        if not _is_supported_json_value(current):
            return "UNSUPPORTED_VALUE_TYPE"
        if isinstance(current, (list, tuple)):
            for item in reversed(current):
                stack.append((item, depth + 1))
        elif isinstance(current, dict):
            for key, val in current.items():
                if type(key) is not str:
                    return "UNSUPPORTED_VALUE_TYPE"
                stack.append((val, depth + 1))

    return None


def _strict_evidence_equal(left: object, right: object) -> tuple[bool | None, str]:
    """Iteratively compare two already-validated JSON values without bool/int coercion."""
    stack: list[tuple[object, object, int]] = [(left, right, 1)]
    steps = 0

    while stack:
        a, b, depth = stack.pop()
        steps += 1
        if depth > _MAX_VALUE_DEPTH or steps > _MAX_VALUE_ITEMS:
            return (None, "COMPARISON_LIMIT_EXCEEDED")

        if a is None or b is None:
            if not (a is None and b is None):
                return (False, "VALUE_MISMATCH")
            continue

        if type(a) is bool or type(b) is bool:
            if not (type(a) is bool and type(b) is bool and a is b):
                return (False, "VALUE_MISMATCH")
            continue

        if type(a) in (int, float) and type(b) in (int, float):
            if a != b:
                return (False, "VALUE_MISMATCH")
            continue

        if type(a) is str and type(b) is str:
            if a != b:
                return (False, "VALUE_MISMATCH")
            continue

        if (
            isinstance(a, (list, tuple))
            and type(a) in (list, tuple)
            and isinstance(b, (list, tuple))
            and type(b) in (list, tuple)
        ):
            if len(a) != len(b):
                return (False, "VALUE_MISMATCH")
            for item_a, item_b in zip(reversed(a), reversed(b), strict=True):
                stack.append((item_a, item_b, depth + 1))
            continue

        if isinstance(a, dict) and type(a) is dict and isinstance(b, dict) and type(b) is dict:
            if a.keys() != b.keys():
                return (False, "VALUE_MISMATCH")
            for key in a:
                stack.append((a[key], b[key], depth + 1))
            continue

        return (False, "VALUE_MISMATCH")

    return (True, "OK")


class EvidenceProviderRegistry:
    """Immutable allowlist/lookup registry for registered EvidenceProvider instances."""

    def __init__(self, providers: Sequence[EvidenceProvider] = ()) -> None:
        """Register providers with unique safe source_ids."""
        mapping: dict[str, EvidenceProvider] = {}
        for provider in providers:
            sid = provider.source_id
            if not _is_valid_source_id(sid):
                raise ContractValidationError(
                    f"Unsafe or invalid provider source_id: {sid!r}",
                    code="INVALID_PROVIDER_REGISTRATION",
                )
            if sid in mapping:
                raise ContractValidationError(
                    f"Duplicate provider source_id registration: {sid!r}",
                    code="INVALID_PROVIDER_REGISTRATION",
                )
            mapping[sid] = provider
        self._providers: MappingProxyType[str, EvidenceProvider] = MappingProxyType(mapping)

    @property
    def source_ids(self) -> frozenset[str]:
        """Return the immutable set of registered source_ids."""
        return frozenset(self._providers.keys())

    def get(self, source_id: str) -> EvidenceProvider | None:
        """Return the registered provider for source_id, or None if not registered."""
        return self._providers.get(source_id)

    def __contains__(self, source_id: str) -> bool:
        """Return True if source_id is registered."""
        return source_id in self._providers


class _ConditionFieldResolver(FieldResolver):
    """Condition-scoped FieldResolver enforcing freshness, dedup, and contradiction checks."""

    def __init__(
        self,
        *,
        condition: ConditionSpec,
        evaluated_at: datetime,
        attempt_started_at: datetime | None,
        candidates_by_source: dict[str, list[EvidenceRecord]],
        collection_reasons: dict[str, set[str]],
    ) -> None:
        self._condition = condition
        self._evaluated_at = evaluated_at
        self._attempt_started_at = attempt_started_at
        self._candidates_by_source = candidates_by_source
        self._collection_reasons = collection_reasons

    def resolve(self, ref: FieldRef) -> FieldBinding:
        reasons = set(self._collection_reasons.get(ref.source_id, ()))
        candidates = self._candidates_by_source.get(ref.source_id, [])

        accepted: list[EvidenceRecord] = []
        for record in candidates:
            if record.observed_at > self._evaluated_at:
                reasons.add("FUTURE_EVIDENCE")
                continue
            age = (self._evaluated_at - record.observed_at).total_seconds()
            if age > self._condition.max_evidence_age_seconds:
                reasons.add("STALE_EVIDENCE")
                continue
            if (
                not self._condition.allow_pre_existing_evidence
                and self._attempt_started_at is not None
                and record.observed_at < self._attempt_started_at
            ):
                reasons.add("PRE_EXISTING_EVIDENCE")
                continue
            accepted.append(record)

        if not accepted:
            return FieldBinding(
                status=FieldStatus.UNAVAILABLE,
                reason_code=_pick_priority_reason(reasons),
            )

        deduped: list[EvidenceRecord] = []
        seen_digests_by_id: dict[str, str] = {}
        for rec in accepted:
            prev_digest = seen_digests_by_id.get(rec.evidence_id)
            if prev_digest is None:
                seen_digests_by_id[rec.evidence_id] = rec.payload_digest
                deduped.append(rec)
            elif prev_digest != rec.payload_digest:
                all_ids = tuple(sorted({r.evidence_id for r in accepted}))
                return FieldBinding(
                    status=FieldStatus.CONFLICT,
                    evidence_ids=all_ids,
                    conflicts=(f"{ref.source_id}:duplicate_id:{rec.evidence_id}",),
                    reason_code="CONTRADICTORY_EVIDENCE",
                )

        evidence_ids = tuple(sorted(rec.evidence_id for rec in deduped))
        present_values: list[object] = []
        saw_absent = False

        for rec in deduped:
            cur: object = rec.payload
            traversed = True
            for segment in ref.path:
                if type(cur) is not dict:
                    return FieldBinding(
                        status=FieldStatus.INVALID,
                        evidence_ids=evidence_ids,
                        reason_code="PATH_TYPE_MISMATCH",
                    )
                if segment not in cur:
                    saw_absent = True
                    traversed = False
                    break
                cur = cur[segment]
            if traversed:
                present_values.append(cur)

        if present_values and saw_absent:
            return FieldBinding(
                status=FieldStatus.CONFLICT,
                evidence_ids=evidence_ids,
                conflicts=(f"{ref.source_id}:{'.'.join(ref.path)}",),
                reason_code="CONTRADICTORY_EVIDENCE",
            )

        if not present_values:
            return FieldBinding(
                status=FieldStatus.ABSENT,
                evidence_ids=evidence_ids,
                reason_code="FIELD_ABSENT",
            )

        for val in present_values:
            err_reason = _validate_evidence_value_tree(val)
            if err_reason is not None:
                return FieldBinding(
                    status=FieldStatus.INVALID,
                    evidence_ids=evidence_ids,
                    reason_code=err_reason,
                )

        first_val = present_values[0]
        for other_val in present_values[1:]:
            matched, eq_reason = _strict_evidence_equal(first_val, other_val)
            if matched is None:
                return FieldBinding(
                    status=FieldStatus.INVALID,
                    evidence_ids=evidence_ids,
                    reason_code=eq_reason,
                )
            if not matched:
                return FieldBinding(
                    status=FieldStatus.CONFLICT,
                    evidence_ids=evidence_ids,
                    conflicts=(f"{ref.source_id}:{'.'.join(ref.path)}",),
                    reason_code="CONTRADICTORY_EVIDENCE",
                )

        return FieldBinding(
            status=FieldStatus.PRESENT,
            value=first_val,
            evidence_ids=evidence_ids,
        )


class VerificationEngine:
    """Evidence-based postcondition verifier enforcing INV-01, INV-02, INV-03, and INV-10."""

    def __init__(
        self,
        *,
        provider_registry: EvidenceProviderRegistry,
        clock: Clock,
    ) -> None:
        """Initialize the verification engine with an allowlisted registry and UTC clock."""
        self._provider_registry = provider_registry
        self._clock = clock

    def verify_preconditions(
        self,
        *,
        execution_id: str,
        attempt_number: int,
        contract: TaskContract,
        entity_id: str,
        attempt_started_at: datetime | None = None,
    ) -> VerificationResult:
        """Evaluate contract preconditions prior to action dispatch."""
        return self.verify_conditions(
            execution_id=execution_id,
            attempt_number=attempt_number,
            contract=contract,
            entity_id=entity_id,
            conditions=contract.preconditions,
            attempt_started_at=attempt_started_at,
            require_non_empty=False,
            require_independent_evidence=False,
        )

    def verify_postconditions(
        self,
        *,
        execution_id: str,
        attempt_number: int,
        contract: TaskContract,
        entity_id: str,
        attempt_started_at: datetime | None = None,
    ) -> VerificationResult:
        """Evaluate required postconditions after action dispatch."""
        is_side_effecting = contract.side_effect_class != SideEffectClass.READ_ONLY
        return self.verify_conditions(
            execution_id=execution_id,
            attempt_number=attempt_number,
            contract=contract,
            entity_id=entity_id,
            conditions=contract.required_postconditions,
            attempt_started_at=attempt_started_at,
            require_non_empty=is_side_effecting,
            require_independent_evidence=is_side_effecting,
        )

    def verify_compensation_postconditions(
        self,
        *,
        execution_id: str,
        attempt_number: int,
        contract: TaskContract,
        entity_id: str,
        attempt_started_at: datetime | None = None,
    ) -> VerificationResult:
        """Evaluate compensation postconditions after compensation execution."""
        return self.verify_conditions(
            execution_id=execution_id,
            attempt_number=attempt_number,
            contract=contract,
            entity_id=entity_id,
            conditions=contract.compensation_postconditions,
            attempt_started_at=attempt_started_at,
            require_non_empty=True,
            require_independent_evidence=True,
        )

    def _collect_source_evidence(
        self,
        *,
        source_ids: tuple[str, ...],
        execution_id: str,
        entity_id: str,
        contract: TaskContract,
        evaluated_at: datetime,
        attempt_started_at: datetime | None,
    ) -> tuple[dict[str, list[EvidenceRecord]], dict[str, set[str]]]:
        """Collect and verify provenance/integrity for every referenced source_id."""
        candidates_by_source: dict[str, list[EvidenceRecord]] = {sid: [] for sid in source_ids}
        reasons_by_source: dict[str, set[str]] = {sid: set() for sid in source_ids}
        allowed_sources = set(contract.allowed_evidence_sources)

        for source_id in source_ids:
            reasons = reasons_by_source[source_id]
            if source_id not in allowed_sources:
                reasons.add("SOURCE_NOT_ALLOWED")
                continue

            provider = self._provider_registry.get(source_id)
            if provider is None:
                reasons.add("PROVIDER_NOT_REGISTERED")
                continue

            if provider.source_type in UNTRUSTED_EVIDENCE_SOURCE_TYPES:
                reasons.add("UNTRUSTED_SOURCE_TYPE")
                continue

            query = EvidenceQuery(
                execution_id=execution_id,
                entity_id=entity_id,
                source_ids=(source_id,),
                requested_at=evaluated_at,
                attempt_started_at=attempt_started_at,
            )
            try:
                raw_records: object = provider.collect(query)
            except Exception:
                reasons.add("PROVIDER_ERROR")
                continue

            if not isinstance(raw_records, (tuple, list)):
                reasons.add("INVALID_EVIDENCE_RECORD")
                continue

            validated_batch: list[EvidenceRecord] = []
            batch_malformed = False
            for raw_item in raw_records:
                if not isinstance(raw_item, EvidenceRecord):
                    reasons.add("INVALID_EVIDENCE_RECORD")
                    batch_malformed = True
                    break
                validated_batch.append(raw_item)
            if batch_malformed:
                continue

            for record in validated_batch:
                if (
                    record.source_id != provider.source_id
                    or record.source_type != provider.source_type
                ):
                    reasons.add("SOURCE_SPOOFING_REJECTED")
                    continue
                if record.source_type in UNTRUSTED_EVIDENCE_SOURCE_TYPES:
                    reasons.add("UNTRUSTED_SOURCE_TYPE")
                    continue
                if record.execution_id != execution_id:
                    reasons.add("EXECUTION_ID_MISMATCH")
                    continue
                if record.entity_id != entity_id:
                    reasons.add("ENTITY_ID_MISMATCH")
                    continue
                if not _is_utc_datetime(record.observed_at) or not _is_utc_datetime(
                    record.fetched_at
                ):
                    reasons.add("NON_UTC_TIMESTAMP")
                    continue
                try:
                    expected_digest = compute_sha256_hex(record.payload)
                except Exception:
                    reasons.add("DIGEST_MISMATCH")
                    continue
                if record.payload_digest != expected_digest:
                    reasons.add("DIGEST_MISMATCH")
                    continue
                candidates_by_source[source_id].append(record)

        return candidates_by_source, reasons_by_source

    def verify_conditions(
        self,
        *,
        execution_id: str,
        attempt_number: int,
        contract: TaskContract,
        entity_id: str,
        conditions: tuple[ConditionSpec, ...],
        attempt_started_at: datetime | None = None,
        require_non_empty: bool = False,
        require_independent_evidence: bool = True,
    ) -> VerificationResult:
        """Evaluate a tuple of ConditionSpecs and return a fail-closed VerificationResult."""
        fallback_ts: datetime = (
            attempt_started_at if _is_utc_datetime(attempt_started_at) else _EPOCH_UTC
        )
        evaluated_at: datetime = fallback_ts

        try:
            try:
                now_val: object = self._clock.now()
            except Exception as exc:
                return VerificationResult(
                    execution_id=execution_id,
                    attempt_number=attempt_number,
                    verdict=VerificationVerdict.INDETERMINATE,
                    reason_code="VERIFIER_ERROR",
                    condition_results=(),
                    evidence_coverage=0.0,
                    evaluated_at=fallback_ts,
                    verifier_error=f"CLOCK_ERROR:{type(exc).__name__}",
                )

            if not _is_utc_datetime(now_val):
                return VerificationResult(
                    execution_id=execution_id,
                    attempt_number=attempt_number,
                    verdict=VerificationVerdict.INDETERMINATE,
                    reason_code="VERIFIER_ERROR",
                    condition_results=(),
                    evidence_coverage=0.0,
                    evaluated_at=fallback_ts,
                    verifier_error="NON_UTC_CLOCK",
                )

            evaluated_at = now_val

            if attempt_started_at is not None and not _is_utc_datetime(attempt_started_at):
                return VerificationResult(
                    execution_id=execution_id,
                    attempt_number=attempt_number,
                    verdict=VerificationVerdict.INDETERMINATE,
                    reason_code="VERIFIER_ERROR",
                    condition_results=(),
                    evidence_coverage=0.0,
                    evaluated_at=evaluated_at,
                    verifier_error="NON_UTC_ATTEMPT_START",
                )

            if require_non_empty and not conditions:
                return VerificationResult(
                    execution_id=execution_id,
                    attempt_number=attempt_number,
                    verdict=VerificationVerdict.INDETERMINATE,
                    reason_code="NO_POSTCONDITIONS",
                    condition_results=(),
                    evidence_coverage=0.0,
                    evaluated_at=evaluated_at,
                    verifier_error=None,
                )

            if not conditions:
                return VerificationResult(
                    execution_id=execution_id,
                    attempt_number=attempt_number,
                    verdict=VerificationVerdict.VERIFIED,
                    reason_code="NO_CONDITIONS_REQUIRED",
                    condition_results=(),
                    evidence_coverage=1.0,
                    evaluated_at=evaluated_at,
                )

            source_ids = _collect_source_ids(conditions)
            candidates_by_source, reasons_by_source = self._collect_source_evidence(
                source_ids=source_ids,
                execution_id=execution_id,
                entity_id=entity_id,
                contract=contract,
                evaluated_at=evaluated_at,
                attempt_started_at=attempt_started_at,
            )

            cond_results: list[ConditionEvaluationResult] = []
            for condition in conditions:
                resolver = _ConditionFieldResolver(
                    condition=condition,
                    evaluated_at=evaluated_at,
                    attempt_started_at=attempt_started_at,
                    candidates_by_source=candidates_by_source,
                    collection_reasons=reasons_by_source,
                )
                evaluation = evaluate_predicate(condition.predicate, resolver)
                outcome = evaluation.outcome
                reason_code = evaluation.reason_code
                trace = evaluation.trace

                if require_independent_evidence and outcome == TriBool.TRUE:
                    if len(evaluation.evidence_ids) == 0:
                        outcome = TriBool.UNKNOWN
                        reason_code = "NO_INDEPENDENT_EVIDENCE"
                        trace = (*trace, "guard -> UNKNOWN (NO_INDEPENDENT_EVIDENCE)")
                    elif _contains_constant_only_comparison(condition.predicate):
                        outcome = TriBool.UNKNOWN
                        reason_code = "NO_INDEPENDENT_EVIDENCE"
                        trace = (
                            *trace,
                            "guard -> UNKNOWN (NO_INDEPENDENT_EVIDENCE: constant_only_comparison)",
                        )

                cond_results.append(
                    ConditionEvaluationResult(
                        condition_id=condition.condition_id,
                        outcome=outcome,
                        reason_code=reason_code,
                        evidence_ids=evaluation.evidence_ids,
                        conflicts=evaluation.conflicts,
                        trace=trace,
                    )
                )

            covered = sum(
                1
                for res in cond_results
                if res.outcome in (TriBool.TRUE, TriBool.FALSE)
                and len(res.evidence_ids) > 0
                and len(res.conflicts) == 0
            )
            evidence_coverage = covered / len(cond_results)

            overall = combine_and([res.outcome for res in cond_results])
            if overall == TriBool.TRUE:
                verdict = VerificationVerdict.VERIFIED
                verdict_reason = "ALL_POSTCONDITIONS_VERIFIED"
            elif overall == TriBool.FALSE:
                verdict = VerificationVerdict.FAILED
                verdict_reason = "POSTCONDITION_FAILED"
            else:
                verdict = VerificationVerdict.INDETERMINATE
                verdict_reason = (
                    "CONTRADICTORY_EVIDENCE"
                    if any(res.conflicts for res in cond_results)
                    else "INSUFFICIENT_EVIDENCE"
                )

            return VerificationResult(
                execution_id=execution_id,
                attempt_number=attempt_number,
                verdict=verdict,
                reason_code=verdict_reason,
                condition_results=tuple(cond_results),
                evidence_coverage=evidence_coverage,
                evaluated_at=evaluated_at,
            )
        except Exception as exc:
            return VerificationResult(
                execution_id=execution_id,
                attempt_number=attempt_number,
                verdict=VerificationVerdict.INDETERMINATE,
                reason_code="VERIFIER_ERROR",
                condition_results=(),
                evidence_coverage=0.0,
                evaluated_at=evaluated_at,
                verifier_error=type(exc).__name__,
            )


__all__ = [
    "EvidenceProviderRegistry",
    "VerificationEngine",
]
