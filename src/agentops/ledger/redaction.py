"""Iterative secret redaction for contract parameters, event payloads, and text."""

from __future__ import annotations

import re
from typing import Any

from agentops.contracts import LedgerIntegrityError

REDACTED_PLACEHOLDER: str = "[REDACTED]"

_CAMEL_BOUNDARY_1: re.Pattern[str] = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL_BOUNDARY_2: re.Pattern[str] = re.compile(r"([A-Z]+)([A-Z][a-z])")
_NON_ALNUM_SEP_RE: re.Pattern[str] = re.compile(r"[-.\s]+")

_SENSITIVE_SINGLE_TOKENS: frozenset[str] = frozenset(
    {
        "auth",
        "authorization",
        "apikey",
        "bearer",
        "cookie",
        "cookies",
        "credential",
        "credentials",
        "jwt",
        "passwd",
        "password",
        "secret",
        "secrets",
        "token",
        "tokens",
    }
)

_SENSITIVE_COMPOUND_KEYS: frozenset[str] = frozenset(
    {
        "access_key",
        "access_token",
        "api_key",
        "auth_token",
        "bearer_token",
        "client_secret",
        "id_token",
        "private_key",
        "refresh_token",
        "secret_key",
        "session_id",
        "x_api_key",
    }
)

_PEM_PRIVATE_KEY_RE: re.Pattern[str] = re.compile(
    r"-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----[\s\S]*?"
    r"(?:-----END [A-Z0-9 ]+ PRIVATE KEY-----|\Z)"
)
_BEARER_RE: re.Pattern[str] = re.compile(r"\b(Bearer)\s+\S+", re.IGNORECASE)
_SK_KEY_RE: re.Pattern[str] = re.compile(r"\bsk-[A-Za-z0-9_-]{12,}")
_GH_TOKEN_RE: re.Pattern[str] = re.compile(
    r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})"
)
_AWS_AKIA_RE: re.Pattern[str] = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_URL_BASIC_AUTH_RE: re.Pattern[str] = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+):([^/\s@]+)@"
)


def _is_sensitive_key(key: str) -> bool:
    """Return True if key matches a known sensitive credential token or compound name."""
    step1 = _CAMEL_BOUNDARY_1.sub(r"\1_\2", key)
    step2 = _CAMEL_BOUNDARY_2.sub(r"\1_\2", step1)
    normalized = _NON_ALNUM_SEP_RE.sub("_", step2).lower().strip("_")
    if normalized in _SENSITIVE_SINGLE_TOKENS or normalized in _SENSITIVE_COMPOUND_KEYS:
        return True

    tokens = [tok for tok in normalized.split("_") if tok]
    if any(tok in _SENSITIVE_SINGLE_TOKENS for tok in tokens):
        return True

    for idx in range(len(tokens) - 1):
        if f"{tokens[idx]}_{tokens[idx + 1]}" in _SENSITIVE_COMPOUND_KEYS:
            return True
    return False


def redact_text(text: str) -> str:
    """Mask credential-shaped patterns inside freeform text."""
    redacted = _PEM_PRIVATE_KEY_RE.sub(REDACTED_PLACEHOLDER, text)
    redacted = _URL_BASIC_AUTH_RE.sub(rf"\1:{REDACTED_PLACEHOLDER}@", redacted)
    redacted = _BEARER_RE.sub(rf"\1 {REDACTED_PLACEHOLDER}", redacted)
    redacted = _SK_KEY_RE.sub(REDACTED_PLACEHOLDER, redacted)
    redacted = _GH_TOKEN_RE.sub(REDACTED_PLACEHOLDER, redacted)
    return _AWS_AKIA_RE.sub(REDACTED_PLACEHOLDER, redacted)


def redact_secrets(
    value: object,
    *,
    max_depth: int = 32,
    max_items: int = 10_000,
) -> Any:
    """Iteratively deep-copy and redact sensitive keys and credential strings without mutating."""
    if not isinstance(value, (dict, list, tuple)):
        return redact_text(value) if isinstance(value, str) else value

    root_holder: list[Any] = [None]
    work_stack: list[tuple[dict[Any, Any] | list[Any], Any, object, int]] = [
        (root_holder, 0, value, 1)
    ]
    tuples_to_freeze: list[tuple[dict[Any, Any] | list[Any], Any, list[Any]]] = []
    item_count = 0

    def _tick(depth: int) -> None:
        nonlocal item_count
        item_count += 1
        if depth > max_depth or item_count > max_items:
            raise LedgerIntegrityError(
                f"Redaction traversal exceeded safety cap (depth={depth}, items={item_count})",
                code="REDACTION_LIMIT_EXCEEDED",
            )

    while work_stack:
        parent, key, current, depth = work_stack.pop()
        _tick(depth)

        if isinstance(current, str):
            parent[key] = redact_text(current)
        elif isinstance(current, dict):
            copied_dict: dict[Any, Any] = {}
            parent[key] = copied_dict
            for child_key, child_val in current.items():
                if isinstance(child_key, str) and _is_sensitive_key(child_key):
                    _tick(depth + 1)
                    copied_dict[child_key] = REDACTED_PLACEHOLDER
                else:
                    work_stack.append((copied_dict, child_key, child_val, depth + 1))
        elif isinstance(current, list):
            copied_list: list[Any] = [None] * len(current)
            parent[key] = copied_list
            for idx, elem in enumerate(current):
                work_stack.append((copied_list, idx, elem, depth + 1))
        elif isinstance(current, tuple):
            temp_list: list[Any] = [None] * len(current)
            parent[key] = temp_list
            tuples_to_freeze.append((parent, key, temp_list))
            for idx, elem in enumerate(current):
                work_stack.append((temp_list, idx, elem, depth + 1))
        else:
            parent[key] = current

    for parent, key, temp_list in reversed(tuples_to_freeze):
        parent[key] = tuple(temp_list)

    return root_holder[0]


__all__ = [
    "REDACTED_PLACEHOLDER",
    "redact_secrets",
    "redact_text",
]
