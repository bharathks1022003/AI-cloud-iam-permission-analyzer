"""Safe AWS IAM policy JSON parser and statement normalizer (defends against ASI05 DoS payloads)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from app.core.config import get_settings
from app.core.exceptions import ValidationAppError


@dataclass
class NormalizedStatement:
    index: int
    sid: str | None
    effect: str
    actions: list[str] = field(default_factory=list)
    not_actions: list[str] = field(default_factory=list)
    resources: list[str] = field(default_factory=list)
    not_resources: list[str] = field(default_factory=list)
    principals: list[str] = field(default_factory=list)
    not_principals: list[str] = field(default_factory=list)
    conditions: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class ParsedPolicy:
    version: str
    is_trust_policy: bool
    statements: list[NormalizedStatement]
    raw_document: dict[str, Any]
    has_explicit_deny: bool


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def _extract_principals(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        result: list[str] = []
        for p_type, p_val in value.items():
            for entry in _as_list(p_val):
                result.append(f"{p_type}:{entry}")
        return result
    if isinstance(value, list):
        return [str(v) for v in value]
    return []


def _check_depth(obj: Any, max_depth: int, current_depth: int = 0) -> None:
    if current_depth > max_depth:
        raise ValidationAppError(f"Policy JSON nesting exceeds maximum allowed depth ({max_depth}).")
    if isinstance(obj, dict):
        for v in obj.values():
            _check_depth(v, max_depth, current_depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _check_depth(item, max_depth, current_depth + 1)


def parse_policy_document(policy_input: dict[str, Any] | str) -> ParsedPolicy:
    """Safely parse and normalize an AWS IAM policy document (identity or trust policy)."""
    settings = get_settings()
    if isinstance(policy_input, str):
        if len(policy_input.encode("utf-8")) > settings.ai_max_policy_bytes:
            raise ValidationAppError(
                f"Policy document exceeds maximum permitted size of {settings.ai_max_policy_bytes} bytes."
            )
        try:
            doc = json.loads(policy_input)
        except json.JSONDecodeError as exc:
            raise ValidationAppError(f"Invalid IAM policy JSON syntax: {exc.msg}") from exc
    elif isinstance(policy_input, dict):
        serialized = json.dumps(policy_input)
        if len(serialized.encode("utf-8")) > settings.ai_max_policy_bytes:
            raise ValidationAppError(
                f"Policy document exceeds maximum permitted size of {settings.ai_max_policy_bytes} bytes."
            )
        doc = policy_input
    else:
        raise ValidationAppError("Policy document must be a JSON object or JSON string.")

    if not isinstance(doc, dict):
        raise ValidationAppError("Policy document root must be a JSON object.")

    _check_depth(doc, settings.ai_max_json_depth)

    raw_statements = doc.get("Statement")
    if raw_statements is None:
        raise ValidationAppError("Policy document is missing required 'Statement' field.")
    if isinstance(raw_statements, dict):
        stmt_list = [raw_statements]
    elif isinstance(raw_statements, list):
        stmt_list = raw_statements
    else:
        raise ValidationAppError("'Statement' must be an object or array of objects.")

    if not stmt_list:
        raise ValidationAppError("'Statement' array cannot be empty.")

    normalized: list[NormalizedStatement] = []
    has_explicit_deny = False
    is_trust = False

    for idx, stmt in enumerate(stmt_list):
        if not isinstance(stmt, dict):
            raise ValidationAppError(f"Statement at index {idx} must be a JSON object.")
        effect = str(stmt.get("Effect", "")).strip()
        if effect not in ("Allow", "Deny"):
            raise ValidationAppError(f"Statement at index {idx} must have Effect 'Allow' or 'Deny'.")
        if effect == "Deny":
            has_explicit_deny = True

        actions = _as_list(stmt.get("Action"))
        not_actions = _as_list(stmt.get("NotAction"))
        resources = _as_list(stmt.get("Resource"))
        not_resources = _as_list(stmt.get("NotResource"))
        principals = _extract_principals(stmt.get("Principal"))
        not_principals = _extract_principals(stmt.get("NotPrincipal"))
        conditions = stmt.get("Condition") if isinstance(stmt.get("Condition"), dict) else {}

        if principals or not_principals:
            if any(a.lower() in ("sts:assumerole", "sts:assumerolewithsaml", "sts:assumerolewithwebidentity") for a in actions):
                is_trust = True

        normalized.append(
            NormalizedStatement(
                index=idx,
                sid=str(stmt["Sid"]) if stmt.get("Sid") is not None else None,
                effect=effect,
                actions=actions,
                not_actions=not_actions,
                resources=resources,
                not_resources=not_resources,
                principals=principals,
                not_principals=not_principals,
                conditions=conditions,
                raw=stmt,
            )
        )

    return ParsedPolicy(
        version=str(doc.get("Version", "2012-10-17")),
        is_trust_policy=is_trust,
        statements=normalized,
        raw_document=doc,
        has_explicit_deny=has_explicit_deny,
    )
