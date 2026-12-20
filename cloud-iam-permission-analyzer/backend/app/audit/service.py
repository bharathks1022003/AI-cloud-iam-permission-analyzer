"""Tamper-evident hash-chained audit logging service with secret redaction."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.logging import request_id_var
from app.models.security import AuditLog

GENESIS_HASH = "0" * 64
_SENSITIVE_KEY_PATTERN = re.compile(
    r"(?i)(password|passwd|secret|token|authorization|api[_-]?key|access[_-]?key|private[_-]?key|external[_-]?id|credential|mfa)"
)


def sanitize_audit_details(data: Any) -> Any:
    """Recursively redact sensitive keys and credential-like strings from audit metadata."""
    if isinstance(data, dict):
        sanitized: dict[str, Any] = {}
        for k, v in data.items():
            if _SENSITIVE_KEY_PATTERN.search(str(k)):
                sanitized[k] = "[REDACTED]"
            else:
                sanitized[k] = sanitize_audit_details(v)
        return sanitized
    if isinstance(data, list):
        return [sanitize_audit_details(item) for item in data[:100]]
    if isinstance(data, str):
        if re.search(r"(AKIA|ASIA)[0-9A-Z]{16}", data):
            return "[REDACTED_AWS_KEY]"
        if re.search(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", data):
            return "[REDACTED_JWT]"
        return data[:2000]
    return data


def _compute_entry_hash(
    previous_hash: str,
    tenant_id: str,
    actor_user_id: str | None,
    action: str,
    resource_type: str,
    resource_id: str | None,
    outcome: str,
    details_json: dict[str, Any],
    created_at_iso: str,
) -> str:
    payload = {
        "previous_hash": previous_hash,
        "tenant_id": tenant_id,
        "actor_user_id": actor_user_id or "",
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id or "",
        "outcome": outcome,
        "details_json": details_json,
        "created_at": created_at_iso,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def record_audit_event(
    db: Session,
    *,
    tenant_id: str,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    actor_user_id: str | None = None,
    actor_email: str | None = None,
    outcome: str = "SUCCESS",
    ip_address: str | None = None,
    user_agent: str | None = None,
    details: dict[str, Any] | None = None,
    commit: bool = False,
) -> AuditLog:
    """Append a hash-chained, secret-redacted audit entry for a tenant."""
    last_entry = db.scalar(
        select(AuditLog)
        .where(AuditLog.tenant_id == tenant_id)
        .order_by(desc(AuditLog.sequence_num))
        .limit(1)
    )
    previous_hash = last_entry.entry_hash if last_entry else GENESIS_HASH
    next_seq = (last_entry.sequence_num + 1) if last_entry else 1
    sanitized_details = sanitize_audit_details(details or {})
    now = datetime.now(timezone.utc)
    # Normalize microseconds consistently across PostgreSQL and SQLite
    now_iso = now.replace(microsecond=0).isoformat()
    entry_hash = _compute_entry_hash(
        previous_hash=previous_hash,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        details_json=sanitized_details,
        created_at_iso=now_iso,
    )
    log = AuditLog(
        tenant_id=tenant_id,
        sequence_num=next_seq,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        ip_address=ip_address,
        user_agent=(user_agent or "")[:255] or None,
        request_id=request_id_var.get("-"),
        details_json=sanitized_details,
        previous_hash=previous_hash,
        entry_hash=entry_hash,
        created_at=now.replace(microsecond=0),
    )
    db.add(log)
    if commit:
        db.commit()
        db.refresh(log)
    else:
        db.flush()
    return log


def verify_audit_chain(db: Session, tenant_id: str) -> dict[str, Any]:
    """Verify integrity of the tenant's hash-chained audit trail."""
    entries = db.scalars(
        select(AuditLog)
        .where(AuditLog.tenant_id == tenant_id)
        .order_by(AuditLog.sequence_num.asc())
    ).all()
    expected_prev = GENESIS_HASH
    for idx, entry in enumerate(entries):
        created_dt = entry.created_at
        if created_dt.tzinfo is None:
            created_dt = created_dt.replace(tzinfo=timezone.utc)
        recomputed = _compute_entry_hash(
            previous_hash=entry.previous_hash,
            tenant_id=entry.tenant_id,
            actor_user_id=entry.actor_user_id,
            action=entry.action,
            resource_type=entry.resource_type,
            resource_id=entry.resource_id,
            outcome=entry.outcome,
            details_json=entry.details_json,
            created_at_iso=created_dt.replace(microsecond=0).isoformat(),
        )
        if entry.previous_hash != expected_prev or entry.entry_hash != recomputed:
            return {
                "valid": False,
                "checked_entries": idx + 1,
                "total_entries": len(entries),
                "broken_entry_id": entry.id,
            }
        expected_prev = entry.entry_hash
    return {
        "valid": True,
        "checked_entries": len(entries),
        "total_entries": len(entries),
        "broken_entry_id": None,
    }
