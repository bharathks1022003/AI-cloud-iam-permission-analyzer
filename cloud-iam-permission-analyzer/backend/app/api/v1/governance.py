"""Reports, audit logs, OWASP Agentic AI security center, dashboard metrics, notifications, and settings."""

from __future__ import annotations

import csv
import io
import json
import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, Query
from fastapi.responses import FileResponse, StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.ai_security.owasp_asi import (
    agent_guard,
    build_owasp_asi_assessments,
    inspect_untrusted_content,
    validate_agent_tool_call,
)
from app.api.deps import AuthContext, get_current_auth, require_roles
from app.audit.service import record_audit_event, verify_audit_chain
from app.core.database import get_db
from app.core.exceptions import NotFoundError
from app.core.security import utcnow
from app.models.auth import Employee, Tenant, User
from app.models.aws import AWSAccount, IAMPolicy, IAMRole, IAMUser, ScanJob
from app.models.security import (
    AIAgentAction,
    AISecurityAssessment,
    AccessRequest,
    AuditLog,
    Notification,
    PolicyFinding,
    Recommendation,
    Report,
)
from app.reports.generator import generate_security_report, sanitize_csv_cell
from app.schemas.iam import (
    GenerateReportRequest,
    KillSwitchRequest,
    PromptInspectionRequest,
    SettingsUpdateRequest,
    ToolValidationRequest,
)

reports_router = APIRouter(prefix="/reports", tags=["Reports"])
audit_router = APIRouter(prefix="/audit-logs", tags=["Audit Logs"])
ai_security_router = APIRouter(prefix="/ai-security", tags=["OWASP AI Security"])
dashboard_router = APIRouter(prefix="/dashboard", tags=["Dashboard"])
notifications_router = APIRouter(prefix="/notifications", tags=["Notifications"])
settings_router = APIRouter(prefix="/settings", tags=["Settings"])


# ----------------- DASHBOARD (Real DB Aggregates) -----------------
@dashboard_router.get("/summary")
def dashboard_summary(auth: AuthContext = Depends(get_current_auth), db: Session = Depends(get_db)) -> dict:
    tid = auth.tenant_id
    accounts = db.scalars(select(AWSAccount).where(AWSAccount.tenant_id == tid, AWSAccount.deleted_at.is_(None))).all()
    iam_users_count = db.scalar(select(func.count()).where(IAMUser.tenant_id == tid)) or 0
    iam_roles_count = db.scalar(select(func.count()).where(IAMRole.tenant_id == tid)) or 0
    policies_count = db.scalar(select(func.count()).where(IAMPolicy.tenant_id == tid)) or 0
    employees_count = db.scalar(select(func.count()).where(Employee.tenant_id == tid, Employee.deleted_at.is_(None))) or 0
    users_count = db.scalar(select(func.count()).where(User.tenant_id == tid, User.deleted_at.is_(None))) or 0
    pending_requests = db.scalar(
        select(func.count()).where(AccessRequest.tenant_id == tid, AccessRequest.status.in_(["PENDING", "ANALYST_REVIEWED"]))
    ) or 0
    my_requests = db.scalar(
        select(func.count()).where(AccessRequest.tenant_id == tid, AccessRequest.requester_user_id == auth.user.id)
    ) or 0
    recs_pending = db.scalar(
        select(func.count()).where(Recommendation.tenant_id == tid, Recommendation.review_status == "PENDING_REVIEW")
    ) or 0

    findings = db.scalars(select(PolicyFinding).where(PolicyFinding.tenant_id == tid)).all()
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFORMATIONAL": 0}
    open_findings = 0
    category_counts: dict[str, int] = {}
    for f in findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        if f.status in ("OPEN", "IN_REVIEW"):
            open_findings += 1
        category_counts[f.risk_category] = category_counts.get(f.risk_category, 0) + 1

    avg_risk = round(sum(f.risk_score for f in findings) / len(findings), 1) if findings else 0.0
    recent_scans = db.scalars(
        select(ScanJob).where(ScanJob.tenant_id == tid).order_by(ScanJob.created_at.desc()).limit(6)
    ).all()
    recent_audit = db.scalars(
        select(AuditLog).where(AuditLog.tenant_id == tid).order_by(AuditLog.created_at.desc()).limit(8)
    ).all()

    return {
        "kpis": {
            "connected_accounts": sum(1 for a in accounts if a.connection_status == "CONNECTED"),
            "total_accounts": len(accounts),
            "iam_users": iam_users_count,
            "iam_roles": iam_roles_count,
            "policies_analyzed": policies_count,
            "total_findings": len(findings),
            "open_findings": open_findings,
            "critical_findings": sev_counts["CRITICAL"],
            "high_findings": sev_counts["HIGH"],
            "average_risk_score": avg_risk,
            "pending_recommendations": recs_pending,
            "pending_access_requests": pending_requests,
            "my_access_requests": my_requests,
            "employees": employees_count,
            "app_users": users_count,
        },
        "severity_distribution": [{"name": k, "count": v} for k, v in sev_counts.items()],
        "category_distribution": [
            {"category": k.replace("_", " ").title(), "count": v}
            for k, v in sorted(category_counts.items(), key=lambda x: x[1], reverse=True)
        ],
        "accounts_overview": [
            {
                "id": a.id,
                "account_name": a.account_name,
                "aws_account_id": a.aws_account_id,
                "region": a.region,
                "environment": a.environment,
                "connection_status": a.connection_status,
                "last_successful_scan_at": a.last_successful_scan_at.isoformat() if a.last_successful_scan_at else None,
            }
            for a in accounts
        ],
        "recent_scans": [
            {
                "id": s.id,
                "status": s.status,
                "policies_scanned": s.policies_scanned,
                "findings_created": s.findings_created,
                "overall_risk_score": s.overall_risk_score,
                "created_at": s.created_at.isoformat(),
            }
            for s in recent_scans
        ],
        "recent_audit": [
            {
                "id": a.id,
                "action": a.action,
                "actor_email": a.actor_email,
                "outcome": a.outcome,
                "resource_type": a.resource_type,
                "created_at": a.created_at.isoformat(),
            }
            for a in recent_audit
        ],
        "user_roles": auth.roles,
    }


# ----------------- REPORTS -----------------
@reports_router.get("")
def list_reports(
    auth: AuthContext = Depends(require_roles("ADMIN", "SECURITY_ANALYST", "AUDITOR")),
    db: Session = Depends(get_db),
) -> list[dict]:
    rows = db.scalars(
        select(Report).where(Report.tenant_id == auth.tenant_id).order_by(Report.created_at.desc()).limit(50)
    ).all()
    return [
        {
            "id": r.id,
            "title": r.title,
            "report_format": r.report_format,
            "account_id": r.account_id,
            "file_size_bytes": r.file_size_bytes,
            "sha256_checksum": r.sha256_checksum,
            "summary": r.summary_json,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@reports_router.post("", status_code=201)
def create_report(
    payload: GenerateReportRequest,
    auth: AuthContext = Depends(require_roles("ADMIN", "SECURITY_ANALYST")),
    db: Session = Depends(get_db),
) -> dict:
    tenant = db.scalar(select(Tenant).where(Tenant.id == auth.tenant_id))
    acct_info = None
    f_stmt = select(PolicyFinding).where(PolicyFinding.tenant_id == auth.tenant_id)
    r_stmt = select(Recommendation).where(Recommendation.tenant_id == auth.tenant_id)
    p_stmt = select(func.count()).where(IAMPolicy.tenant_id == auth.tenant_id)
    u_stmt = select(func.count()).where(IAMUser.tenant_id == auth.tenant_id)
    rl_stmt = select(func.count()).where(IAMRole.tenant_id == auth.tenant_id)

    if payload.account_id:
        acct = db.scalar(select(AWSAccount).where(AWSAccount.id == payload.account_id, AWSAccount.tenant_id == auth.tenant_id))
        if acct is None:
            raise NotFoundError("AWS account not found.")
        acct_info = {"account_name": acct.account_name, "aws_account_id": acct.aws_account_id, "region": acct.region}
        f_stmt = f_stmt.where(PolicyFinding.account_id == acct.id)
        r_stmt = r_stmt.where(Recommendation.account_id == acct.id)
        p_stmt = p_stmt.where(IAMPolicy.account_id == acct.id)
        u_stmt = u_stmt.where(IAMUser.account_id == acct.id)
        rl_stmt = rl_stmt.where(IAMRole.account_id == acct.id)

    findings_rows = db.scalars(f_stmt.order_by(PolicyFinding.risk_score.desc())).all()
    rec_rows = db.scalars(r_stmt.order_by(Recommendation.created_at.desc())).all()

    sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    open_cnt = 0
    for f in findings_rows:
        sev[f.severity.lower()] = sev.get(f.severity.lower(), 0) + 1
        if f.status in ("OPEN", "IN_REVIEW"):
            open_cnt += 1

    metrics = {
        "principals_scanned": (db.scalar(u_stmt) or 0) + (db.scalar(rl_stmt) or 0),
        "policies_scanned": db.scalar(p_stmt) or 0,
        "open_findings": open_cnt,
        **sev,
    }
    report_id = str(uuid.uuid4())
    result = generate_security_report(
        report_id=report_id,
        title=payload.title.strip(),
        report_format=payload.report_format,
        organization_name=tenant.name if tenant else "Organization",
        account_info=acct_info,
        metrics=metrics,
        findings=[
            {
                "id": f.id,
                "aws_account_id": f.aws_account_id,
                "iam_principal": f.iam_principal,
                "policy_name": f.policy_name,
                "rule_code": f.rule_code,
                "risk_category": f.risk_category,
                "severity": f.severity,
                "risk_score": f.risk_score,
                "status": f.status,
                "affected_actions": f.affected_actions_json,
                "affected_resources": f.affected_resources_json,
                "recommended_remediation": f.recommended_remediation,
                "detected_at": f.detected_at.isoformat(),
            }
            for f in findings_rows
        ],
        recommendations=[
            {
                "id": r.id,
                "policy_name": r.policy_name,
                "review_status": r.review_status,
                "risk_reduction_estimate": r.risk_reduction_estimate,
                "changes_explanation": r.changes_explanation_json,
            }
            for r in rec_rows
        ],
    )
    report_row = Report(
        id=report_id,
        tenant_id=auth.tenant_id,
        account_id=payload.account_id,
        generated_by_id=auth.user.id,
        title=payload.title.strip(),
        report_format=payload.report_format.upper(),
        file_path=result["file_path"],
        file_size_bytes=result["file_size_bytes"],
        summary_json=result["summary"],
        sha256_checksum=result["sha256_checksum"],
    )
    db.add(report_row)
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="REPORT_GENERATED",
        resource_type="report",
        resource_id=report_id,
        ip_address=auth.ip_address,
        details={"title": payload.title, "format": payload.report_format},
    )
    db.commit()
    return {
        "id": report_row.id,
        "title": report_row.title,
        "report_format": report_row.report_format,
        "file_size_bytes": report_row.file_size_bytes,
        "sha256_checksum": report_row.sha256_checksum,
        "summary": report_row.summary_json,
        "created_at": report_row.created_at.isoformat(),
    }


@reports_router.get("/{report_id}/download")
def download_report(
    report_id: str,
    auth: AuthContext = Depends(require_roles("ADMIN", "SECURITY_ANALYST", "AUDITOR")),
    db: Session = Depends(get_db),
) -> FileResponse:
    report = db.scalar(select(Report).where(Report.id == report_id, Report.tenant_id == auth.tenant_id))
    if report is None:
        raise NotFoundError("Report not found.")
    path = Path(report.file_path).resolve()
    if not path.exists():
        raise NotFoundError("Report file is no longer available on disk.")
    media_map = {"PDF": "application/pdf", "CSV": "text/csv", "JSON": "application/json"}
    return FileResponse(
        path=str(path),
        media_type=media_map.get(report.report_format, "application/octet-stream"),
        filename=path.name,
    )


# ----------------- AUDIT LOGS -----------------
@audit_router.get("")
def list_audit_logs(
    action: str | None = Query(default=None),
    outcome: str | None = Query(default=None),
    search: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=30, ge=1, le=200),
    auth: AuthContext = Depends(require_roles("ADMIN", "AUDITOR")),
    db: Session = Depends(get_db),
) -> dict:
    stmt = select(AuditLog).where(AuditLog.tenant_id == auth.tenant_id)
    if action:
        stmt = stmt.where(AuditLog.action.ilike(f"%{action.strip()}%"))
    if outcome:
        stmt = stmt.where(AuditLog.outcome == outcome.upper())
    if search:
        p = f"%{search.strip()}%"
        stmt = stmt.where(AuditLog.actor_email.ilike(p) | AuditLog.action.ilike(p) | AuditLog.resource_type.ilike(p))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    return {
        "items": [
            {
                "id": a.id,
                "actor_email": a.actor_email,
                "action": a.action,
                "resource_type": a.resource_type,
                "resource_id": a.resource_id,
                "outcome": a.outcome,
                "ip_address": a.ip_address,
                "request_id": a.request_id,
                "details": a.details_json,
                "entry_hash": a.entry_hash,
                "created_at": a.created_at.isoformat(),
            }
            for a in rows
        ],
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": max(1, (total + page_size - 1) // page_size),
    }


@audit_router.get("/verify-integrity")
def verify_audit_integrity(
    auth: AuthContext = Depends(require_roles("ADMIN", "AUDITOR")),
    db: Session = Depends(get_db),
) -> dict:
    return verify_audit_chain(db, auth.tenant_id)


@audit_router.get("/export")
def export_audit_logs(
    fmt: str = Query(default="csv", pattern=r"^(csv|json)$"),
    auth: AuthContext = Depends(require_roles("ADMIN", "AUDITOR")),
    db: Session = Depends(get_db),
) -> StreamingResponse:
    rows = db.scalars(
        select(AuditLog).where(AuditLog.tenant_id == auth.tenant_id).order_by(AuditLog.created_at.desc()).limit(5000)
    ).all()
    if fmt == "json":
        payload = json.dumps(
            [
                {
                    "id": a.id,
                    "actor_email": a.actor_email,
                    "action": a.action,
                    "resource_type": a.resource_type,
                    "outcome": a.outcome,
                    "ip_address": a.ip_address,
                    "details": a.details_json,
                    "entry_hash": a.entry_hash,
                    "created_at": a.created_at.isoformat(),
                }
                for a in rows
            ],
            indent=2,
        )
        return StreamingResponse(
            iter([payload]),
            media_type="application/json",
            headers={"Content-Disposition": "attachment; filename=audit-logs.json"},
        )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Timestamp", "Actor Email", "Action", "Resource Type", "Outcome", "IP Address", "Entry Hash"])
    for a in rows:
        writer.writerow([
            sanitize_csv_cell(a.created_at.isoformat()),
            sanitize_csv_cell(a.actor_email),
            sanitize_csv_cell(a.action),
            sanitize_csv_cell(a.resource_type),
            sanitize_csv_cell(a.outcome),
            sanitize_csv_cell(a.ip_address),
            sanitize_csv_cell(a.entry_hash),
        ])
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=audit-logs.csv"},
    )


# ----------------- OWASP AI SECURITY CENTER -----------------
@ai_security_router.get("/controls")
def list_owasp_asi_controls(
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> dict:
    fresh = build_owasp_asi_assessments(auth.tenant_id)
    now = utcnow()
    for item in fresh:
        row = db.scalar(
            select(AISecurityAssessment).where(
                AISecurityAssessment.tenant_id == auth.tenant_id,
                AISecurityAssessment.category_code == item["category_code"],
            )
        )
        if row is None:
            db.add(
                AISecurityAssessment(
                    tenant_id=auth.tenant_id,
                    category_code=item["category_code"],
                    title=item["title"],
                    status=item["status"],
                    risk_level=item["risk_level"],
                    implemented_controls_json=item["implemented_controls"],
                    outstanding_risks_json=item["outstanding_risks"],
                    evidence_json=item["evidence"],
                    remediation_recommendations_json=item["remediation_recommendations"],
                    last_assessed_at=now,
                )
            )
        else:
            row.status = item["status"]
            row.evidence_json = item["evidence"]
            row.last_assessed_at = now
    db.commit()
    return {
        "reference_url": "https://genai.owasp.org/top-10-for-agentic-applications-2026/",
        "kill_switch_enabled": agent_guard.is_kill_switch_enabled(auth.tenant_id),
        "implemented_count": sum(1 for i in fresh if i["status"] == "IMPLEMENTED"),
        "partial_count": sum(1 for i in fresh if i["status"] == "PARTIAL"),
        "controls": fresh,
    }


@ai_security_router.post("/inspect-content")
def inspect_content_endpoint(
    payload: PromptInspectionRequest,
    auth: AuthContext = Depends(require_roles("ADMIN", "SECURITY_ANALYST")),
    db: Session = Depends(get_db),
) -> dict:
    res = inspect_untrusted_content(payload.content)
    db.add(
        AIAgentAction(
            tenant_id=auth.tenant_id,
            actor_user_id=auth.user.id,
            tool_name="inspect_untrusted_content",
            action_status="BLOCKED" if res["threat_detected"] else "ALLOWED",
            owasp_category="ASI01",
            reason=res["recommendation"],
            input_summary_json={"sha256": res["content_sha256"], "length": len(payload.content)},
        )
    )
    db.commit()
    return res


@ai_security_router.post("/validate-tool")
def validate_tool_endpoint(
    payload: ToolValidationRequest,
    auth: AuthContext = Depends(require_roles("ADMIN", "SECURITY_ANALYST")),
    db: Session = Depends(get_db),
) -> dict:
    res = validate_agent_tool_call(payload.tool_name, payload.arguments, auth.tenant_id)
    db.add(
        AIAgentAction(
            tenant_id=auth.tenant_id,
            actor_user_id=auth.user.id,
            tool_name=payload.tool_name,
            action_status="ALLOWED" if res["allowed"] else "BLOCKED",
            owasp_category=res["owasp_category"],
            reason=res["reason"],
            input_summary_json={"arg_keys": sorted(payload.arguments.keys())},
        )
    )
    db.commit()
    return res


@ai_security_router.post("/kill-switch")
def toggle_kill_switch(
    payload: KillSwitchRequest,
    auth: AuthContext = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> dict:
    agent_guard.set_kill_switch(auth.tenant_id, payload.enabled)
    db.add(
        AIAgentAction(
            tenant_id=auth.tenant_id,
            actor_user_id=auth.user.id,
            tool_name="kill_switch",
            action_status="KILL_SWITCH",
            owasp_category="ASI10",
            reason=payload.reason,
            input_summary_json={"enabled": payload.enabled},
        )
    )
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="AI_KILL_SWITCH_TOGGLED",
        resource_type="ai_security",
        ip_address=auth.ip_address,
        details={"enabled": payload.enabled, "reason": payload.reason},
    )
    db.commit()
    return {"kill_switch_enabled": agent_guard.is_kill_switch_enabled(auth.tenant_id)}


@ai_security_router.get("/actions")
def list_ai_actions(
    auth: AuthContext = Depends(require_roles("ADMIN", "SECURITY_ANALYST", "AUDITOR")),
    db: Session = Depends(get_db),
) -> list[dict]:
    rows = db.scalars(
        select(AIAgentAction)
        .where(AIAgentAction.tenant_id == auth.tenant_id)
        .order_by(AIAgentAction.created_at.desc())
        .limit(50)
    ).all()
    return [
        {
            "id": a.id,
            "tool_name": a.tool_name,
            "action_status": a.action_status,
            "owasp_category": a.owasp_category,
            "reason": a.reason,
            "input_summary": a.input_summary_json,
            "created_at": a.created_at.isoformat(),
        }
        for a in rows
    ]


# ----------------- NOTIFICATIONS -----------------
@notifications_router.get("")
def list_notifications(auth: AuthContext = Depends(get_current_auth), db: Session = Depends(get_db)) -> list[dict]:
    rows = db.scalars(
        select(Notification)
        .where(Notification.tenant_id == auth.tenant_id, Notification.user_id == auth.user.id)
        .order_by(Notification.created_at.desc())
        .limit(30)
    ).all()
    return [
        {
            "id": n.id,
            "title": n.title,
            "message": n.message,
            "severity": n.severity,
            "is_read": n.is_read,
            "link": n.link,
            "created_at": n.created_at.isoformat(),
        }
        for n in rows
    ]


@notifications_router.post("/{notification_id}/read")
def mark_notification_read(
    notification_id: str,
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> dict:
    row = db.scalar(
        select(Notification).where(
            Notification.id == notification_id,
            Notification.user_id == auth.user.id,
            Notification.tenant_id == auth.tenant_id,
        )
    )
    if row is None:
        raise NotFoundError("Notification not found.")
    row.is_read = True
    db.commit()
    return {"id": row.id, "is_read": True}


# ----------------- SETTINGS -----------------
@settings_router.get("")
def get_tenant_settings(auth: AuthContext = Depends(get_current_auth), db: Session = Depends(get_db)) -> dict:
    tenant = db.scalar(select(Tenant).where(Tenant.id == auth.tenant_id))
    return {
        "organization_name": tenant.name if tenant else "",
        "organization_slug": tenant.slug if tenant else "",
        "settings": tenant.settings_json if tenant else {},
    }


@settings_router.put("")
def update_tenant_settings(
    payload: SettingsUpdateRequest,
    auth: AuthContext = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> dict:
    tenant = db.scalar(select(Tenant).where(Tenant.id == auth.tenant_id))
    if tenant is None:
        raise NotFoundError("Tenant not found.")
    current = dict(tenant.settings_json or {})
    for field, val in payload.model_dump(exclude_none=True).items():
        current[field] = val
    tenant.settings_json = current
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="SECURITY_SETTINGS_UPDATED",
        resource_type="tenant_settings",
        resource_id=tenant.id,
        ip_address=auth.ip_address,
        details=payload.model_dump(exclude_none=True),
    )
    db.commit()
    return {"organization_name": tenant.name, "settings": tenant.settings_json}
