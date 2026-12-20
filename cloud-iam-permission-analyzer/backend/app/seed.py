"""Idempotent database bootstrap seeding roles, permissions, risk rules, and OWASP ASI controls."""

from __future__ import annotations

import os
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai_security.owasp_asi import build_owasp_asi_assessments
from app.analyzer.rules import RULE_CATALOG
from app.core.database import Base, SessionLocal, engine
from app.core.security import hash_password
from app.models.auth import (
    ApplicationRole,
    Department,
    Permission,
    RolePermission,
    Tenant,
    User,
    UserRole,
)
from app.models.security import AISecurityAssessment, RiskRule

ROLE_DEFINITIONS = [
    ("ADMIN", "Administrator", "Full application administration, user management, AWS accounts, approvals, and audit logs."),
    ("SECURITY_ANALYST", "Security Analyst", "Analyze IAM policies, review findings, generate reports, and propose least-privilege policies."),
    ("AUDITOR", "Auditor", "Read-only access to security reports, findings, and tamper-evident audit logs."),
    ("EMPLOYEE", "Employee", "View assigned application roles, submit access requests, and inspect personal access history."),
]

PERMISSION_DEFINITIONS = [
    ("users:manage", "users", "Create, edit, deactivate, and assign roles to application users."),
    ("employees:manage", "employees", "Onboard, update, map identities, and offboard employees."),
    ("departments:manage", "departments", "Create and manage organizational departments."),
    ("aws:manage", "aws", "Register, connect, verify, and disconnect AWS accounts."),
    ("aws:scan", "aws", "Execute read-only AWS IAM scans."),
    ("analyzer:run", "analyzer", "Analyze IAM policies and inspect findings."),
    ("findings:review", "findings", "Update finding statuses and record false-positive reviews."),
    ("recommendations:review", "recommendations", "Review and approve least-privilege policy recommendations."),
    ("access:request", "access", "Submit access requests."),
    ("access:approve", "access", "Approve or reject access requests with separation of duties."),
    ("provisioning:execute", "provisioning", "Preview or execute approved provisioning workflows."),
    ("reports:generate", "reports", "Generate PDF, CSV, and JSON security reports."),
    ("reports:read", "reports", "Read and download generated security reports."),
    ("audit:read", "audit", "Search, export, and verify audit logs."),
    ("ai_security:manage", "ai_security", "Inspect OWASP ASI controls and operate kill switch."),
]

ROLE_PERMISSIONS_MAP = {
    "ADMIN": [p[0] for p in PERMISSION_DEFINITIONS],
    "SECURITY_ANALYST": [
        "aws:scan",
        "analyzer:run",
        "findings:review",
        "recommendations:review",
        "access:request",
        "reports:generate",
        "reports:read",
        "ai_security:manage",
    ],
    "AUDITOR": ["reports:read", "audit:read"],
    "EMPLOYEE": ["access:request"],
}


def seed_database(
    db: Session,
    *,
    tenant_name: str = "Enterprise Security Corp",
    tenant_slug: str = "enterprise-security",
    initial_admin_email: str | None = None,
    initial_admin_password: str | None = None,
) -> Tenant:
    """Seed foundational tenant, RBAC roles, permissions, risk rules, and OWASP ASI assessments."""
    tenant = db.scalar(select(Tenant).where(Tenant.slug == tenant_slug))
    if tenant is None:
        tenant = Tenant(
            name=tenant_name,
            slug=tenant_slug,
            is_active=True,
            settings_json={
                "max_session_minutes": 15,
                "require_mfa_for_admins": True,
                "default_scan_region": "us-east-1",
                "default_provisioning_mode": "DRY_RUN",
                "ai_max_actions_per_hour": 60,
            },
        )
        db.add(tenant)
        db.flush()

    # Permissions
    perm_map: dict[str, Permission] = {}
    for code, module, desc in PERMISSION_DEFINITIONS:
        perm = db.scalar(select(Permission).where(Permission.code == code))
        if perm is None:
            perm = Permission(code=code, module=module, description=desc)
            db.add(perm)
            db.flush()
        perm_map[code] = perm

    # Roles & Role-Permission mappings
    role_map: dict[str, ApplicationRole] = {}
    for name, display, desc in ROLE_DEFINITIONS:
        role = db.scalar(select(ApplicationRole).where(ApplicationRole.name == name))
        if role is None:
            role = ApplicationRole(name=name, display_name=display, description=desc, is_system=True)
            db.add(role)
            db.flush()
        role_map[name] = role
        for pcode in ROLE_PERMISSIONS_MAP[name]:
            perm = perm_map[pcode]
            existing_rp = db.scalar(
                select(RolePermission).where(RolePermission.role_id == role.id, RolePermission.permission_id == perm.id)
            )
            if existing_rp is None:
                db.add(RolePermission(role_id=role.id, permission_id=perm.id))

    # Default departments
    for dname, ddesc, cc in [
        ("Cloud Security", "Identity, IAM governance, and cloud posture engineering", "CC-SEC-100"),
        ("Platform Engineering", "Kubernetes, CI/CD, and AWS infrastructure operations", "CC-PLT-200"),
        ("Compliance & Audit", "Internal audit, SOC 2, and regulatory readiness", "CC-AUD-300"),
    ]:
        existing_dept = db.scalar(
            select(Department).where(Department.tenant_id == tenant.id, Department.name == dname)
        )
        if existing_dept is None:
            db.add(Department(tenant_id=tenant.id, name=dname, description=ddesc, cost_center=cc))

    # Risk rules catalog
    for r in RULE_CATALOG:
        existing_rule = db.scalar(select(RiskRule).where(RiskRule.rule_code == r.rule_code))
        if existing_rule is None:
            db.add(
                RiskRule(
                    rule_code=r.rule_code,
                    title=r.title,
                    category=r.category,
                    severity=r.severity,
                    base_score=r.base_score,
                    finding_type=r.finding_type,
                    description=r.description,
                    remediation_guidance=r.remediation_guidance,
                    is_enabled=True,
                )
            )

    # OWASP Agentic Top 10 (2026) baseline assessments
    now = datetime.now(timezone.utc)
    for item in build_owasp_asi_assessments(tenant.id):
        existing_ai = db.scalar(
            select(AISecurityAssessment).where(
                AISecurityAssessment.tenant_id == tenant.id,
                AISecurityAssessment.category_code == item["category_code"],
            )
        )
        if existing_ai is None:
            db.add(
                AISecurityAssessment(
                    tenant_id=tenant.id,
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

    # Optional initial admin (strictly env-driven, no hardcoded secret in code)
    if initial_admin_email and initial_admin_password:
        email_clean = initial_admin_email.strip().lower()
        admin_user = db.scalar(select(User).where(User.tenant_id == tenant.id, User.email == email_clean))
        if admin_user is None:
            admin_user = User(
                tenant_id=tenant.id,
                email=email_clean,
                full_name="Platform Administrator",
                password_hash=hash_password(initial_admin_password),
                is_active=True,
                is_verified=True,
            )
            db.add(admin_user)
            db.flush()
            db.add(UserRole(tenant_id=tenant.id, user_id=admin_user.id, role_id=role_map["ADMIN"].id))

    db.commit()
    return tenant


def main() -> None:
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        tenant = seed_database(
            db,
            tenant_name=os.getenv("INITIAL_TENANT_NAME", "Enterprise Security Corp"),
            tenant_slug=os.getenv("INITIAL_TENANT_SLUG", "enterprise-security"),
            initial_admin_email=os.getenv("INITIAL_ADMIN_EMAIL") or None,
            initial_admin_password=os.getenv("INITIAL_ADMIN_PASSWORD") or None,
        )
        print(f"Seeded tenant '{tenant.name}' ({tenant.slug}) successfully.")
    finally:
        db.close()


if __name__ == "__main__":
    main()
