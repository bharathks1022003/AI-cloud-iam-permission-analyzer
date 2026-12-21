"""AWS multi-account integration, STS connection verification, IAM scanning, and inventory APIs."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.analyzer.engine import analyze_iam_policy
from app.api.deps import AuthContext, get_current_auth, require_roles
from app.audit.service import record_audit_event
from app.aws.client import verify_cross_account_connection
from app.aws.scanner import (
    build_cross_account_trust_policy,
    build_least_privilege_scanner_policy,
    scan_aws_account_iam,
)
from app.aws.secrets import retrieve_connection_external_id, store_connection_external_id
from app.aws.validation import (
    validate_aws_account_id,
    validate_external_id,
    validate_region,
    validate_role_arn,
)
from app.core.database import get_db
from app.core.exceptions import ConflictError, ExternalServiceError, NotFoundError
from app.core.security import utcnow
from app.models.aws import (
    AWSAccount,
    AWSAccountConnection,
    IAMGroup,
    IAMPolicy,
    IAMRole,
    IAMUser,
    PolicyVersion,
    ScanJob,
    ScanResult,
)
from app.models.security import PolicyFinding, RiskAssessment
from app.schemas.common import MessageResponse
from app.schemas.iam import (
    AWSAccountCreateRequest,
    AWSAccountUpdateRequest,
    AWSConnectionConfigureRequest,
    TriggerScanRequest,
)

aws_accounts_router = APIRouter(prefix="/aws/accounts", tags=["AWS Accounts"])
aws_connections_router = APIRouter(prefix="/aws/connections", tags=["AWS Connections"])
aws_scans_router = APIRouter(prefix="/aws/scans", tags=["AWS Scans"])
iam_users_router = APIRouter(prefix="/iam/users", tags=["IAM Users"])
iam_roles_router = APIRouter(prefix="/iam/roles", tags=["IAM Roles"])
iam_policies_router = APIRouter(prefix="/iam/policies", tags=["IAM Policies"])


# ----------------- AWS ACCOUNTS -----------------
@aws_accounts_router.get("")
def list_aws_accounts(auth: AuthContext = Depends(get_current_auth), db: Session = Depends(get_db)) -> list[dict]:
    accounts = db.scalars(
        select(AWSAccount)
        .where(AWSAccount.tenant_id == auth.tenant_id, AWSAccount.deleted_at.is_(None))
        .order_by(AWSAccount.created_at.desc())
    ).all()
    out = []
    for a in accounts:
        conn = db.scalar(select(AWSAccountConnection).where(AWSAccountConnection.account_id == a.id))
        out.append({
            "id": a.id,
            "account_name": a.account_name,
            "aws_account_id": a.aws_account_id,
            "region": a.region,
            "environment": a.environment,
            "connection_status": a.connection_status,
            "description": a.description,
            "last_successful_scan_at": a.last_successful_scan_at.isoformat() if a.last_successful_scan_at else None,
            "role_arn": conn.role_arn if conn else None,
            "auth_method": conn.auth_method if conn else None,
            "last_verified_at": conn.last_verified_at.isoformat() if conn and conn.last_verified_at else None,
            "last_error": conn.last_error if conn else None,
            "created_at": a.created_at.isoformat(),
        })
    return out


@aws_accounts_router.post("", status_code=201)
def create_aws_account(
    payload: AWSAccountCreateRequest,
    auth: AuthContext = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> dict:
    acct_id = validate_aws_account_id(payload.aws_account_id)
    region = validate_region(payload.region)
    existing = db.scalar(
        select(AWSAccount).where(
            AWSAccount.tenant_id == auth.tenant_id,
            AWSAccount.aws_account_id == acct_id,
            AWSAccount.deleted_at.is_(None),
        )
    )
    if existing:
        raise ConflictError("This AWS account ID is already registered in your organization.")

    # Account removal is soft-delete based, while the database keeps a unique
    # tenant/account constraint. Restore a previously removed record instead
    # of inserting a duplicate row and turning re-registration into a 500.
    previously_deleted = db.scalar(
        select(AWSAccount).where(
            AWSAccount.tenant_id == auth.tenant_id,
            AWSAccount.aws_account_id == acct_id,
            AWSAccount.deleted_at.is_not(None),
        )
    )
    if previously_deleted:
        previously_deleted.deleted_at = None
        previously_deleted.account_name = payload.account_name.strip()
        previously_deleted.region = region
        previously_deleted.environment = payload.environment
        previously_deleted.description = payload.description
        previously_deleted.connection_status = "DISCONNECTED"
        if previously_deleted.connection:
            previously_deleted.connection.status = "DISCONNECTED"
            previously_deleted.connection.external_id_encrypted = None
            previously_deleted.connection.secret_ref = None
            previously_deleted.connection.last_verified_at = None
            previously_deleted.connection.last_error = None
        record_audit_event(
            db,
            tenant_id=auth.tenant_id,
            actor_user_id=auth.user.id,
            actor_email=auth.user.email,
            action="AWS_ACCOUNT_RE_REGISTERED",
            resource_type="aws_account",
            resource_id=previously_deleted.id,
            ip_address=auth.ip_address,
            details={"aws_account_id": acct_id, "region": region, "environment": payload.environment},
        )
        db.commit()
        db.refresh(previously_deleted)
        return {
            "id": previously_deleted.id,
            "account_name": previously_deleted.account_name,
            "aws_account_id": previously_deleted.aws_account_id,
            "region": previously_deleted.region,
            "environment": previously_deleted.environment,
            "connection_status": previously_deleted.connection_status,
        }

    account = AWSAccount(
        tenant_id=auth.tenant_id,
        account_name=payload.account_name.strip(),
        aws_account_id=acct_id,
        region=region,
        environment=payload.environment,
        description=payload.description,
        connection_status="DISCONNECTED",
        created_by_id=auth.user.id,
    )
    db.add(account)
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="AWS_ACCOUNT_REGISTERED",
        resource_type="aws_account",
        ip_address=auth.ip_address,
        details={"aws_account_id": acct_id, "region": region, "environment": payload.environment},
    )
    db.commit()
    db.refresh(account)
    return {
        "id": account.id,
        "account_name": account.account_name,
        "aws_account_id": account.aws_account_id,
        "region": account.region,
        "environment": account.environment,
        "connection_status": account.connection_status,
    }


@aws_accounts_router.put("/{account_id}")
def update_aws_account(
    account_id: str,
    payload: AWSAccountUpdateRequest,
    auth: AuthContext = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> dict:
    account = db.scalar(
        select(AWSAccount).where(AWSAccount.id == account_id, AWSAccount.tenant_id == auth.tenant_id, AWSAccount.deleted_at.is_(None))
    )
    if account is None:
        raise NotFoundError("AWS account not found.")
    if payload.account_name is not None:
        account.account_name = payload.account_name.strip()
    if payload.region is not None:
        account.region = validate_region(payload.region)
    if payload.environment is not None:
        account.environment = payload.environment
    if payload.description is not None:
        account.description = payload.description
    db.commit()
    return {"id": account.id, "account_name": account.account_name, "region": account.region, "environment": account.environment}


@aws_accounts_router.delete("/{account_id}", response_model=MessageResponse)
def delete_aws_account(
    account_id: str,
    auth: AuthContext = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> MessageResponse:
    account = db.scalar(
        select(AWSAccount).where(AWSAccount.id == account_id, AWSAccount.tenant_id == auth.tenant_id, AWSAccount.deleted_at.is_(None))
    )
    if account is None:
        raise NotFoundError("AWS account not found.")
    account.deleted_at = utcnow()
    account.connection_status = "DISCONNECTED"
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="AWS_ACCOUNT_DISCONNECTED",
        resource_type="aws_account",
        resource_id=account.id,
        ip_address=auth.ip_address,
        details={"aws_account_id": account.aws_account_id},
    )
    db.commit()
    return MessageResponse(message="AWS account removed and marked disconnected.")


# ----------------- AWS CONNECTIONS -----------------
@aws_connections_router.get("/templates")
def get_connection_templates(
    trusted_account_id: str = Query(default="123456789012", pattern=r"^\d{12}$"),
    external_id: str = Query(default="CHANGE_ME_UNIQUE_EXTERNAL_ID_123456"),
    auth: AuthContext = Depends(get_current_auth),
) -> dict:
    """Return documented least-privilege scanner IAM policy and confused-deputy-safe trust policy."""
    return {
        "scanner_policy_json": build_least_privilege_scanner_policy(),
        "trust_policy_json": build_cross_account_trust_policy(trusted_account_id, external_id),
        "notes": [
            "Replace trusted_account_id with the AWS account hosting this Cloud IAM Permission Analyzer instance.",
            "Generate a unique cryptographically random External ID (16+ chars) per tenant/account.",
            "Attach only read-only permissions to the scanner role. Never attach AdministratorAccess.",
        ],
    }


@aws_connections_router.post("", status_code=201)
def configure_connection(
    payload: AWSConnectionConfigureRequest,
    auth: AuthContext = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> dict:
    account = db.scalar(
        select(AWSAccount).where(AWSAccount.id == payload.account_id, AWSAccount.tenant_id == auth.tenant_id, AWSAccount.deleted_at.is_(None))
    )
    if account is None:
        raise NotFoundError("AWS account not found.")
    role_arn = validate_role_arn(payload.role_arn, expected_account_id=account.aws_account_id)
    ext_id = validate_external_id(payload.external_id)
    enc_ext, secret_ref = store_connection_external_id(account.aws_account_id, ext_id)

    conn = db.scalar(select(AWSAccountConnection).where(AWSAccountConnection.account_id == account.id))
    if conn is None:
        conn = AWSAccountConnection(
            tenant_id=auth.tenant_id,
            account_id=account.id,
            auth_method=payload.auth_method,
            role_arn=role_arn,
            external_id_encrypted=enc_ext,
            secret_ref=secret_ref,
            session_duration_seconds=payload.session_duration_seconds,
            status="CONFIGURED",
            read_only_enforced=True,
        )
        db.add(conn)
    else:
        conn.auth_method = payload.auth_method
        conn.role_arn = role_arn
        conn.external_id_encrypted = enc_ext
        conn.secret_ref = secret_ref
        conn.session_duration_seconds = payload.session_duration_seconds
        conn.status = "CONFIGURED"
        conn.last_error = None

    account.connection_status = "PENDING_VERIFICATION"
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="AWS_CONNECTION_CONFIGURED",
        resource_type="aws_connection",
        resource_id=account.id,
        ip_address=auth.ip_address,
        details={"aws_account_id": account.aws_account_id, "role_arn": role_arn, "auth_method": payload.auth_method},
    )
    db.commit()
    return {"account_id": account.id, "role_arn": role_arn, "status": conn.status, "read_only_enforced": True}


@aws_connections_router.post("/{account_id}/verify")
def verify_connection(
    account_id: str,
    auth: AuthContext = Depends(require_roles("ADMIN", "SECURITY_ANALYST")),
    db: Session = Depends(get_db),
) -> dict:
    account = db.scalar(
        select(AWSAccount).where(AWSAccount.id == account_id, AWSAccount.tenant_id == auth.tenant_id, AWSAccount.deleted_at.is_(None))
    )
    if account is None:
        raise NotFoundError("AWS account not found.")
    conn = db.scalar(select(AWSAccountConnection).where(AWSAccountConnection.account_id == account.id))
    if conn is None:
        raise NotFoundError("No role connection is configured for this AWS account.")

    ext_id = retrieve_connection_external_id(conn.external_id_encrypted, conn.secret_ref)
    try:
        result = verify_cross_account_connection(
            role_arn=conn.role_arn,
            region=account.region,
            external_id=ext_id,
            duration_seconds=conn.session_duration_seconds,
        )
        conn.status = "CONNECTED"
        conn.last_verified_at = utcnow()
        conn.last_error = None
        account.connection_status = "CONNECTED"
        outcome = "SUCCESS"
    except ExternalServiceError as exc:
        conn.status = "ERROR"
        conn.last_error = exc.message
        account.connection_status = "ERROR"
        result = {"verified": False, "error": exc.message}
        outcome = "FAILURE"

    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="AWS_CONNECTION_VERIFIED",
        resource_type="aws_connection",
        resource_id=account.id,
        outcome=outcome,
        ip_address=auth.ip_address,
        details={"aws_account_id": account.aws_account_id, "verified": result.get("verified", False)},
    )
    db.commit()
    return result


@aws_connections_router.post("/{account_id}/disconnect", response_model=MessageResponse)
def disconnect_connection(
    account_id: str,
    auth: AuthContext = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> MessageResponse:
    account = db.scalar(
        select(AWSAccount).where(AWSAccount.id == account_id, AWSAccount.tenant_id == auth.tenant_id)
    )
    if account is None:
        raise NotFoundError("AWS account not found.")
    conn = db.scalar(select(AWSAccountConnection).where(AWSAccountConnection.account_id == account.id))
    if conn:
        conn.status = "DISCONNECTED"
        conn.external_id_encrypted = None
    account.connection_status = "DISCONNECTED"
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="AWS_ACCOUNT_DISCONNECTED",
        resource_type="aws_account",
        resource_id=account.id,
        ip_address=auth.ip_address,
        details={"aws_account_id": account.aws_account_id},
    )
    db.commit()
    return MessageResponse(message="AWS account connection disconnected.")


# ----------------- AWS SCANS -----------------
@aws_scans_router.get("")
def list_scan_jobs(
    account_id: str | None = Query(default=None),
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> list[dict]:
    stmt = select(ScanJob).where(ScanJob.tenant_id == auth.tenant_id)
    if account_id:
        stmt = stmt.where(ScanJob.account_id == account_id)
    jobs = db.scalars(stmt.order_by(ScanJob.created_at.desc()).limit(50)).all()
    acct_map = {
        a.id: {"name": a.account_name, "aws_account_id": a.aws_account_id}
        for a in db.scalars(select(AWSAccount).where(AWSAccount.tenant_id == auth.tenant_id)).all()
    }
    return [
        {
            "id": j.id,
            "account_id": j.account_id,
            "account_name": acct_map.get(j.account_id, {}).get("name", "Unknown"),
            "aws_account_id": acct_map.get(j.account_id, {}).get("aws_account_id", ""),
            "status": j.status,
            "scan_type": j.scan_type,
            "principals_scanned": j.principals_scanned,
            "policies_scanned": j.policies_scanned,
            "findings_created": j.findings_created,
            "overall_risk_score": j.overall_risk_score,
            "error_message": j.error_message,
            "started_at": j.started_at.isoformat() if j.started_at else None,
            "completed_at": j.completed_at.isoformat() if j.completed_at else None,
            "created_at": j.created_at.isoformat(),
        }
        for j in jobs
    ]


@aws_scans_router.post("", status_code=201)
def run_iam_scan(
    payload: TriggerScanRequest,
    auth: AuthContext = Depends(require_roles("ADMIN", "SECURITY_ANALYST")),
    db: Session = Depends(get_db),
) -> dict:
    """Execute a real read-only AWS IAM scan via STS AssumeRole and analyze all discovered policies."""
    account = db.scalar(
        select(AWSAccount).where(AWSAccount.id == payload.account_id, AWSAccount.tenant_id == auth.tenant_id, AWSAccount.deleted_at.is_(None))
    )
    if account is None:
        raise NotFoundError("AWS account not found.")
    conn = db.scalar(select(AWSAccountConnection).where(AWSAccountConnection.account_id == account.id))
    if conn is None:
        raise NotFoundError("Configure an IAM cross-account role connection before scanning.")

    job = ScanJob(
        tenant_id=auth.tenant_id,
        account_id=account.id,
        triggered_by_id=auth.user.id,
        status="RUNNING",
        scan_type="FULL_IAM",
        started_at=utcnow(),
    )
    db.add(job)
    db.flush()

    stale_users_removed = 0
    try:
        ext_id = retrieve_connection_external_id(conn.external_id_encrypted, conn.secret_ref)
        snapshot = scan_aws_account_iam(
            role_arn=conn.role_arn,
            region=account.region,
            external_id=ext_id,
            session_duration_seconds=conn.session_duration_seconds,
            include_aws_managed=payload.include_aws_managed,
        )
        # Reconcile and upsert Users. A successful full snapshot is authoritative;
        # rows missing from AWS are stale dashboard inventory and must be removed.
        snapshot_user_arns = {u["arn"] for u in snapshot["users"]}
        existing_users = db.scalars(select(IAMUser).where(IAMUser.account_id == account.id)).all()
        for existing_user in existing_users:
            if existing_user.arn not in snapshot_user_arns:
                db.delete(existing_user)
                stale_users_removed += 1

        for u in snapshot["users"]:
            row = db.scalar(select(IAMUser).where(IAMUser.account_id == account.id, IAMUser.arn == u["arn"]))
            if row is None:
                row = IAMUser(tenant_id=auth.tenant_id, account_id=account.id, **u)
                db.add(row)
            else:
                for k, v in u.items():
                    setattr(row, k, v)
        # Upsert Roles
        for r in snapshot["roles"]:
            row = db.scalar(select(IAMRole).where(IAMRole.account_id == account.id, IAMRole.arn == r["arn"]))
            if row is None:
                row = IAMRole(tenant_id=auth.tenant_id, account_id=account.id, **r)
                db.add(row)
            else:
                for k, v in r.items():
                    setattr(row, k, v)
        # Upsert Groups
        for g in snapshot["groups"]:
            row = db.scalar(select(IAMGroup).where(IAMGroup.account_id == account.id, IAMGroup.arn == g["arn"]))
            if row is None:
                row = IAMGroup(tenant_id=auth.tenant_id, account_id=account.id, **g)
                db.add(row)
            else:
                for k, v in g.items():
                    setattr(row, k, v)
        db.flush()

        # Analyze policies & store findings
        total_findings = 0
        max_score = 0
        sev_totals = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFORMATIONAL": 0}
        for p in snapshot["policies"]:
            pol_row = db.scalar(select(IAMPolicy).where(IAMPolicy.account_id == account.id, IAMPolicy.arn == p["arn"]))
            if pol_row is None:
                pol_row = IAMPolicy(
                    tenant_id=auth.tenant_id,
                    account_id=account.id,
                    policy_name=p["policy_name"],
                    arn=p["arn"],
                    policy_type=p["policy_type"],
                    principal_arn=p["principal_arn"],
                    principal_name=p["principal_name"],
                    principal_type=p["principal_type"],
                    default_version_id=p["default_version_id"],
                    document_json=p["document_json"],
                    attachment_count=p["attachment_count"],
                )
                db.add(pol_row)
                db.flush()
            else:
                pol_row.document_json = p["document_json"]
                pol_row.default_version_id = p["default_version_id"]
                pol_row.attachment_count = p["attachment_count"]

            for ver in p.get("versions", []):
                vrow = db.scalar(
                    select(PolicyVersion).where(PolicyVersion.policy_id == pol_row.id, PolicyVersion.version_id == ver["version_id"])
                )
                if vrow is None:
                    db.add(
                        PolicyVersion(
                            tenant_id=auth.tenant_id,
                            policy_id=pol_row.id,
                            version_id=ver["version_id"],
                            is_default=ver["is_default"],
                            document_json=ver["document_json"],
                            aws_created_at=ver.get("aws_created_at"),
                        )
                    )

            report = analyze_iam_policy(
                p["document_json"],
                policy_name=p["policy_name"],
                iam_principal=p["principal_arn"] or p["principal_name"] or "unknown",
                aws_account_id=account.aws_account_id,
            )
            pol_row.risk_score = report.overall_risk_score
            pol_row.highest_severity = report.highest_severity
            max_score = max(max_score, report.overall_risk_score)

            for f in report.findings:
                sev_totals[f.severity] = sev_totals.get(f.severity, 0) + 1
                existing_f = db.scalar(
                    select(PolicyFinding).where(
                        PolicyFinding.tenant_id == auth.tenant_id,
                        PolicyFinding.fingerprint == f.fingerprint,
                    )
                )
                if existing_f:
                    existing_f.occurrence_count += 1
                    existing_f.scan_job_id = job.id
                    existing_f.detected_at = f.detected_at
                else:
                    db.add(
                        PolicyFinding(
                            tenant_id=auth.tenant_id,
                            account_id=account.id,
                            aws_account_id=account.aws_account_id,
                            policy_id=pol_row.id,
                            scan_job_id=job.id,
                            rule_code=f.rule_code,
                            fingerprint=f.fingerprint,
                            iam_principal=f.iam_principal,
                            policy_name=f.policy_name,
                            risk_category=f.risk_category,
                            finding_type=f.finding_type,
                            severity=f.severity,
                            risk_score=f.risk_score,
                            status="OPEN",
                            affected_actions_json=f.affected_actions,
                            affected_resources_json=f.affected_resources,
                            explanation=f.explanation,
                            potential_impact=f.potential_impact,
                            recommended_remediation=f.recommended_remediation,
                            evidence_json=f.evidence,
                            detected_at=f.detected_at,
                        )
                    )
                    total_findings += 1

        now = utcnow()
        job.status = "COMPLETED"
        job.completed_at = now
        job.principals_scanned = len(snapshot["users"]) + len(snapshot["roles"]) + len(snapshot["groups"])
        job.policies_scanned = len(snapshot["policies"])
        job.findings_created = total_findings
        job.overall_risk_score = max_score
        account.last_successful_scan_at = now
        account.connection_status = "CONNECTED"
        db.add(
            ScanResult(
                tenant_id=auth.tenant_id,
                scan_job_id=job.id,
                summary_json={
                    "users": len(snapshot["users"]),
                    "roles": len(snapshot["roles"]),
                    "groups": len(snapshot["groups"]),
                    "policies": len(snapshot["policies"]),
                },
                severity_counts_json=sev_totals,
                coverage_notes="Static read-only IAM policy scan completed via STS AssumeRole.",
            )
        )
        db.add(
            RiskAssessment(
                tenant_id=auth.tenant_id,
                account_id=account.id,
                scan_job_id=job.id,
                risk_score=max_score,
                severity="CRITICAL" if max_score >= 85 else ("HIGH" if max_score >= 65 else ("MEDIUM" if max_score >= 40 else "LOW")),
                critical_count=sev_totals["CRITICAL"],
                high_count=sev_totals["HIGH"],
                medium_count=sev_totals["MEDIUM"],
                low_count=sev_totals["LOW"],
                info_count=sev_totals["INFORMATIONAL"],
                evaluation_notes="Deterministic account scan risk summary.",
            )
        )
        outcome = "SUCCESS"
    except Exception as exc:
        job.status = "FAILED"
        job.completed_at = utcnow()
        job.error_message = exc.message if isinstance(exc, ExternalServiceError) else "IAM scan failed."
        outcome = "FAILURE"

    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="IAM_SCAN_EXECUTED",
        resource_type="scan_job",
        resource_id=job.id,
        outcome=outcome,
        ip_address=auth.ip_address,
        details={
            "aws_account_id": account.aws_account_id,
            "status": job.status,
            "findings_created": job.findings_created,
            "stale_iam_users_removed": stale_users_removed,
        },
    )
    db.commit()
    db.refresh(job)
    return {
        "id": job.id,
        "status": job.status,
        "principals_scanned": job.principals_scanned,
        "policies_scanned": job.policies_scanned,
        "findings_created": job.findings_created,
        "overall_risk_score": job.overall_risk_score,
        "stale_iam_users_removed": stale_users_removed,
        "error_message": job.error_message,
    }


# ----------------- IAM INVENTORY -----------------
@iam_users_router.get("")
def list_iam_users(
    account_id: str | None = Query(default=None),
    search: str | None = Query(default=None),
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> list[dict]:
    stmt = select(IAMUser).where(IAMUser.tenant_id == auth.tenant_id)
    if account_id:
        stmt = stmt.where(IAMUser.account_id == account_id)
    if search:
        stmt = stmt.where(IAMUser.user_name.ilike(f"%{search.strip()}%"))
    rows = db.scalars(stmt.order_by(IAMUser.user_name.asc())).all()
    return [
        {
            "id": u.id,
            "account_id": u.account_id,
            "user_name": u.user_name,
            "arn": u.arn,
            "mfa_enabled": u.mfa_enabled,
            "access_key_count": u.access_key_count,
            "has_console_access": u.has_console_access,
            "permissions_boundary_arn": u.permissions_boundary_arn,
            "attached_policies": u.attached_policies_json,
            "groups": u.groups_json,
            "password_last_used": u.password_last_used.isoformat() if u.password_last_used else None,
        }
        for u in rows
    ]


@iam_roles_router.get("")
def list_iam_roles(
    account_id: str | None = Query(default=None),
    search: str | None = Query(default=None),
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> list[dict]:
    stmt = select(IAMRole).where(IAMRole.tenant_id == auth.tenant_id)
    if account_id:
        stmt = stmt.where(IAMRole.account_id == account_id)
    if search:
        stmt = stmt.where(IAMRole.role_name.ilike(f"%{search.strip()}%"))
    rows = db.scalars(stmt.order_by(IAMRole.role_name.asc())).all()
    return [
        {
            "id": r.id,
            "account_id": r.account_id,
            "role_name": r.role_name,
            "arn": r.arn,
            "description": r.description,
            "max_session_duration": r.max_session_duration,
            "trust_policy": r.trust_policy_json,
            "permissions_boundary_arn": r.permissions_boundary_arn,
            "attached_policies": r.attached_policies_json,
            "is_service_linked": r.is_service_linked,
        }
        for r in rows
    ]


@iam_policies_router.get("")
def list_iam_policies(
    account_id: str | None = Query(default=None),
    policy_type: str | None = Query(default=None),
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> list[dict]:
    stmt = select(IAMPolicy).where(IAMPolicy.tenant_id == auth.tenant_id)
    if account_id:
        stmt = stmt.where(IAMPolicy.account_id == account_id)
    if policy_type:
        stmt = stmt.where(IAMPolicy.policy_type == policy_type.upper())
    rows = db.scalars(stmt.order_by(IAMPolicy.risk_score.desc(), IAMPolicy.created_at.desc())).all()
    return [
        {
            "id": p.id,
            "account_id": p.account_id,
            "policy_name": p.policy_name,
            "arn": p.arn,
            "policy_type": p.policy_type,
            "principal_name": p.principal_name,
            "principal_type": p.principal_type,
            "default_version_id": p.default_version_id,
            "risk_score": p.risk_score,
            "highest_severity": p.highest_severity,
            "attachment_count": p.attachment_count,
            "document": p.document_json,
            "created_at": p.created_at.isoformat(),
        }
        for p in rows
    ]
