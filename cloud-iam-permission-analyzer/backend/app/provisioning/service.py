"""Approval-gated AWS access provisioning service with separation of duties and dry-run default."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.service import record_audit_event
from app.aws.identity_center import assign_permission_set_account, is_identity_center_configured
from app.core.exceptions import AuthorizationError, ConflictError, NotFoundError, ValidationAppError
from app.models.auth import ApplicationRole, Employee, UserRole
from app.models.aws import AWSAccount, AWSIdentityMapping
from app.models.security import AccessRequest, Notification, ProvisioningOperation


def execute_provisioning(
    db: Session,
    *,
    tenant_id: str,
    access_request_id: str,
    actor_user_id: str,
    actor_email: str,
    mode: str = "DRY_RUN",
    confirm_execution: bool = False,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> ProvisioningOperation:
    """Preview (default DRY_RUN) or execute an approved access request safely."""
    req = db.scalar(
        select(AccessRequest).where(
            AccessRequest.id == access_request_id,
            AccessRequest.tenant_id == tenant_id,
        )
    )
    if req is None:
        raise NotFoundError("Access request not found.")
    if req.status not in ("APPROVED", "PROVISIONED"):
        raise ConflictError("Access request must be APPROVED before provisioning.")
    if req.requester_user_id == actor_user_id and mode == "EXECUTE":
        raise AuthorizationError("Separation of duties violation: requester cannot execute their own provisioning.")
    if mode == "EXECUTE" and not confirm_execution:
        raise ValidationAppError("Explicit confirm_execution=true is required for EXECUTE mode.")

    now = datetime.now(timezone.utc)
    expires_at = req.expires_at or (now + timedelta(hours=req.duration_hours))
    before_state: dict[str, Any] = {"access_request_status": req.status, "target_resource": req.target_resource}
    after_state: dict[str, Any] = {"mode": mode, "planned_expires_at": expires_at.isoformat()}
    rollback_plan = (
        f"Revoke assignment for target '{req.target_resource}' on request {req.id}. "
        "For AWS IAM Identity Center, call sso-admin DeleteAccountAssignment with the recorded principal and permission set ARN."
    )
    error_message: str | None = None
    op_status = "PREVIEWED"

    if req.request_type == "APPLICATION_ROLE":
        role = db.scalar(select(ApplicationRole).where(ApplicationRole.name == req.target_resource.upper()))
        if role is None:
            raise ValidationAppError(f"Unknown application role: {req.target_resource}")
        existing = db.scalar(
            select(UserRole).where(
                UserRole.user_id == req.requester_user_id,
                UserRole.role_id == role.id,
                UserRole.tenant_id == tenant_id,
            )
        )
        before_state["already_assigned"] = existing is not None
        after_state["assign_role"] = role.name
        if mode == "EXECUTE":
            if existing is None:
                db.add(
                    UserRole(
                        tenant_id=tenant_id,
                        user_id=req.requester_user_id,
                        role_id=role.id,
                        assigned_by_id=actor_user_id,
                    )
                )
            req.status = "PROVISIONED"
            req.expires_at = expires_at
            op_status = "SUCCEEDED"
            db.add(
                Notification(
                    tenant_id=tenant_id,
                    user_id=req.requester_user_id,
                    title="Access Request Provisioned",
                    message=f"Application role '{role.name}' has been assigned (expires {expires_at.date().isoformat()}).",
                    severity="INFO",
                    link="/dashboard",
                )
            )
    else:
        # AWS IAM Identity Center / Permission Set workflow
        if not req.account_id:
            raise ValidationAppError("An AWS account must be linked to the access request for cloud provisioning.")
        account = db.scalar(
            select(AWSAccount).where(AWSAccount.id == req.account_id, AWSAccount.tenant_id == tenant_id)
        )
        if account is None:
            raise NotFoundError("Target AWS account not found.")
        employee = db.scalar(
            select(Employee).where(Employee.id == req.employee_id, Employee.tenant_id == tenant_id)
        ) if req.employee_id else None
        mapping = None
        if employee:
            mapping = db.scalar(
                select(AWSIdentityMapping).where(
                    AWSIdentityMapping.tenant_id == tenant_id,
                    AWSIdentityMapping.employee_id == employee.id,
                    AWSIdentityMapping.account_id == account.id,
                    AWSIdentityMapping.is_active.is_(True),
                )
            )
        before_state["aws_account_id"] = account.aws_account_id
        before_state["identity_mapped"] = mapping is not None
        after_state["permission_set_arn"] = req.requested_permission_set_arn
        after_state["identity_center_configured"] = is_identity_center_configured()

        if mode == "EXECUTE":
            if not is_identity_center_configured():
                op_status = "FAILED"
                error_message = (
                    "AWS IAM Identity Center is not configured. Run in DRY_RUN mode or configure "
                    "AWS_IDENTITY_CENTER_INSTANCE_ARN and AWS_IDENTITY_CENTER_IDENTITY_STORE_ID."
                )
            elif mapping is None or not req.requested_permission_set_arn:
                op_status = "FAILED"
                error_message = "Employee AWS identity mapping and permission_set_arn are required for live provisioning."
            else:
                result = assign_permission_set_account(
                    target_aws_account_id=account.aws_account_id,
                    principal_id=mapping.external_user_id,
                    permission_set_arn=req.requested_permission_set_arn,
                )
                after_state["aws_assignment_status"] = result
                req.status = "PROVISIONED"
                req.expires_at = expires_at
                op_status = "SUCCEEDED"

    op = ProvisioningOperation(
        tenant_id=tenant_id,
        access_request_id=req.id,
        account_id=req.account_id,
        executed_by_id=actor_user_id,
        mode=mode,
        status=op_status,
        before_state_json=before_state,
        after_state_json=after_state,
        rollback_plan=rollback_plan,
        error_message=error_message,
        executed_at=now,
    )
    db.add(op)
    record_audit_event(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        action=f"PROVISIONING_{mode}",
        resource_type="provisioning_operation",
        resource_id=req.id,
        outcome="SUCCESS" if op_status in ("PREVIEWED", "SUCCEEDED") else "FAILURE",
        ip_address=ip_address,
        user_agent=user_agent,
        details={"mode": mode, "status": op_status, "target_resource": req.target_resource},
    )
    db.commit()
    db.refresh(op)
    return op
