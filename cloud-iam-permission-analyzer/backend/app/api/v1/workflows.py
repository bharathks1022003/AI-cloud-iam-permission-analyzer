"""Access request, approval workflow (separation of duties), and provisioning APIs."""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_current_auth, require_roles
from app.audit.service import record_audit_event
from app.core.database import get_db
from app.core.exceptions import AuthenticationError, AuthorizationError, ConflictError, NotFoundError
from app.core.security import utcnow, verify_password
from app.models.auth import Employee, User
from app.models.security import AccessApproval, AccessRequest, Notification, ProvisioningOperation
from app.provisioning.service import execute_provisioning
from app.schemas.iam import AccessRequestCreate, ApprovalDecisionRequest, ProvisioningRequest

access_requests_router = APIRouter(prefix="/access-requests", tags=["Access Requests"])
approvals_router = APIRouter(prefix="/approvals", tags=["Access Approvals"])
provisioning_router = APIRouter(prefix="/provisioning", tags=["Provisioning"])


def _serialize_request(req: AccessRequest, requester_map: dict[str, str]) -> dict:
    return {
        "id": req.id,
        "requester_user_id": req.requester_user_id,
        "requester_email": requester_map.get(req.requester_user_id, ""),
        "account_id": req.account_id,
        "request_type": req.request_type,
        "target_resource": req.target_resource,
        "requested_permission_set_arn": req.requested_permission_set_arn,
        "justification": req.justification,
        "duration_hours": req.duration_hours,
        "status": req.status,
        "analyst_review_notes": req.analyst_review_notes,
        "expires_at": req.expires_at.isoformat() if req.expires_at else None,
        "created_at": req.created_at.isoformat(),
    }


@access_requests_router.get("")
def list_access_requests(
    status: str | None = Query(default=None),
    mine_only: bool = Query(default=False),
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> list[dict]:
    stmt = select(AccessRequest).where(AccessRequest.tenant_id == auth.tenant_id)
    if mine_only or (not auth.has_any_role("ADMIN", "SECURITY_ANALYST", "AUDITOR")):
        stmt = stmt.where(AccessRequest.requester_user_id == auth.user.id)
    if status:
        stmt = stmt.where(AccessRequest.status == status.upper())
    rows = db.scalars(stmt.order_by(AccessRequest.created_at.desc()).limit(100)).all()
    users = {u.id: u.email for u in db.scalars(select(User).where(User.tenant_id == auth.tenant_id)).all()}
    return [_serialize_request(r, users) for r in rows]


@access_requests_router.post("", status_code=201)
def create_access_request(
    payload: AccessRequestCreate,
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> dict:
    emp = db.scalar(select(Employee).where(Employee.user_id == auth.user.id, Employee.tenant_id == auth.tenant_id))
    req = AccessRequest(
        tenant_id=auth.tenant_id,
        requester_user_id=auth.user.id,
        employee_id=emp.id if emp else None,
        account_id=payload.account_id,
        request_type=payload.request_type,
        target_resource=payload.target_resource.strip(),
        requested_permission_set_arn=payload.requested_permission_set_arn,
        justification=payload.justification.strip(),
        duration_hours=payload.duration_hours,
        expires_at=utcnow() + timedelta(hours=payload.duration_hours),
        status="PENDING",
    )
    db.add(req)
    db.flush()
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="ACCESS_REQUEST_CREATED",
        resource_type="access_request",
        resource_id=req.id,
        ip_address=auth.ip_address,
        details={"request_type": req.request_type, "target_resource": req.target_resource},
    )
    db.commit()
    db.refresh(req)
    return _serialize_request(req, {auth.user.id: auth.user.email})


@access_requests_router.post("/{request_id}/cancel")
def cancel_access_request(
    request_id: str,
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> dict:
    req = db.scalar(
        select(AccessRequest).where(
            AccessRequest.id == request_id,
            AccessRequest.tenant_id == auth.tenant_id,
            AccessRequest.requester_user_id == auth.user.id,
        )
    )
    if req is None:
        raise NotFoundError("Access request not found.")
    if req.status in ("PROVISIONED", "CANCELLED"):
        raise ConflictError("Request cannot be cancelled in its current state.")
    req.status = "CANCELLED"
    db.commit()
    return {"id": req.id, "status": req.status}


@approvals_router.get("")
def list_approvals(
    auth: AuthContext = Depends(require_roles("ADMIN", "SECURITY_ANALYST", "AUDITOR")),
    db: Session = Depends(get_db),
) -> list[dict]:
    rows = db.scalars(
        select(AccessApproval)
        .where(AccessApproval.tenant_id == auth.tenant_id)
        .order_by(AccessApproval.decided_at.desc())
        .limit(100)
    ).all()
    users = {u.id: u.email for u in db.scalars(select(User).where(User.tenant_id == auth.tenant_id)).all()}
    return [
        {
            "id": a.id,
            "access_request_id": a.access_request_id,
            "approver_email": users.get(a.approver_user_id, ""),
            "decision": a.decision,
            "comment": a.comment,
            "reauth_verified": a.reauth_verified,
            "decided_at": a.decided_at.isoformat(),
        }
        for a in rows
    ]


@approvals_router.post("/{request_id}/decide")
def decide_access_request(
    request_id: str,
    payload: ApprovalDecisionRequest,
    auth: AuthContext = Depends(require_roles("ADMIN", "SECURITY_ANALYST")),
    db: Session = Depends(get_db),
) -> dict:
    req = db.scalar(
        select(AccessRequest).where(AccessRequest.id == request_id, AccessRequest.tenant_id == auth.tenant_id)
    )
    if req is None:
        raise NotFoundError("Access request not found.")
    if req.requester_user_id == auth.user.id:
        raise AuthorizationError("Separation of duties: you cannot approve or review your own access request.")
    if payload.decision in ("APPROVED", "REJECTED") and not auth.has_any_role("ADMIN"):
        raise AuthorizationError("Only ADMIN approvers may issue final APPROVED/REJECTED decisions.")

    reauth_ok = False
    if payload.reauth_password:
        if not verify_password(payload.reauth_password, auth.user.password_hash):
            raise AuthenticationError("Step-up password verification failed.")
        reauth_ok = True

    if payload.decision == "REVIEWED":
        req.status = "ANALYST_REVIEWED"
        req.analyst_review_notes = payload.comment
        req.analyst_reviewed_by_id = auth.user.id
    elif payload.decision == "APPROVED":
        req.status = "APPROVED"
    elif payload.decision == "REJECTED":
        req.status = "REJECTED"

    approval = AccessApproval(
        tenant_id=auth.tenant_id,
        access_request_id=req.id,
        approver_user_id=auth.user.id,
        decision=payload.decision,
        comment=payload.comment,
        reauth_verified=reauth_ok,
        decided_at=utcnow(),
    )
    db.add(approval)
    db.add(
        Notification(
            tenant_id=auth.tenant_id,
            user_id=req.requester_user_id,
            title=f"Access Request {payload.decision}",
            message=f"Your request for '{req.target_resource}' was marked {payload.decision}.",
            severity="INFO" if payload.decision != "REJECTED" else "WARNING",
            link="/access-requests",
        )
    )
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action=f"ACCESS_REQUEST_{payload.decision}",
        resource_type="access_request",
        resource_id=req.id,
        ip_address=auth.ip_address,
        details={"decision": payload.decision, "reauth_verified": reauth_ok, "target_resource": req.target_resource},
    )
    db.commit()
    return {"access_request_id": req.id, "status": req.status, "decision": payload.decision}


@provisioning_router.get("")
def list_provisioning_ops(
    auth: AuthContext = Depends(require_roles("ADMIN", "SECURITY_ANALYST", "AUDITOR")),
    db: Session = Depends(get_db),
) -> list[dict]:
    ops = db.scalars(
        select(ProvisioningOperation)
        .where(ProvisioningOperation.tenant_id == auth.tenant_id)
        .order_by(ProvisioningOperation.executed_at.desc())
        .limit(100)
    ).all()
    return [
        {
            "id": o.id,
            "access_request_id": o.access_request_id,
            "mode": o.mode,
            "status": o.status,
            "before_state": o.before_state_json,
            "after_state": o.after_state_json,
            "rollback_plan": o.rollback_plan,
            "error_message": o.error_message,
            "executed_at": o.executed_at.isoformat(),
        }
        for o in ops
    ]


@provisioning_router.post("", status_code=201)
def run_provisioning(
    payload: ProvisioningRequest,
    auth: AuthContext = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> dict:
    op = execute_provisioning(
        db,
        tenant_id=auth.tenant_id,
        access_request_id=payload.access_request_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        mode=payload.mode,
        confirm_execution=payload.confirm_execution,
        ip_address=auth.ip_address,
        user_agent=auth.user_agent,
    )
    return {
        "id": op.id,
        "access_request_id": op.access_request_id,
        "mode": op.mode,
        "status": op.status,
        "before_state": op.before_state_json,
        "after_state": op.after_state_json,
        "rollback_plan": op.rollback_plan,
        "error_message": op.error_message,
    }
