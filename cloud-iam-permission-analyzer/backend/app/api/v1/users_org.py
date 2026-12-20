"""User administration, RBAC role assignments, departments, and employee management endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_current_auth, require_roles
from app.audit.service import record_audit_event
from app.core.database import get_db
from app.core.exceptions import ConflictError, NotFoundError, ValidationAppError
from app.core.security import hash_password, utcnow
from app.models.auth import (
    ApplicationRole,
    Department,
    Employee,
    Permission,
    RolePermission,
    User,
    UserRole,
)
from app.models.aws import AWSAccount, AWSIdentityMapping
from app.schemas.auth import (
    DepartmentCreateRequest,
    DepartmentUpdateRequest,
    EmployeeCreateRequest,
    EmployeeUpdateRequest,
    IdentityMappingRequest,
    RoleAssignRequest,
    UserCreateRequest,
    UserUpdateRequest,
)
from app.schemas.common import MessageResponse

users_router = APIRouter(prefix="/users", tags=["Users"])
employees_router = APIRouter(prefix="/employees", tags=["Employees"])
departments_router = APIRouter(prefix="/departments", tags=["Departments"])
roles_router = APIRouter(prefix="/roles", tags=["Application Roles"])


def _roles_for_user(db: Session, user_id: str, tenant_id: str) -> list[str]:
    return sorted(
        set(
            db.scalars(
                select(ApplicationRole.name)
                .join(UserRole, UserRole.role_id == ApplicationRole.id)
                .where(UserRole.user_id == user_id, UserRole.tenant_id == tenant_id)
            ).all()
        )
    )


# ----------------- USERS -----------------
@users_router.get("")
def list_users(
    search: str | None = Query(default=None),
    role: str | None = Query(default=None),
    department_id: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    auth: AuthContext = Depends(require_roles("ADMIN", "SECURITY_ANALYST", "AUDITOR")),
    db: Session = Depends(get_db),
) -> dict:
    stmt = select(User).where(User.tenant_id == auth.tenant_id, User.deleted_at.is_(None))
    if search:
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(or_(User.email.ilike(pattern), User.full_name.ilike(pattern)))
    if department_id:
        stmt = stmt.join(Employee, Employee.user_id == User.id).where(Employee.department_id == department_id)
    if role:
        stmt = (
            stmt.join(UserRole, UserRole.user_id == User.id)
            .join(ApplicationRole, ApplicationRole.id == UserRole.role_id)
            .where(ApplicationRole.name == role.upper())
        )

    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    users = db.scalars(stmt.order_by(User.created_at.desc()).offset((page - 1) * page_size).limit(page_size)).all()
    items = [
        {
            "id": u.id,
            "email": u.email,
            "full_name": u.full_name,
            "is_active": u.is_active,
            "is_verified": u.is_verified,
            "mfa_enabled": u.mfa_enabled,
            "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
            "roles": _roles_for_user(db, u.id, auth.tenant_id),
            "created_at": u.created_at.isoformat(),
        }
        for u in users
    ]
    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": max(1, (total + page_size - 1) // page_size),
    }


@users_router.post("", status_code=201)
def create_user(
    payload: UserCreateRequest,
    auth: AuthContext = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> dict:
    email_clean = payload.email.strip().lower()
    existing = db.scalar(select(User).where(User.tenant_id == auth.tenant_id, User.email == email_clean))
    if existing is not None:
        raise ConflictError("User email already exists.")
    user = User(
        tenant_id=auth.tenant_id,
        email=email_clean,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        is_active=True,
        is_verified=True,
    )
    db.add(user)
    db.flush()

    assigned: list[str] = []
    for rname in payload.role_names:
        role = db.scalar(select(ApplicationRole).where(ApplicationRole.name == rname.upper()))
        if role:
            db.add(UserRole(tenant_id=auth.tenant_id, user_id=user.id, role_id=role.id, assigned_by_id=auth.user.id))
            assigned.append(role.name)

    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="USER_CREATED",
        resource_type="user",
        resource_id=user.id,
        ip_address=auth.ip_address,
        details={"target_email": user.email, "roles": assigned},
    )
    db.commit()
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "is_active": user.is_active,
        "roles": assigned,
        "created_at": user.created_at.isoformat(),
    }


@users_router.put("/{user_id}")
def update_user(
    user_id: str,
    payload: UserUpdateRequest,
    auth: AuthContext = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> dict:
    user = db.scalar(select(User).where(User.id == user_id, User.tenant_id == auth.tenant_id, User.deleted_at.is_(None)))
    if user is None:
        raise NotFoundError("User not found.")
    if payload.full_name is not None:
        user.full_name = payload.full_name.strip()
    if payload.is_active is not None:
        if user.id == auth.user.id and not payload.is_active:
            raise ValidationAppError("You cannot deactivate your own active admin account.")
        user.is_active = payload.is_active
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="USER_UPDATED",
        resource_type="user",
        resource_id=user.id,
        ip_address=auth.ip_address,
        details={"is_active": user.is_active},
    )
    db.commit()
    return {"id": user.id, "email": user.email, "full_name": user.full_name, "is_active": user.is_active, "roles": _roles_for_user(db, user.id, auth.tenant_id)}


@users_router.delete("/{user_id}", response_model=MessageResponse)
def soft_delete_user(
    user_id: str,
    auth: AuthContext = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> MessageResponse:
    if user_id == auth.user.id:
        raise ValidationAppError("You cannot delete your own account.")
    user = db.scalar(select(User).where(User.id == user_id, User.tenant_id == auth.tenant_id, User.deleted_at.is_(None)))
    if user is None:
        raise NotFoundError("User not found.")
    user.deleted_at = utcnow()
    user.is_active = False
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="USER_DELETED",
        resource_type="user",
        resource_id=user.id,
        ip_address=auth.ip_address,
        details={"target_email": user.email},
    )
    db.commit()
    return MessageResponse(message="User deactivated and soft-deleted.")


@users_router.post("/{user_id}/roles", response_model=MessageResponse)
def assign_role(
    user_id: str,
    payload: RoleAssignRequest,
    auth: AuthContext = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> MessageResponse:
    user = db.scalar(select(User).where(User.id == user_id, User.tenant_id == auth.tenant_id, User.deleted_at.is_(None)))
    if user is None:
        raise NotFoundError("User not found.")
    role = db.scalar(select(ApplicationRole).where(ApplicationRole.name == payload.role_name.upper()))
    if role is None:
        raise NotFoundError(f"Application role '{payload.role_name}' not found.")
    existing = db.scalar(select(UserRole).where(UserRole.user_id == user.id, UserRole.role_id == role.id))
    if existing is None:
        db.add(UserRole(tenant_id=auth.tenant_id, user_id=user.id, role_id=role.id, assigned_by_id=auth.user.id))
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="APPLICATION_ROLE_ASSIGNED",
        resource_type="user_role",
        resource_id=user.id,
        ip_address=auth.ip_address,
        details={"target_email": user.email, "role": role.name},
    )
    db.commit()
    return MessageResponse(message=f"Assigned role {role.name} to {user.email}.")


@users_router.delete("/{user_id}/roles/{role_name}", response_model=MessageResponse)
def remove_role(
    user_id: str,
    role_name: str,
    auth: AuthContext = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> MessageResponse:
    role = db.scalar(select(ApplicationRole).where(ApplicationRole.name == role_name.upper()))
    if role is None:
        raise NotFoundError("Application role not found.")
    if user_id == auth.user.id and role.name == "ADMIN":
        raise ValidationAppError("You cannot remove your own ADMIN role.")
    ur = db.scalar(
        select(UserRole).where(
            UserRole.user_id == user_id,
            UserRole.role_id == role.id,
            UserRole.tenant_id == auth.tenant_id,
        )
    )
    if ur is None:
        raise NotFoundError("Role assignment not found.")
    db.delete(ur)
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="APPLICATION_ROLE_REMOVED",
        resource_type="user_role",
        resource_id=user_id,
        ip_address=auth.ip_address,
        details={"role": role.name},
    )
    db.commit()
    return MessageResponse(message=f"Removed role {role.name}.")


# ----------------- ROLES CATALOG -----------------
@roles_router.get("")
def list_application_roles(auth: AuthContext = Depends(get_current_auth), db: Session = Depends(get_db)) -> list[dict]:
    roles = db.scalars(select(ApplicationRole).order_by(ApplicationRole.name.asc())).all()
    out = []
    for r in roles:
        perms = db.scalars(
            select(Permission.code)
            .join(RolePermission, RolePermission.permission_id == Permission.id)
            .where(RolePermission.role_id == r.id)
        ).all()
        user_count = db.scalar(
            select(func.count()).where(UserRole.role_id == r.id, UserRole.tenant_id == auth.tenant_id)
        ) or 0
        out.append({
            "id": r.id,
            "name": r.name,
            "display_name": r.display_name,
            "description": r.description,
            "is_system": r.is_system,
            "permissions": sorted(perms),
            "assigned_users": user_count,
        })
    return out


# ----------------- DEPARTMENTS -----------------
@departments_router.get("")
def list_departments(auth: AuthContext = Depends(get_current_auth), db: Session = Depends(get_db)) -> list[dict]:
    rows = db.scalars(
        select(Department)
        .where(Department.tenant_id == auth.tenant_id, Department.deleted_at.is_(None))
        .order_by(Department.name.asc())
    ).all()
    out = []
    for d in rows:
        emp_count = db.scalar(
            select(func.count()).where(Employee.department_id == d.id, Employee.deleted_at.is_(None))
        ) or 0
        out.append({
            "id": d.id,
            "name": d.name,
            "description": d.description,
            "cost_center": d.cost_center,
            "employee_count": emp_count,
            "created_at": d.created_at.isoformat(),
        })
    return out


@departments_router.post("", status_code=201)
def create_department(
    payload: DepartmentCreateRequest,
    auth: AuthContext = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> dict:
    existing = db.scalar(
        select(Department).where(Department.tenant_id == auth.tenant_id, Department.name == payload.name.strip())
    )
    if existing:
        raise ConflictError("Department already exists.")
    dept = Department(
        tenant_id=auth.tenant_id,
        name=payload.name.strip(),
        description=payload.description,
        cost_center=payload.cost_center,
    )
    db.add(dept)
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="DEPARTMENT_CREATED",
        resource_type="department",
        ip_address=auth.ip_address,
        details={"name": dept.name},
    )
    db.commit()
    db.refresh(dept)
    return {"id": dept.id, "name": dept.name, "description": dept.description, "cost_center": dept.cost_center, "employee_count": 0}


@departments_router.put("/{department_id}")
def update_department(
    department_id: str,
    payload: DepartmentUpdateRequest,
    auth: AuthContext = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> dict:
    dept = db.scalar(select(Department).where(Department.id == department_id, Department.tenant_id == auth.tenant_id, Department.deleted_at.is_(None)))
    if dept is None:
        raise NotFoundError("Department not found.")
    if payload.name is not None:
        dept.name = payload.name.strip()
    if payload.description is not None:
        dept.description = payload.description
    if payload.cost_center is not None:
        dept.cost_center = payload.cost_center
    db.commit()
    return {"id": dept.id, "name": dept.name, "description": dept.description, "cost_center": dept.cost_center}


# ----------------- EMPLOYEES -----------------
@employees_router.get("")
def list_employees(
    search: str | None = Query(default=None),
    department_id: str | None = Query(default=None),
    status: str | None = Query(default=None),
    auth: AuthContext = Depends(require_roles("ADMIN", "SECURITY_ANALYST", "AUDITOR")),
    db: Session = Depends(get_db),
) -> list[dict]:
    stmt = select(Employee).where(Employee.tenant_id == auth.tenant_id, Employee.deleted_at.is_(None))
    if search:
        p = f"%{search.strip()}%"
        stmt = stmt.where(or_(Employee.email.ilike(p), Employee.first_name.ilike(p), Employee.last_name.ilike(p), Employee.employee_code.ilike(p)))
    if department_id:
        stmt = stmt.where(Employee.department_id == department_id)
    if status:
        stmt = stmt.where(Employee.status == status.upper())
    rows = db.scalars(stmt.order_by(Employee.created_at.desc())).all()

    dept_map = {
        d.id: d.name
        for d in db.scalars(select(Department).where(Department.tenant_id == auth.tenant_id)).all()
    }
    out = []
    for e in rows:
        mappings = db.scalars(
            select(AWSIdentityMapping).where(AWSIdentityMapping.employee_id == e.id, AWSIdentityMapping.tenant_id == auth.tenant_id)
        ).all()
        out.append({
            "id": e.id,
            "employee_code": e.employee_code,
            "first_name": e.first_name,
            "last_name": e.last_name,
            "email": e.email,
            "job_title": e.job_title,
            "department_id": e.department_id,
            "department_name": dept_map.get(e.department_id or "", "Unassigned"),
            "user_id": e.user_id,
            "status": e.status,
            "manager_email": e.manager_email,
            "identity_mappings_count": len(mappings),
            "hired_at": e.hired_at.isoformat() if e.hired_at else None,
            "offboarded_at": e.offboarded_at.isoformat() if e.offboarded_at else None,
            "created_at": e.created_at.isoformat(),
        })
    return out


@employees_router.post("", status_code=201)
def create_employee(
    payload: EmployeeCreateRequest,
    auth: AuthContext = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> dict:
    existing = db.scalar(
        select(Employee).where(Employee.tenant_id == auth.tenant_id, Employee.employee_code == payload.employee_code.strip())
    )
    if existing:
        raise ConflictError("Employee code already exists.")
    emp = Employee(
        tenant_id=auth.tenant_id,
        employee_code=payload.employee_code.strip(),
        first_name=payload.first_name.strip(),
        last_name=payload.last_name.strip(),
        email=payload.email.strip().lower(),
        job_title=payload.job_title.strip(),
        department_id=payload.department_id,
        manager_email=str(payload.manager_email).lower() if payload.manager_email else None,
        user_id=payload.user_id,
        status=payload.status,
        hired_at=utcnow(),
    )
    db.add(emp)
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="EMPLOYEE_CREATED",
        resource_type="employee",
        ip_address=auth.ip_address,
        details={"employee_code": emp.employee_code, "email": emp.email, "status": emp.status},
    )
    db.commit()
    db.refresh(emp)
    return {"id": emp.id, "employee_code": emp.employee_code, "email": emp.email, "status": emp.status}


@employees_router.put("/{employee_id}")
def update_employee(
    employee_id: str,
    payload: EmployeeUpdateRequest,
    auth: AuthContext = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> dict:
    emp = db.scalar(select(Employee).where(Employee.id == employee_id, Employee.tenant_id == auth.tenant_id, Employee.deleted_at.is_(None)))
    if emp is None:
        raise NotFoundError("Employee not found.")
    for field in ("first_name", "last_name", "job_title", "department_id", "status"):
        val = getattr(payload, field)
        if val is not None:
            setattr(emp, field, val)
    if payload.manager_email is not None:
        emp.manager_email = str(payload.manager_email).lower()
    if payload.status == "OFFBOARDED" and emp.offboarded_at is None:
        emp.offboarded_at = utcnow()
    db.commit()
    return {"id": emp.id, "status": emp.status, "job_title": emp.job_title}


@employees_router.post("/{employee_id}/offboard", response_model=MessageResponse)
def offboard_employee(
    employee_id: str,
    auth: AuthContext = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> MessageResponse:
    emp = db.scalar(select(Employee).where(Employee.id == employee_id, Employee.tenant_id == auth.tenant_id, Employee.deleted_at.is_(None)))
    if emp is None:
        raise NotFoundError("Employee not found.")
    emp.status = "OFFBOARDED"
    emp.offboarded_at = utcnow()
    # Deactivate linked identity mappings and application user if linked
    mappings = db.scalars(select(AWSIdentityMapping).where(AWSIdentityMapping.employee_id == emp.id)).all()
    for m in mappings:
        m.is_active = False
    if emp.user_id:
        user = db.scalar(select(User).where(User.id == emp.user_id, User.tenant_id == auth.tenant_id))
        if user and user.id != auth.user.id:
            user.is_active = False
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="EMPLOYEE_OFFBOARDED",
        resource_type="employee",
        resource_id=emp.id,
        ip_address=auth.ip_address,
        details={"employee_code": emp.employee_code, "deactivated_mappings": len(mappings)},
    )
    db.commit()
    return MessageResponse(message=f"Employee {emp.employee_code} offboarded and {len(mappings)} AWS mapping(s) deactivated.")


@employees_router.delete("/{employee_id}", response_model=MessageResponse)
def delete_employee(
    employee_id: str,
    auth: AuthContext = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> MessageResponse:
    emp = db.scalar(select(Employee).where(Employee.id == employee_id, Employee.tenant_id == auth.tenant_id, Employee.deleted_at.is_(None)))
    if emp is None:
        raise NotFoundError("Employee not found.")
    emp.deleted_at = utcnow()
    emp.status = "OFFBOARDED"
    db.commit()
    return MessageResponse(message="Employee soft-deleted.")


@employees_router.post("/{employee_id}/identity-mappings", status_code=201)
def add_identity_mapping(
    employee_id: str,
    payload: IdentityMappingRequest,
    auth: AuthContext = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> dict:
    emp = db.scalar(select(Employee).where(Employee.id == employee_id, Employee.tenant_id == auth.tenant_id, Employee.deleted_at.is_(None)))
    if emp is None:
        raise NotFoundError("Employee not found.")
    acct = db.scalar(select(AWSAccount).where(AWSAccount.id == payload.account_id, AWSAccount.tenant_id == auth.tenant_id))
    if acct is None:
        raise NotFoundError("AWS account not found.")
    mapping = AWSIdentityMapping(
        tenant_id=auth.tenant_id,
        employee_id=emp.id,
        account_id=acct.id,
        identity_type=payload.identity_type,
        external_user_id=payload.external_user_id.strip(),
        identity_store_id=payload.identity_store_id,
        permission_set_arn=payload.permission_set_arn,
        iam_principal_arn=payload.iam_principal_arn,
        is_active=True,
    )
    db.add(mapping)
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="AWS_IDENTITY_MAPPED",
        resource_type="aws_identity_mapping",
        resource_id=emp.id,
        ip_address=auth.ip_address,
        details={"aws_account_id": acct.aws_account_id, "identity_type": payload.identity_type},
    )
    db.commit()
    db.refresh(mapping)
    return {"id": mapping.id, "employee_id": emp.id, "account_id": acct.id, "identity_type": mapping.identity_type}
