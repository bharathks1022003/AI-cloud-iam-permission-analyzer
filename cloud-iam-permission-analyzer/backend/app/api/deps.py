"""FastAPI dependencies for authentication, session validation, tenant isolation, and RBAC."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.exceptions import AuthenticationError, AuthorizationError
from app.core.security import decode_access_token
from app.models.auth import ApplicationRole, User, UserRole, UserSession

bearer_scheme = HTTPBearer(auto_error=False)


@dataclass
class AuthContext:
    user: User
    tenant_id: str
    roles: list[str]
    session_id: str
    ip_address: str | None
    user_agent: str | None

    def has_any_role(self, *allowed_roles: str) -> bool:
        return any(r in self.roles for r in allowed_roles)


def get_client_ip(request: Request) -> str | None:
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    return request.client.host if request.client else None


def get_current_auth(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> AuthContext:
    """Validate Bearer JWT access token, active session, and active user record."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise AuthenticationError("Authentication required.")
    payload = decode_access_token(credentials.credentials)
    user_id = payload.get("sub")
    tenant_id = payload.get("tid")
    session_id = payload.get("sid")
    if not user_id or not tenant_id or not session_id:
        raise AuthenticationError("Invalid token claims.")

    session_row = db.scalar(
        select(UserSession).where(
            UserSession.id == session_id,
            UserSession.user_id == user_id,
            UserSession.tenant_id == tenant_id,
        )
    )
    if session_row is None or session_row.is_revoked:
        raise AuthenticationError("Session has been revoked or expired.")

    user = db.scalar(
        select(User).where(
            User.id == user_id,
            User.tenant_id == tenant_id,
            User.deleted_at.is_(None),
        )
    )
    if user is None or not user.is_active:
        raise AuthenticationError("User account is inactive or no longer exists.")

    role_rows = db.scalars(
        select(ApplicationRole.name)
        .join(UserRole, UserRole.role_id == ApplicationRole.id)
        .where(UserRole.user_id == user.id, UserRole.tenant_id == tenant_id)
    ).all()
    return AuthContext(
        user=user,
        tenant_id=tenant_id,
        roles=sorted(set(role_rows)),
        session_id=session_id,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
    )


def require_roles(*allowed_roles: str) -> Callable[[AuthContext], AuthContext]:
    """Enforce role-based access control on an endpoint."""

    def _checker(auth: AuthContext = Depends(get_current_auth)) -> AuthContext:
        if not auth.has_any_role(*allowed_roles):
            raise AuthorizationError(
                f"Access denied. Required role(s): {', '.join(allowed_roles)}."
            )
        return auth

    return _checker
