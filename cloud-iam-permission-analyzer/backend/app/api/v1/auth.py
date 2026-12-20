"""Authentication, refresh rotation, MFA (TOTP), password reset, email verification, and sessions."""

from __future__ import annotations

import re
from datetime import timedelta

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_client_ip, get_current_auth
from app.audit.service import record_audit_event
from app.core.config import get_settings
from app.core.database import get_db
from app.core.exceptions import AuthenticationError, ConflictError, NotFoundError, ValidationAppError
from app.core.security import (
    build_totp_uri,
    create_access_token,
    create_refresh_token,
    decode_refresh_token,
    decrypt_field,
    encrypt_field,
    generate_opaque_token,
    generate_totp_secret,
    hash_password,
    hash_token,
    needs_rehash,
    utcnow,
    verify_password,
    verify_totp_code,
)
from app.models.auth import ApplicationRole, Tenant, User, UserRole, UserSession
from app.models.security import SecurityEvent
from app.schemas.auth import (
    ForgotPasswordRequest,
    LoginRequest,
    MFACodeRequest,
    PasswordChangeRequest,
    ProfileUpdateRequest,
    ReauthRequest,
    RefreshRequest,
    RegisterRequest,
    ResetPasswordRequest,
    TokenResponse,
    VerifyEmailRequest,
)
from app.schemas.common import MessageResponse
from app.seed import seed_database

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _get_user_roles(db: Session, user_id: str, tenant_id: str) -> list[str]:
    rows = db.scalars(
        select(ApplicationRole.name)
        .join(UserRole, UserRole.role_id == ApplicationRole.id)
        .where(UserRole.user_id == user_id, UserRole.tenant_id == tenant_id)
    ).all()
    return sorted(set(rows))


def _serialize_user(user: User, roles: list[str]) -> dict:
    return {
        "id": user.id,
        "tenant_id": user.tenant_id,
        "email": user.email,
        "full_name": user.full_name,
        "is_active": user.is_active,
        "is_verified": user.is_verified,
        "mfa_enabled": user.mfa_enabled,
        "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
        "roles": roles,
        "created_at": user.created_at.isoformat(),
    }


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug[:80] or "organization"


@router.post("/register", response_model=TokenResponse, status_code=201)
def register(payload: RegisterRequest, request: Request, db: Session = Depends(get_db)) -> TokenResponse:
    settings = get_settings()
    email_clean = payload.email.strip().lower()

    # Check if default tenant exists; otherwise bootstrap
    if payload.organization_name:
        slug = _slugify(payload.organization_name)
        tenant = db.scalar(select(Tenant).where(Tenant.slug == slug))
        if tenant is None:
            tenant = seed_database(db, tenant_name=payload.organization_name.strip(), tenant_slug=slug)
        is_first_user = db.scalar(select(User.id).where(User.tenant_id == tenant.id).limit(1)) is None
    else:
        tenant = db.scalar(select(Tenant).order_by(Tenant.created_at.asc()).limit(1))
        if tenant is None:
            tenant = seed_database(db)
        is_first_user = db.scalar(select(User.id).where(User.tenant_id == tenant.id).limit(1)) is None

    existing = db.scalar(select(User).where(User.tenant_id == tenant.id, User.email == email_clean))
    if existing is not None:
        raise ConflictError("An account with this email already exists in the organization.")

    verify_token = generate_opaque_token(24)
    user = User(
        tenant_id=tenant.id,
        email=email_clean,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        is_active=True,
        is_verified=False,
        email_verify_token_hash=hash_token(verify_token),
        email_verify_expires_at=utcnow() + timedelta(hours=settings.email_verify_expire_hours),
        last_login_at=utcnow(),
    )
    db.add(user)
    db.flush()

    # First user in a newly created tenant becomes ADMIN; subsequent self-registrations default to EMPLOYEE
    default_role_name = "ADMIN" if is_first_user else "EMPLOYEE"
    role = db.scalar(select(ApplicationRole).where(ApplicationRole.name == default_role_name))
    if role is not None:
        db.add(UserRole(tenant_id=tenant.id, user_id=user.id, role_id=role.id))
    db.flush()

    roles = [default_role_name] if role else []
    now = utcnow()
    refresh_token, refresh_jti, refresh_exp = create_refresh_token(user.id, tenant.id, "pending")
    session_row = UserSession(
        tenant_id=tenant.id,
        user_id=user.id,
        refresh_token_jti=refresh_jti,
        ip_address=get_client_ip(request),
        user_agent=(request.headers.get("User-Agent") or "")[:255] or None,
        expires_at=refresh_exp,
        last_seen_at=now,
    )
    db.add(session_row)
    db.flush()
    refresh_token, refresh_jti, refresh_exp = create_refresh_token(user.id, tenant.id, session_row.id)
    session_row.refresh_token_jti = refresh_jti
    session_row.expires_at = refresh_exp
    access_token, _, _ = create_access_token(user.id, tenant.id, roles, session_row.id)

    record_audit_event(
        db,
        tenant_id=tenant.id,
        actor_user_id=user.id,
        actor_email=user.email,
        action="USER_REGISTERED",
        resource_type="user",
        resource_id=user.id,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
        details={"assigned_role": default_role_name, "email_verification_required": True},
    )
    db.commit()

    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in_seconds=settings.access_token_expire_minutes * 60,
        user=_serialize_user(user, roles),
    )


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)) -> TokenResponse:
    settings = get_settings()
    email_clean = payload.email.strip().lower()
    user = db.scalar(select(User).where(User.email == email_clean, User.deleted_at.is_(None)).limit(1))
    now = utcnow()
    ip_addr = get_client_ip(request)

    if user is None:
        raise AuthenticationError("Invalid email or password.")

    if user.locked_until is not None:
        locked_until = user.locked_until if user.locked_until.tzinfo else user.locked_until.replace(tzinfo=now.tzinfo)
        if locked_until > now:
            raise AuthenticationError("Account is temporarily locked due to repeated failed login attempts.")
        user.locked_until = None
        user.failed_login_attempts = 0

    if not user.is_active:
        raise AuthenticationError("Account has been deactivated. Contact an administrator.")

    if not verify_password(payload.password, user.password_hash):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= settings.max_failed_login_attempts:
            user.locked_until = now + timedelta(minutes=settings.account_lockout_minutes)
            db.add(
                SecurityEvent(
                    tenant_id=user.tenant_id,
                    event_type="ACCOUNT_LOCKOUT",
                    severity="HIGH",
                    source_ip=ip_addr,
                    actor_user_id=user.id,
                    summary=f"Account locked after {user.failed_login_attempts} failed logins.",
                    metadata_json={"email": user.email},
                )
            )
        record_audit_event(
            db,
            tenant_id=user.tenant_id,
            actor_user_id=user.id,
            actor_email=user.email,
            action="USER_LOGIN_FAILED",
            resource_type="auth_session",
            outcome="FAILURE",
            ip_address=ip_addr,
            user_agent=request.headers.get("User-Agent"),
            details={"failed_attempts": user.failed_login_attempts},
        )
        db.commit()
        raise AuthenticationError("Invalid email or password.")

    # Verify TOTP if MFA is enabled
    if user.mfa_enabled:
        if not payload.totp_code:
            raise AuthenticationError("MFA verification code is required.")
        if not user.mfa_secret_encrypted or not verify_totp_code(decrypt_field(user.mfa_secret_encrypted), payload.totp_code):
            record_audit_event(
                db,
                tenant_id=user.tenant_id,
                actor_user_id=user.id,
                actor_email=user.email,
                action="USER_MFA_FAILED",
                resource_type="auth_session",
                outcome="FAILURE",
                ip_address=ip_addr,
                user_agent=request.headers.get("User-Agent"),
            )
            db.commit()
            raise AuthenticationError("Invalid MFA verification code.")

    # Reset lockout state & rehash password if Argon2 params updated
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)

    roles = _get_user_roles(db, user.id, user.tenant_id)
    session_row = UserSession(
        tenant_id=user.tenant_id,
        user_id=user.id,
        refresh_token_jti="pending-" + generate_opaque_token(12),
        ip_address=ip_addr,
        user_agent=(request.headers.get("User-Agent") or "")[:255] or None,
        expires_at=now + timedelta(days=settings.refresh_token_expire_days),
        last_seen_at=now,
    )
    db.add(session_row)
    db.flush()
    refresh_token, refresh_jti, refresh_exp = create_refresh_token(user.id, user.tenant_id, session_row.id)
    session_row.refresh_token_jti = refresh_jti
    session_row.expires_at = refresh_exp
    access_token, _, _ = create_access_token(user.id, user.tenant_id, roles, session_row.id)

    record_audit_event(
        db,
        tenant_id=user.tenant_id,
        actor_user_id=user.id,
        actor_email=user.email,
        action="USER_LOGIN",
        resource_type="auth_session",
        resource_id=session_row.id,
        ip_address=ip_addr,
        user_agent=request.headers.get("User-Agent"),
        details={"mfa_used": user.mfa_enabled},
    )
    db.commit()

    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in_seconds=settings.access_token_expire_minutes * 60,
        user=_serialize_user(user, roles),
    )


@router.post("/refresh", response_model=TokenResponse)
def refresh_tokens(payload: RefreshRequest, request: Request, db: Session = Depends(get_db)) -> TokenResponse:
    """Rotate refresh token securely; detect replay attacks by revoking compromised sessions."""
    settings = get_settings()
    claims = decode_refresh_token(payload.refresh_token)
    session_id = claims.get("sid")
    user_id = claims.get("sub")
    tenant_id = claims.get("tid")
    jti = claims.get("jti")

    session_row = db.scalar(
        select(UserSession).where(
            UserSession.id == session_id,
            UserSession.user_id == user_id,
            UserSession.tenant_id == tenant_id,
        )
    )
    if session_row is None or session_row.is_revoked:
        raise AuthenticationError("Refresh session is invalid or revoked.")

    if session_row.refresh_token_jti != jti:
        # Potential refresh token replay attack: revoke session immediately
        session_row.is_revoked = True
        session_row.revoked_at = utcnow()
        db.add(
            SecurityEvent(
                tenant_id=tenant_id,
                event_type="REFRESH_TOKEN_REPLAY",
                severity="CRITICAL",
                source_ip=get_client_ip(request),
                actor_user_id=user_id,
                summary="Detected reused refresh token; session forcibly revoked.",
                metadata_json={"session_id": session_id},
            )
        )
        db.commit()
        raise AuthenticationError("Refresh token replay detected. Session revoked.")

    user = db.scalar(select(User).where(User.id == user_id, User.tenant_id == tenant_id, User.is_active.is_(True)))
    if user is None:
        raise AuthenticationError("User is inactive.")

    roles = _get_user_roles(db, user.id, tenant_id)
    new_refresh, new_jti, new_exp = create_refresh_token(user.id, tenant_id, session_row.id)
    session_row.refresh_token_jti = new_jti
    session_row.expires_at = new_exp
    session_row.last_seen_at = utcnow()
    access_token, _, _ = create_access_token(user.id, tenant_id, roles, session_row.id)
    db.commit()

    return TokenResponse(
        access_token=access_token,
        refresh_token=new_refresh,
        expires_in_seconds=settings.access_token_expire_minutes * 60,
        user=_serialize_user(user, roles),
    )


@router.post("/logout", response_model=MessageResponse)
def logout(auth: AuthContext = Depends(get_current_auth), db: Session = Depends(get_db)) -> MessageResponse:
    session_row = db.scalar(select(UserSession).where(UserSession.id == auth.session_id))
    if session_row:
        session_row.is_revoked = True
        session_row.revoked_at = utcnow()
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="USER_LOGOUT",
        resource_type="auth_session",
        resource_id=auth.session_id,
        ip_address=auth.ip_address,
        user_agent=auth.user_agent,
    )
    db.commit()
    return MessageResponse(message="Logged out successfully.")


@router.get("/me")
def get_me(auth: AuthContext = Depends(get_current_auth)) -> dict:
    return _serialize_user(auth.user, auth.roles)


@router.put("/profile")
def update_profile(
    payload: ProfileUpdateRequest,
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> dict:
    auth.user.full_name = payload.full_name.strip()
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="USER_PROFILE_UPDATED",
        resource_type="user",
        resource_id=auth.user.id,
        ip_address=auth.ip_address,
    )
    db.commit()
    return _serialize_user(auth.user, auth.roles)


@router.post("/change-password", response_model=MessageResponse)
def change_password(
    payload: PasswordChangeRequest,
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> MessageResponse:
    if not verify_password(payload.current_password, auth.user.password_hash):
        raise AuthenticationError("Current password is incorrect.")
    auth.user.password_hash = hash_password(payload.new_password)
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="USER_PASSWORD_CHANGED",
        resource_type="user",
        resource_id=auth.user.id,
        ip_address=auth.ip_address,
    )
    db.commit()
    return MessageResponse(message="Password updated successfully.")


@router.post("/reauth", response_model=MessageResponse)
def reauthenticate(
    payload: ReauthRequest,
    auth: AuthContext = Depends(get_current_auth),
) -> MessageResponse:
    if not verify_password(payload.password, auth.user.password_hash):
        raise AuthenticationError("Re-authentication failed.")
    return MessageResponse(message="Identity verified.", detail={"verified": True})


@router.post("/forgot-password", response_model=MessageResponse)
def forgot_password(payload: ForgotPasswordRequest, request: Request, db: Session = Depends(get_db)) -> MessageResponse:
    """Always return a generic message to avoid user enumeration."""
    settings = get_settings()
    email_clean = payload.email.strip().lower()
    user = db.scalar(select(User).where(User.email == email_clean, User.deleted_at.is_(None)).limit(1))
    dev_notice: dict | None = None
    if user is not None:
        raw_token = generate_opaque_token(32)
        user.password_reset_token_hash = hash_token(raw_token)
        user.password_reset_expires_at = utcnow() + timedelta(minutes=settings.password_reset_expire_minutes)
        record_audit_event(
            db,
            tenant_id=user.tenant_id,
            actor_user_id=user.id,
            actor_email=user.email,
            action="PASSWORD_RESET_REQUESTED",
            resource_type="user",
            resource_id=user.id,
            ip_address=get_client_ip(request),
        )
        db.commit()
        if not settings.is_production and not settings.smtp_host:
            dev_notice = {"smtp_configured": False, "note": "Configure SMTP_HOST to deliver password reset emails."}
    return MessageResponse(
        message="If an account matches that email address, password reset instructions have been issued.",
        detail=dev_notice,
    )


@router.post("/reset-password", response_model=MessageResponse)
def reset_password(payload: ResetPasswordRequest, db: Session = Depends(get_db)) -> MessageResponse:
    token_hash = hash_token(payload.token)
    user = db.scalar(select(User).where(User.password_reset_token_hash == token_hash))
    now = utcnow()
    if user is None or user.password_reset_expires_at is None:
        raise ValidationAppError("Invalid or expired password reset token.")
    exp = user.password_reset_expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=now.tzinfo)
    if exp < now:
        raise ValidationAppError("Password reset token has expired.")

    user.password_hash = hash_password(payload.new_password)
    user.password_reset_token_hash = None
    user.password_reset_expires_at = None
    user.failed_login_attempts = 0
    user.locked_until = None
    # Revoke all active sessions on password reset
    sessions = db.scalars(select(UserSession).where(UserSession.user_id == user.id, UserSession.is_revoked.is_(False))).all()
    for s in sessions:
        s.is_revoked = True
        s.revoked_at = now
    record_audit_event(
        db,
        tenant_id=user.tenant_id,
        actor_user_id=user.id,
        actor_email=user.email,
        action="PASSWORD_RESET_COMPLETED",
        resource_type="user",
        resource_id=user.id,
    )
    db.commit()
    return MessageResponse(message="Password has been reset and existing sessions revoked.")


@router.post("/verify-email", response_model=MessageResponse)
def verify_email(payload: VerifyEmailRequest, db: Session = Depends(get_db)) -> MessageResponse:
    token_hash = hash_token(payload.token)
    user = db.scalar(select(User).where(User.email_verify_token_hash == token_hash))
    now = utcnow()
    if user is None or user.email_verify_expires_at is None:
        raise ValidationAppError("Invalid or expired verification token.")
    exp = user.email_verify_expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=now.tzinfo)
    if exp < now:
        raise ValidationAppError("Verification token has expired.")
    user.is_verified = True
    user.email_verify_token_hash = None
    user.email_verify_expires_at = None
    db.commit()
    return MessageResponse(message="Email verified successfully.")


@router.post("/mfa/setup")
def mfa_setup(auth: AuthContext = Depends(get_current_auth), db: Session = Depends(get_db)) -> dict:
    secret = generate_totp_secret()
    auth.user.mfa_secret_encrypted = encrypt_field(secret)
    auth.user.mfa_enabled = False
    db.commit()
    return {
        "secret": secret,
        "otpauth_uri": build_totp_uri(secret, auth.user.email),
        "instructions": "Add this secret to your authenticator app and confirm with a 6-digit code via /auth/mfa/enable.",
    }


@router.post("/mfa/enable", response_model=MessageResponse)
def mfa_enable(
    payload: MFACodeRequest,
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> MessageResponse:
    if not auth.user.mfa_secret_encrypted:
        raise ValidationAppError("Call /auth/mfa/setup first.")
    secret = decrypt_field(auth.user.mfa_secret_encrypted)
    if not verify_totp_code(secret, payload.code):
        raise AuthenticationError("Invalid authenticator code.")
    auth.user.mfa_enabled = True
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="MFA_ENABLED",
        resource_type="user",
        resource_id=auth.user.id,
        ip_address=auth.ip_address,
    )
    db.commit()
    return MessageResponse(message="Multi-factor authentication enabled.")


@router.post("/mfa/disable", response_model=MessageResponse)
def mfa_disable(
    payload: ReauthRequest,
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> MessageResponse:
    if not verify_password(payload.password, auth.user.password_hash):
        raise AuthenticationError("Password confirmation required to disable MFA.")
    auth.user.mfa_enabled = False
    auth.user.mfa_secret_encrypted = None
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="MFA_DISABLED",
        resource_type="user",
        resource_id=auth.user.id,
        ip_address=auth.ip_address,
    )
    db.commit()
    return MessageResponse(message="Multi-factor authentication disabled.")


@router.get("/sessions")
def list_sessions(auth: AuthContext = Depends(get_current_auth), db: Session = Depends(get_db)) -> list[dict]:
    rows = db.scalars(
        select(UserSession)
        .where(UserSession.user_id == auth.user.id, UserSession.tenant_id == auth.tenant_id)
        .order_by(UserSession.created_at.desc())
        .limit(30)
    ).all()
    return [
        {
            "id": s.id,
            "ip_address": s.ip_address,
            "user_agent": s.user_agent,
            "is_revoked": s.is_revoked,
            "is_current": s.id == auth.session_id,
            "created_at": s.created_at.isoformat(),
            "last_seen_at": s.last_seen_at.isoformat() if s.last_seen_at else None,
            "expires_at": s.expires_at.isoformat(),
        }
        for s in rows
    ]


@router.delete("/sessions/{session_id}", response_model=MessageResponse)
def revoke_session(
    session_id: str,
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> MessageResponse:
    session_row = db.scalar(
        select(UserSession).where(
            UserSession.id == session_id,
            UserSession.user_id == auth.user.id,
            UserSession.tenant_id == auth.tenant_id,
        )
    )
    if session_row is None:
        raise NotFoundError("Session not found.")
    session_row.is_revoked = True
    session_row.revoked_at = utcnow()
    db.commit()
    return MessageResponse(message="Session revoked.")
