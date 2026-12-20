"""Authentication, RBAC, user, department, and employee schemas."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

_STRONG_PASSWORD_RE = re.compile(r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{12,128}$")


def _validate_strong_password(value: str) -> str:
    if not _STRONG_PASSWORD_RE.match(value):
        raise ValueError(
            "Password must be 12-128 characters and include uppercase, lowercase, digit, and special character."
        )
    return value


class RegisterRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=160)
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    organization_name: str | None = Field(default=None, max_length=160)

    _check_pw = field_validator("password")(_validate_strong_password)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)
    totp_code: str | None = Field(default=None, max_length=6)


class RefreshRequest(BaseModel):
    refresh_token: str


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token: str = Field(min_length=16, max_length=256)
    new_password: str = Field(min_length=12, max_length=128)

    _check_pw = field_validator("new_password")(_validate_strong_password)


class VerifyEmailRequest(BaseModel):
    token: str = Field(min_length=16, max_length=256)


class ReauthRequest(BaseModel):
    password: str = Field(min_length=1, max_length=128)


class MFACodeRequest(BaseModel):
    code: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in_seconds: int
    user: dict[str, Any]


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    tenant_id: str
    email: str
    full_name: str
    is_active: bool
    is_verified: bool
    mfa_enabled: bool
    last_login_at: datetime | None = None
    roles: list[str] = Field(default_factory=list)
    created_at: datetime


class UserCreateRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=160)
    password: str = Field(min_length=12, max_length=128)
    role_names: list[str] = Field(default_factory=lambda: ["EMPLOYEE"])

    _check_pw = field_validator("password")(_validate_strong_password)


class UserUpdateRequest(BaseModel):
    full_name: str | None = Field(default=None, min_length=2, max_length=160)
    is_active: bool | None = None


class ProfileUpdateRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=160)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=12, max_length=128)

    _check_pw = field_validator("new_password")(_validate_strong_password)


class RoleAssignRequest(BaseModel):
    role_name: str = Field(min_length=2, max_length=64)


class DepartmentCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=500)
    cost_center: str | None = Field(default=None, max_length=64)


class DepartmentUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=500)
    cost_center: str | None = Field(default=None, max_length=64)


class EmployeeCreateRequest(BaseModel):
    employee_code: str = Field(min_length=2, max_length=40)
    first_name: str = Field(min_length=1, max_length=80)
    last_name: str = Field(min_length=1, max_length=80)
    email: EmailStr
    job_title: str = Field(min_length=2, max_length=120)
    department_id: str | None = None
    manager_email: EmailStr | None = None
    user_id: str | None = None
    status: str = Field(default="ONBOARDING", pattern=r"^(ACTIVE|ONBOARDING|OFFBOARDED|SUSPENDED)$")


class EmployeeUpdateRequest(BaseModel):
    first_name: str | None = Field(default=None, min_length=1, max_length=80)
    last_name: str | None = Field(default=None, min_length=1, max_length=80)
    job_title: str | None = Field(default=None, min_length=2, max_length=120)
    department_id: str | None = None
    manager_email: EmailStr | None = None
    status: str | None = Field(default=None, pattern=r"^(ACTIVE|ONBOARDING|OFFBOARDED|SUSPENDED)$")


class IdentityMappingRequest(BaseModel):
    account_id: str
    identity_type: str = Field(default="IAM_IDENTITY_CENTER", pattern=r"^(IAM_IDENTITY_CENTER|IAM_ROLE|IAM_USER)$")
    external_user_id: str = Field(min_length=2, max_length=160)
    identity_store_id: str | None = None
    permission_set_arn: str | None = None
    iam_principal_arn: str | None = None
