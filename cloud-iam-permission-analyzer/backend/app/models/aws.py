"""AWS multi-account integration, IAM inventory, policy versions, and scan models."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.models.base import SoftDeleteMixin, TimestampMixin, UUIDPrimaryKeyMixin


class AWSAccount(Base, UUIDPrimaryKeyMixin, TimestampMixin, SoftDeleteMixin):
    __tablename__ = "aws_accounts"
    __table_args__ = (UniqueConstraint("tenant_id", "aws_account_id", name="uq_tenant_aws_account"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    account_name: Mapped[str] = mapped_column(String(160), nullable=False)
    aws_account_id: Mapped[str] = mapped_column(String(12), nullable=False, index=True)
    region: Mapped[str] = mapped_column(String(32), default="us-east-1", nullable=False)
    environment: Mapped[str] = mapped_column(String(32), default="PRODUCTION", nullable=False)
    connection_status: Mapped[str] = mapped_column(String(32), default="DISCONNECTED", nullable=False)
    last_successful_scan_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)

    connection: Mapped["AWSAccountConnection | None"] = relationship(
        "AWSAccountConnection", back_populates="account", uselist=False, cascade="all, delete-orphan"
    )


class AWSAccountConnection(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "aws_account_connections"

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    account_id: Mapped[str] = mapped_column(
        ForeignKey("aws_accounts.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    auth_method: Mapped[str] = mapped_column(String(40), default="ASSUME_ROLE", nullable=False)
    role_arn: Mapped[str] = mapped_column(String(255), nullable=False)
    external_id_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    secret_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    session_duration_seconds: Mapped[int] = mapped_column(Integer, default=900, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False)
    last_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    read_only_enforced: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    account: Mapped["AWSAccount"] = relationship("AWSAccount", back_populates="connection")


class AWSIdentityMapping(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "aws_identity_mappings"
    __table_args__ = (
        UniqueConstraint("tenant_id", "employee_id", "account_id", "identity_type", name="uq_identity_mapping"),
    )

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    employee_id: Mapped[str] = mapped_column(ForeignKey("employees.id", ondelete="CASCADE"), nullable=False, index=True)
    account_id: Mapped[str] = mapped_column(ForeignKey("aws_accounts.id", ondelete="CASCADE"), nullable=False)
    identity_type: Mapped[str] = mapped_column(String(40), default="IAM_IDENTITY_CENTER", nullable=False)
    external_user_id: Mapped[str] = mapped_column(String(160), nullable=False)
    identity_store_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    permission_set_arn: Mapped[str | None] = mapped_column(String(255), nullable=True)
    iam_principal_arn: Mapped[str | None] = mapped_column(String(255), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class IAMUser(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "iam_users"
    __table_args__ = (UniqueConstraint("account_id", "arn", name="uq_iam_user_account_arn"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    account_id: Mapped[str] = mapped_column(ForeignKey("aws_accounts.id", ondelete="CASCADE"), nullable=False, index=True)
    aws_user_id: Mapped[str] = mapped_column(String(64), nullable=False)
    user_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    arn: Mapped[str] = mapped_column(String(255), nullable=False)
    path: Mapped[str] = mapped_column(String(255), default="/", nullable=False)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    access_key_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    has_console_access: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    password_last_used: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    permissions_boundary_arn: Mapped[str | None] = mapped_column(String(255), nullable=True)
    attached_policies_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    groups_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    tags_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    aws_created_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class IAMRole(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "iam_roles"
    __table_args__ = (UniqueConstraint("account_id", "arn", name="uq_iam_role_account_arn"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    account_id: Mapped[str] = mapped_column(ForeignKey("aws_accounts.id", ondelete="CASCADE"), nullable=False, index=True)
    aws_role_id: Mapped[str] = mapped_column(String(64), nullable=False)
    role_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    arn: Mapped[str] = mapped_column(String(255), nullable=False)
    path: Mapped[str] = mapped_column(String(255), default="/", nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    max_session_duration: Mapped[int] = mapped_column(Integer, default=3600, nullable=False)
    trust_policy_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    permissions_boundary_arn: Mapped[str | None] = mapped_column(String(255), nullable=True)
    attached_policies_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    is_service_linked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    tags_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    aws_created_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class IAMGroup(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "iam_groups"
    __table_args__ = (UniqueConstraint("account_id", "arn", name="uq_iam_group_account_arn"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    account_id: Mapped[str] = mapped_column(ForeignKey("aws_accounts.id", ondelete="CASCADE"), nullable=False, index=True)
    aws_group_id: Mapped[str] = mapped_column(String(64), nullable=False)
    group_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    arn: Mapped[str] = mapped_column(String(255), nullable=False)
    path: Mapped[str] = mapped_column(String(255), default="/", nullable=False)
    attached_policies_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    member_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)


class IAMPolicy(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "iam_policies"
    __table_args__ = (Index("ix_iam_policies_tenant_account", "tenant_id", "account_id"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    account_id: Mapped[str | None] = mapped_column(ForeignKey("aws_accounts.id", ondelete="CASCADE"), nullable=True)
    policy_name: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    arn: Mapped[str | None] = mapped_column(String(255), nullable=True)
    policy_type: Mapped[str] = mapped_column(String(40), default="CUSTOMER_MANAGED", nullable=False)  # CUSTOMER_MANAGED, AWS_MANAGED, INLINE, TRUST, IMPORTED
    principal_arn: Mapped[str | None] = mapped_column(String(255), nullable=True)
    principal_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    principal_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    default_version_id: Mapped[str] = mapped_column(String(32), default="v1", nullable=False)
    document_json: Mapped[dict] = mapped_column(JSON, nullable=False)
    attachment_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    highest_severity: Mapped[str] = mapped_column(String(24), default="INFORMATIONAL", nullable=False)

    versions: Mapped[list["PolicyVersion"]] = relationship(
        "PolicyVersion", back_populates="policy", cascade="all, delete-orphan"
    )


class PolicyVersion(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "policy_versions"
    __table_args__ = (UniqueConstraint("policy_id", "version_id", name="uq_policy_version"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    policy_id: Mapped[str] = mapped_column(ForeignKey("iam_policies.id", ondelete="CASCADE"), nullable=False, index=True)
    version_id: Mapped[str] = mapped_column(String(32), nullable=False)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    document_json: Mapped[dict] = mapped_column(JSON, nullable=False)
    aws_created_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    policy: Mapped["IAMPolicy"] = relationship("IAMPolicy", back_populates="versions")


class ScanJob(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "scan_jobs"
    __table_args__ = (Index("ix_scan_jobs_tenant_status", "tenant_id", "status"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    account_id: Mapped[str] = mapped_column(ForeignKey("aws_accounts.id", ondelete="CASCADE"), nullable=False, index=True)
    triggered_by_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="QUEUED", nullable=False)  # QUEUED, RUNNING, COMPLETED, FAILED
    scan_type: Mapped[str] = mapped_column(String(32), default="FULL_IAM", nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    principals_scanned: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    policies_scanned: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    findings_created: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    overall_risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)


class ScanResult(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "scan_results"

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_job_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True)
    summary_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    severity_counts_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    coverage_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
