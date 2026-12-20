"""Risk scoring, findings, recommendations, access workflows, audit, reports, and AI security models."""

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
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.models.base import TimestampMixin, UUIDPrimaryKeyMixin


class RiskRule(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "risk_rules"

    rule_code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    base_score: Mapped[int] = mapped_column(Integer, nullable=False)
    finding_type: Mapped[str] = mapped_column(String(48), default="STATIC_RISK_INDICATOR", nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    remediation_guidance: Mapped[str] = mapped_column(Text, nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class RiskAssessment(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "risk_assessments"

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    account_id: Mapped[str | None] = mapped_column(ForeignKey("aws_accounts.id", ondelete="CASCADE"), nullable=True)
    policy_id: Mapped[str | None] = mapped_column(ForeignKey("iam_policies.id", ondelete="CASCADE"), nullable=True)
    scan_job_id: Mapped[str | None] = mapped_column(ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    severity: Mapped[str] = mapped_column(String(24), default="INFORMATIONAL", nullable=False)
    critical_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    high_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    medium_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    low_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    info_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    evaluation_notes: Mapped[str | None] = mapped_column(Text, nullable=True)


class PolicyFinding(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "policy_findings"
    __table_args__ = (
        Index("ix_findings_tenant_severity_status", "tenant_id", "severity", "status"),
        Index("ix_findings_fingerprint", "tenant_id", "fingerprint"),
    )

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    account_id: Mapped[str | None] = mapped_column(ForeignKey("aws_accounts.id", ondelete="CASCADE"), nullable=True)
    aws_account_id: Mapped[str | None] = mapped_column(String(12), nullable=True, index=True)
    policy_id: Mapped[str | None] = mapped_column(ForeignKey("iam_policies.id", ondelete="CASCADE"), nullable=True)
    scan_job_id: Mapped[str | None] = mapped_column(ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True)
    rule_code: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    iam_principal: Mapped[str] = mapped_column(String(255), nullable=False)
    policy_name: Mapped[str] = mapped_column(String(160), nullable=False)
    risk_category: Mapped[str] = mapped_column(String(64), nullable=False)
    finding_type: Mapped[str] = mapped_column(String(48), default="STATIC_RISK_INDICATOR", nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False)  # CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="OPEN", nullable=False)  # OPEN, IN_REVIEW, RESOLVED, FALSE_POSITIVE, SUPPRESSED
    affected_actions_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    affected_resources_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    potential_impact: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_remediation: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    review_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    reviewed_by_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class Recommendation(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "recommendations"

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    account_id: Mapped[str | None] = mapped_column(ForeignKey("aws_accounts.id", ondelete="CASCADE"), nullable=True)
    policy_id: Mapped[str | None] = mapped_column(ForeignKey("iam_policies.id", ondelete="CASCADE"), nullable=True)
    finding_id: Mapped[str | None] = mapped_column(ForeignKey("policy_findings.id", ondelete="SET NULL"), nullable=True)
    policy_name: Mapped[str] = mapped_column(String(160), nullable=False)
    original_policy_json: Mapped[dict] = mapped_column(JSON, nullable=False)
    risky_statements_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    recommended_policy_json: Mapped[dict] = mapped_column(JSON, nullable=False)
    permission_boundary_suggestion: Mapped[str | None] = mapped_column(Text, nullable=True)
    changes_explanation_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    validation_results_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    risk_reduction_estimate: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    review_status: Mapped[str] = mapped_column(String(32), default="PENDING_REVIEW", nullable=False)  # PENDING_REVIEW, APPROVED, REJECTED
    reviewed_by_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    review_comment: Mapped[str | None] = mapped_column(Text, nullable=True)


class AccessRequest(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "access_requests"
    __table_args__ = (Index("ix_access_req_tenant_status", "tenant_id", "status"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    requester_user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    employee_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id", ondelete="SET NULL"), nullable=True)
    account_id: Mapped[str | None] = mapped_column(ForeignKey("aws_accounts.id", ondelete="SET NULL"), nullable=True)
    request_type: Mapped[str] = mapped_column(String(48), default="PERMISSION_SET", nullable=False)  # APPLICATION_ROLE, PERMISSION_SET, TEMPORARY_ELEVATION
    target_resource: Mapped[str] = mapped_column(String(200), nullable=False)
    requested_permission_set_arn: Mapped[str | None] = mapped_column(String(255), nullable=True)
    justification: Mapped[str] = mapped_column(Text, nullable=False)
    duration_hours: Mapped[int] = mapped_column(Integer, default=24, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False)  # PENDING, ANALYST_REVIEWED, APPROVED, REJECTED, PROVISIONED, EXPIRED, CANCELLED
    analyst_review_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    analyst_reviewed_by_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class AccessApproval(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "access_approvals"

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    access_request_id: Mapped[str] = mapped_column(
        ForeignKey("access_requests.id", ondelete="CASCADE"), nullable=False, index=True
    )
    approver_user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    decision: Mapped[str] = mapped_column(String(24), nullable=False)  # APPROVED, REJECTED, REVIEWED
    comment: Mapped[str | None] = mapped_column(Text, nullable=True)
    reauth_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ProvisioningOperation(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "provisioning_operations"

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    access_request_id: Mapped[str] = mapped_column(
        ForeignKey("access_requests.id", ondelete="CASCADE"), nullable=False, index=True
    )
    account_id: Mapped[str | None] = mapped_column(ForeignKey("aws_accounts.id", ondelete="SET NULL"), nullable=True)
    executed_by_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    mode: Mapped[str] = mapped_column(String(24), default="DRY_RUN", nullable=False)  # DRY_RUN, EXECUTE
    status: Mapped[str] = mapped_column(String(32), default="PREVIEWED", nullable=False)  # PREVIEWED, SUCCEEDED, FAILED, ROLLED_BACK
    before_state_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    after_state_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    rollback_plan: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class Report(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "reports"

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    account_id: Mapped[str | None] = mapped_column(ForeignKey("aws_accounts.id", ondelete="SET NULL"), nullable=True)
    generated_by_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    report_format: Mapped[str] = mapped_column(String(16), nullable=False)  # PDF, CSV, JSON
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    summary_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    sha256_checksum: Mapped[str] = mapped_column(String(64), nullable=False)


class AuditLog(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_logs_tenant_time", "tenant_id", "created_at"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    sequence_num: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    actor_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    action: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    outcome: Mapped[str] = mapped_column(String(24), default="SUCCESS", nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(255), nullable=True)
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    details_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class Notification(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "notifications"
    __table_args__ = (Index("ix_notifications_user_read", "user_id", "is_read"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(24), default="INFO", nullable=False)
    is_read: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    link: Mapped[str | None] = mapped_column(String(255), nullable=True)


class SecurityEvent(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "security_events"

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    summary: Mapped[str] = mapped_column(String(255), nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class AISecurityAssessment(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "ai_security_assessments"
    __table_args__ = (UniqueConstraint("tenant_id", "category_code", name="uq_ai_sec_tenant_code"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    category_code: Mapped[str] = mapped_column(String(16), nullable=False, index=True)  # ASI01..ASI10
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)  # IMPLEMENTED, PARTIAL, MANUAL_CONFIG_REQUIRED
    risk_level: Mapped[str] = mapped_column(String(24), nullable=False)
    implemented_controls_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    outstanding_risks_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    evidence_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    remediation_recommendations_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    last_assessed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AIAgentAction(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "ai_agent_actions"

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    tool_name: Mapped[str] = mapped_column(String(100), nullable=False)
    action_status: Mapped[str] = mapped_column(String(32), nullable=False)  # ALLOWED, BLOCKED, KILL_SWITCH
    owasp_category: Mapped[str | None] = mapped_column(String(16), nullable=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    input_summary_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
