"""AWS accounts, connections, scans, IAM analyzer, findings, and recommendations schemas."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class AWSAccountCreateRequest(BaseModel):
    account_name: str = Field(min_length=2, max_length=160)
    aws_account_id: str = Field(pattern=r"^\d{12}$")
    region: str = Field(default="us-east-1", min_length=4, max_length=32)
    environment: str = Field(default="PRODUCTION", pattern=r"^(PRODUCTION|STAGING|DEVELOPMENT|SANDBOX|SECURITY)$")
    description: str | None = Field(default=None, max_length=500)


class AWSAccountUpdateRequest(BaseModel):
    account_name: str | None = Field(default=None, min_length=2, max_length=160)
    region: str | None = Field(default=None, min_length=4, max_length=32)
    environment: str | None = Field(default=None, pattern=r"^(PRODUCTION|STAGING|DEVELOPMENT|SANDBOX|SECURITY)$")
    description: str | None = Field(default=None, max_length=500)


class AWSConnectionConfigureRequest(BaseModel):
    account_id: str
    role_arn: str = Field(min_length=15, max_length=255)
    external_id: str = Field(min_length=16, max_length=128)
    auth_method: str = Field(default="ASSUME_ROLE", pattern=r"^(ASSUME_ROLE|IDENTITY_CENTER)$")
    session_duration_seconds: int = Field(default=900, ge=900, le=3600)


class TriggerScanRequest(BaseModel):
    account_id: str
    include_aws_managed: bool = False


class AnalyzePolicyRequest(BaseModel):
    policy_name: str = Field(default="ImportedPolicy", min_length=1, max_length=160)
    iam_principal: str = Field(default="imported-principal", min_length=1, max_length=255)
    account_id: str | None = None
    policy_document: dict[str, Any] | str
    persist: bool = True
    generate_recommendation: bool = True
    call_aws_validator: bool = False


class FindingReviewRequest(BaseModel):
    status: str = Field(pattern=r"^(OPEN|IN_REVIEW|RESOLVED|FALSE_POSITIVE|SUPPRESSED)$")
    review_notes: str | None = Field(default=None, max_length=1500)


class RecommendationReviewRequest(BaseModel):
    review_status: str = Field(pattern=r"^(APPROVED|REJECTED|PENDING_REVIEW)$")
    review_comment: str | None = Field(default=None, max_length=1500)


class AccessRequestCreate(BaseModel):
    account_id: str | None = None
    request_type: str = Field(default="PERMISSION_SET", pattern=r"^(APPLICATION_ROLE|PERMISSION_SET|TEMPORARY_ELEVATION)$")
    target_resource: str = Field(min_length=2, max_length=200)
    requested_permission_set_arn: str | None = Field(default=None, max_length=255)
    justification: str = Field(min_length=10, max_length=2000)
    duration_hours: int = Field(default=24, ge=1, le=720)


class ApprovalDecisionRequest(BaseModel):
    decision: str = Field(pattern=r"^(APPROVED|REJECTED|REVIEWED)$")
    comment: str | None = Field(default=None, max_length=1500)
    reauth_password: str | None = Field(default=None, max_length=128)


class ProvisioningRequest(BaseModel):
    access_request_id: str
    mode: str = Field(default="DRY_RUN", pattern=r"^(DRY_RUN|EXECUTE)$")
    confirm_execution: bool = False


class GenerateReportRequest(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    report_format: str = Field(default="PDF", pattern=r"^(PDF|CSV|JSON)$")
    account_id: str | None = None


class PromptInspectionRequest(BaseModel):
    content: str = Field(min_length=1, max_length=100000)


class KillSwitchRequest(BaseModel):
    enabled: bool
    reason: str = Field(min_length=3, max_length=500)


class ToolValidationRequest(BaseModel):
    tool_name: str = Field(min_length=2, max_length=100)
    arguments: dict[str, Any] = Field(default_factory=dict)


class SettingsUpdateRequest(BaseModel):
    max_session_minutes: int | None = Field(default=None, ge=5, le=120)
    require_mfa_for_admins: bool | None = None
    default_scan_region: str | None = None
    default_provisioning_mode: str | None = Field(default=None, pattern=r"^(DRY_RUN|MANUAL_APPROVAL)$")
    ai_max_actions_per_hour: int | None = Field(default=None, ge=5, le=1000)
