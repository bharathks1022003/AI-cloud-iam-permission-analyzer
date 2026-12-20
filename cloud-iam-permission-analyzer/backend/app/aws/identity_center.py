"""AWS IAM Identity Center integration adapter for employee access provisioning."""

from __future__ import annotations

import logging
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from app.aws.client import BOTO_DEFAULT_CONFIG
from app.core.config import get_settings
from app.core.exceptions import ExternalServiceError

logger = logging.getLogger(__name__)


def is_identity_center_configured() -> bool:
    settings = get_settings()
    return bool(settings.aws_identity_center_instance_arn and settings.aws_identity_center_identity_store_id)


def assign_permission_set_account(
    *,
    target_aws_account_id: str,
    principal_id: str,
    permission_set_arn: str,
    principal_type: str = "USER",
) -> dict[str, Any]:
    """Create an IAM Identity Center account assignment via separately authorized runtime role."""
    settings = get_settings()
    if not is_identity_center_configured():
        raise ExternalServiceError(
            "AWS IAM Identity Center is not configured. Set AWS_IDENTITY_CENTER_INSTANCE_ARN and AWS_IDENTITY_CENTER_IDENTITY_STORE_ID."
        )
    client = boto3.client("sso-admin", region_name=settings.aws_default_region, config=BOTO_DEFAULT_CONFIG)
    try:
        resp = client.create_account_assignment(
            InstanceArn=settings.aws_identity_center_instance_arn,
            TargetId=target_aws_account_id,
            TargetType="AWS_ACCOUNT",
            PermissionSetArn=permission_set_arn,
            PrincipalType=principal_type,
            PrincipalId=principal_id,
        )
        return resp.get("AccountAssignmentCreationStatus", {})
    except (ClientError, BotoCoreError) as exc:
        logger.error("Identity Center account assignment failed: %s", type(exc).__name__)
        raise ExternalServiceError("AWS IAM Identity Center assignment failed. Verify provisioner role permissions.") from exc


def validate_policy_with_access_analyzer(policy_document_json: str, policy_type: str = "IDENTITY_POLICY") -> dict[str, Any]:
    """Optionally validate an IAM policy via AWS IAM Access Analyzer validate-policy when credentials exist."""
    settings = get_settings()
    try:
        client = boto3.client("accessanalyzer", region_name=settings.aws_default_region, config=BOTO_DEFAULT_CONFIG)
        resp = client.validate_policy(policyDocument=policy_document_json, policyType=policy_type)
        return {
            "validated_by_aws_access_analyzer": True,
            "findings": resp.get("findings", []),
            "notice": "Validated via AWS IAM Access Analyzer validate-policy.",
        }
    except Exception:
        return {
            "validated_by_aws_access_analyzer": False,
            "findings": [],
            "notice": "Policy was NOT validated with AWS IAM Access Analyzer — manual review required before attachment.",
        }
