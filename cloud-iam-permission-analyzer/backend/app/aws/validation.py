"""Strict validation helpers for AWS identifiers, ARNs, regions, and External IDs."""

from __future__ import annotations

import re

from app.core.exceptions import ValidationAppError

AWS_ACCOUNT_ID_RE = re.compile(r"^\d{12}$")
IAM_ROLE_ARN_RE = re.compile(r"^arn:(aws|aws-cn|aws-us-gov):iam::(\d{12}):role/([A-Za-z0-9+=,.@_/\\-]{1,512})$")
PERMISSION_SET_ARN_RE = re.compile(
    r"^arn:(aws|aws-cn|aws-us-gov):sso:::permissionSet/ssoins-[a-zA-Z0-9]{16}/ps-[a-zA-Z0-9]{16}$"
)
EXTERNAL_ID_RE = re.compile(r"^[\w+=,.@:/-]{16,128}$")
VALID_AWS_REGIONS = {
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
    "ap-south-1",
    "ap-south-2",
    "ap-southeast-1",
    "ap-southeast-2",
    "ap-northeast-1",
    "ap-northeast-2",
    "ap-northeast-3",
    "ca-central-1",
    "eu-central-1",
    "eu-west-1",
    "eu-west-2",
    "eu-west-3",
    "eu-north-1",
    "eu-south-1",
    "sa-east-1",
    "me-central-1",
    "me-south-1",
    "af-south-1",
    "us-gov-west-1",
    "us-gov-east-1",
}


def validate_aws_account_id(account_id: str) -> str:
    cleaned = account_id.strip()
    if not AWS_ACCOUNT_ID_RE.match(cleaned):
        raise ValidationAppError("AWS Account ID must be exactly 12 digits.")
    return cleaned


def validate_role_arn(role_arn: str, expected_account_id: str | None = None) -> str:
    cleaned = role_arn.strip()
    match = IAM_ROLE_ARN_RE.match(cleaned)
    if not match:
        raise ValidationAppError("Role ARN must be a valid AWS IAM role ARN (arn:aws:iam::<12-digit-id>:role/<name>).")
    arn_account_id = match.group(2)
    if expected_account_id and arn_account_id != expected_account_id:
        raise ValidationAppError("Role ARN account ID must match the registered AWS account ID.")
    return cleaned


def validate_region(region: str) -> str:
    cleaned = region.strip().lower()
    if cleaned not in VALID_AWS_REGIONS:
        raise ValidationAppError(f"Unsupported or invalid AWS region: {region}.")
    return cleaned


def validate_external_id(external_id: str) -> str:
    cleaned = external_id.strip()
    if not EXTERNAL_ID_RE.match(cleaned):
        raise ValidationAppError(
            "External ID must be 16-128 characters using only letters, digits, or _+=,.@:/-."
        )
    return cleaned


def validate_permission_set_arn(arn: str) -> str:
    cleaned = arn.strip()
    if not PERMISSION_SET_ARN_RE.match(cleaned):
        raise ValidationAppError("Permission set ARN format is invalid.")
    return cleaned
