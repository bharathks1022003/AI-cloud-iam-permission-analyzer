"""Real AWS IAM read-only scanner and documented least-privilege policy templates."""

from __future__ import annotations

import json
import logging
from typing import Any
from urllib.parse import unquote

from botocore.exceptions import ClientError

from app.aws.client import (
    BOTO_DEFAULT_CONFIG,
    assume_cross_account_role,
    create_boto_session_from_credentials,
)
from app.core.exceptions import ExternalServiceError

logger = logging.getLogger(__name__)


def build_least_privilege_scanner_policy() -> dict[str, Any]:
    """Return the documented minimum read-only IAM policy required by the scanner."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "CloudIAMAnalyzerReadOnlyInventory",
                "Effect": "Allow",
                "Action": [
                    "iam:ListUsers",
                    "iam:ListRoles",
                    "iam:ListGroups",
                    "iam:ListPolicies",
                    "iam:ListPolicyVersions",
                    "iam:GetPolicy",
                    "iam:GetPolicyVersion",
                    "iam:ListAttachedUserPolicies",
                    "iam:ListAttachedRolePolicies",
                    "iam:ListAttachedGroupPolicies",
                    "iam:ListUserPolicies",
                    "iam:ListRolePolicies",
                    "iam:ListGroupPolicies",
                    "iam:GetUserPolicy",
                    "iam:GetRolePolicy",
                    "iam:GetGroupPolicy",
                    "iam:ListGroupsForUser",
                    "iam:ListMFADevices",
                    "iam:ListAccessKeys",
                    "iam:GetLoginProfile",
                    "iam:GetGroup",
                ],
                "Resource": "*",
            },
            {
                "Sid": "CloudIAMAnalyzerValidatePolicyOptional",
                "Effect": "Allow",
                "Action": ["access-analyzer:ValidatePolicy"],
                "Resource": "*",
            },
        ],
    }


def build_cross_account_trust_policy(trusted_account_id: str, external_id: str) -> dict[str, Any]:
    """Return a confused-deputy-protected cross-account trust policy requiring ExternalId."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowCloudIAMAnalyzerReadOnlyAssumeRole",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{trusted_account_id}:root"},
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {
                        "sts:ExternalId": external_id,
                    }
                },
            }
        ],
    }


def _decode_policy_document(raw_doc: Any) -> dict[str, Any]:
    if isinstance(raw_doc, dict):
        return raw_doc
    if isinstance(raw_doc, str):
        try:
            return json.loads(unquote(raw_doc))
        except json.JSONDecodeError:
            return json.loads(raw_doc)
    return {}


def scan_aws_account_iam(
    *,
    role_arn: str,
    region: str,
    external_id: str | None = None,
    session_duration_seconds: int = 900,
    include_aws_managed: bool = False,
) -> dict[str, Any]:
    """Collect IAM users, roles, groups, managed, inline, and trust policies using paginators."""
    creds = assume_cross_account_role(
        role_arn=role_arn,
        region=region,
        external_id=external_id,
        session_name="CloudIAMReadOnlyScan",
        duration_seconds=session_duration_seconds,
    )
    session = create_boto_session_from_credentials(creds, region)
    iam = session.client("iam", config=BOTO_DEFAULT_CONFIG)

    users_out: list[dict[str, Any]] = []
    roles_out: list[dict[str, Any]] = []
    groups_out: list[dict[str, Any]] = []
    policies_out: list[dict[str, Any]] = []

    try:
        # 1. IAM Users
        user_paginator = iam.get_paginator("list_users")
        for page in user_paginator.paginate():
            for user in page.get("Users", []):
                uname = user["UserName"]
                mfa_resp = iam.list_mfa_devices(UserName=uname)
                keys_resp = iam.list_access_keys(UserName=uname)
                has_console = False
                try:
                    iam.get_login_profile(UserName=uname)
                    has_console = True
                except iam.exceptions.NoSuchEntityException:
                    has_console = False

                attached = [
                    {"policy_name": p["PolicyName"], "arn": p["PolicyArn"]}
                    for p in iam.list_attached_user_policies(UserName=uname).get("AttachedPolicies", [])
                ]
                groups = [g["GroupName"] for g in iam.list_groups_for_user(UserName=uname).get("Groups", [])]
                inline_names = iam.list_user_policies(UserName=uname).get("PolicyNames", [])
                for pname in inline_names:
                    pol_resp = iam.get_user_policy(UserName=uname, PolicyName=pname)
                    policies_out.append(
                        {
                            "policy_name": pname,
                            "arn": f"{user['Arn']}:inline/{pname}",
                            "policy_type": "INLINE",
                            "principal_arn": user["Arn"],
                            "principal_name": uname,
                            "principal_type": "USER",
                            "default_version_id": "v1",
                            "document_json": _decode_policy_document(pol_resp.get("PolicyDocument", {})),
                            "versions": [],
                            "attachment_count": 1,
                        }
                    )

                users_out.append(
                    {
                        "aws_user_id": user["UserId"],
                        "user_name": uname,
                        "arn": user["Arn"],
                        "path": user.get("Path", "/"),
                        "mfa_enabled": len(mfa_resp.get("MFADevices", [])) > 0,
                        "access_key_count": len(keys_resp.get("AccessKeyMetadata", [])),
                        "has_console_access": has_console,
                        "password_last_used": user.get("PasswordLastUsed"),
                        "permissions_boundary_arn": (user.get("PermissionsBoundary") or {}).get(
                            "PermissionsBoundaryArn"
                        ),
                        "attached_policies_json": attached,
                        "groups_json": groups,
                        "tags_json": {t["Key"]: t["Value"] for t in user.get("Tags", [])},
                        "aws_created_at": user.get("CreateDate"),
                    }
                )

        # 2. IAM Roles + Trust Policies + Inline Policies
        role_paginator = iam.get_paginator("list_roles")
        for page in role_paginator.paginate():
            for role in page.get("Roles", []):
                rname = role["RoleName"]
                trust_doc = _decode_policy_document(role.get("AssumeRolePolicyDocument", {}))
                attached = [
                    {"policy_name": p["PolicyName"], "arn": p["PolicyArn"]}
                    for p in iam.list_attached_role_policies(RoleName=rname).get("AttachedPolicies", [])
                ]
                is_service_linked = role.get("Path", "/").startswith("/aws-service-role/")

                policies_out.append(
                    {
                        "policy_name": f"{rname}-trust-policy",
                        "arn": f"{role['Arn']}:trust",
                        "policy_type": "TRUST",
                        "principal_arn": role["Arn"],
                        "principal_name": rname,
                        "principal_type": "ROLE",
                        "default_version_id": "v1",
                        "document_json": trust_doc,
                        "versions": [],
                        "attachment_count": 1,
                    }
                )
                if not is_service_linked:
                    for pname in iam.list_role_policies(RoleName=rname).get("PolicyNames", []):
                        pol_resp = iam.get_role_policy(RoleName=rname, PolicyName=pname)
                        policies_out.append(
                            {
                                "policy_name": pname,
                                "arn": f"{role['Arn']}:inline/{pname}",
                                "policy_type": "INLINE",
                                "principal_arn": role["Arn"],
                                "principal_name": rname,
                                "principal_type": "ROLE",
                                "default_version_id": "v1",
                                "document_json": _decode_policy_document(pol_resp.get("PolicyDocument", {})),
                                "versions": [],
                                "attachment_count": 1,
                            }
                        )

                roles_out.append(
                    {
                        "aws_role_id": role["RoleId"],
                        "role_name": rname,
                        "arn": role["Arn"],
                        "path": role.get("Path", "/"),
                        "description": role.get("Description"),
                        "max_session_duration": role.get("MaxSessionDuration", 3600),
                        "trust_policy_json": trust_doc,
                        "permissions_boundary_arn": (role.get("PermissionsBoundary") or {}).get(
                            "PermissionsBoundaryArn"
                        ),
                        "attached_policies_json": attached,
                        "is_service_linked": is_service_linked,
                        "tags_json": {t["Key"]: t["Value"] for t in role.get("Tags", [])},
                        "aws_created_at": role.get("CreateDate"),
                    }
                )

        # 3. IAM Groups + Inline Policies
        group_paginator = iam.get_paginator("list_groups")
        for page in group_paginator.paginate():
            for group in page.get("Groups", []):
                gname = group["GroupName"]
                attached = [
                    {"policy_name": p["PolicyName"], "arn": p["PolicyArn"]}
                    for p in iam.list_attached_group_policies(GroupName=gname).get("AttachedPolicies", [])
                ]
                group_detail = iam.get_group(GroupName=gname)
                member_count = len(group_detail.get("Users", []))
                for pname in iam.list_group_policies(GroupName=gname).get("PolicyNames", []):
                    pol_resp = iam.get_group_policy(GroupName=gname, PolicyName=pname)
                    policies_out.append(
                        {
                            "policy_name": pname,
                            "arn": f"{group['Arn']}:inline/{pname}",
                            "policy_type": "INLINE",
                            "principal_arn": group["Arn"],
                            "principal_name": gname,
                            "principal_type": "GROUP",
                            "default_version_id": "v1",
                            "document_json": _decode_policy_document(pol_resp.get("PolicyDocument", {})),
                            "versions": [],
                            "attachment_count": 1,
                        }
                    )
                groups_out.append(
                    {
                        "aws_group_id": group["GroupId"],
                        "group_name": gname,
                        "arn": group["Arn"],
                        "path": group.get("Path", "/"),
                        "attached_policies_json": attached,
                        "member_count": member_count,
                    }
                )

        # 4. Managed Policies (Customer Managed by default; optionally AWS Managed)
        scope = "All" if include_aws_managed else "Local"
        pol_paginator = iam.get_paginator("list_policies")
        for page in pol_paginator.paginate(Scope=scope):
            for pol in page.get("Policies", []):
                default_vid = pol["DefaultVersionId"]
                ver_resp = iam.get_policy_version(PolicyArn=pol["Arn"], VersionId=default_vid)
                doc = _decode_policy_document(ver_resp["PolicyVersion"]["Document"])
                versions_meta = []
                for v in iam.list_policy_versions(PolicyArn=pol["Arn"]).get("Versions", []):
                    v_doc = doc
                    if v["VersionId"] != default_vid:
                        v_resp = iam.get_policy_version(PolicyArn=pol["Arn"], VersionId=v["VersionId"])
                        v_doc = _decode_policy_document(v_resp["PolicyVersion"]["Document"])
                    versions_meta.append(
                        {
                            "version_id": v["VersionId"],
                            "is_default": v["IsDefaultVersion"],
                            "document_json": v_doc,
                            "aws_created_at": v.get("CreateDate"),
                        }
                    )
                is_aws_managed = pol["Arn"].startswith("arn:aws:iam::aws:policy/")
                policies_out.append(
                    {
                        "policy_name": pol["PolicyName"],
                        "arn": pol["Arn"],
                        "policy_type": "AWS_MANAGED" if is_aws_managed else "CUSTOMER_MANAGED",
                        "principal_arn": pol["Arn"],
                        "principal_name": pol["PolicyName"],
                        "principal_type": "POLICY",
                        "default_version_id": default_vid,
                        "document_json": doc,
                        "versions": versions_meta,
                        "attachment_count": pol.get("AttachmentCount", 0),
                    }
                )
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "ClientError")
        logger.error("IAM read-only scan failed: %s", code)
        raise ExternalServiceError(f"AWS IAM scan failed ({code}). Ensure the scanner role has read-only IAM permissions.") from exc

    return {
        "users": users_out,
        "roles": roles_out,
        "groups": groups_out,
        "policies": policies_out,
        "assumed_role_arn": creds.assumed_role_arn,
    }
