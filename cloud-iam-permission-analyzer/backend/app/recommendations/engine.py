"""Least-privilege IAM policy recommendation engine (never auto-applies changes)."""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from typing import Any

from app.analyzer.engine import PolicyAnalysisReport, analyze_iam_policy
from app.analyzer.parser import parse_policy_document
from app.aws.identity_center import validate_policy_with_access_analyzer

_SERVICE_READ_ONLY_SUGGESTIONS: dict[str, list[str]] = {
    "s3": ["s3:GetObject", "s3:ListBucket"],
    "ec2": ["ec2:DescribeInstances", "ec2:DescribeSecurityGroups", "ec2:DescribeVpcs"],
    "iam": ["iam:GetRole", "iam:ListRoles", "iam:ListAttachedRolePolicies"],
    "kms": ["kms:DescribeKey", "kms:ListAliases"],
    "lambda": ["lambda:GetFunction", "lambda:ListFunctions"],
    "dynamodb": ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:DescribeTable"],
    "logs": ["logs:DescribeLogGroups", "logs:GetLogEvents"],
    "rds": ["rds:DescribeDBInstances", "rds:DescribeDBClusters"],
    "sts": ["sts:GetCallerIdentity"],
}

_SERVICE_ARN_PLACEHOLDER: dict[str, str] = {
    "s3": "arn:aws:s3:::REPLACE_WITH_BUCKET_NAME/*",
    "ec2": "arn:aws:ec2:{region}:{account}:instance/REPLACE_WITH_INSTANCE_ID",
    "iam": "arn:aws:iam::{account}:role/REPLACE_WITH_ROLE_NAME",
    "kms": "arn:aws:kms:{region}:{account}:key/REPLACE_WITH_KEY_ID",
    "lambda": "arn:aws:lambda:{region}:{account}:function:REPLACE_WITH_FUNCTION_NAME",
    "dynamodb": "arn:aws:dynamodb:{region}:{account}:table/REPLACE_WITH_TABLE_NAME",
    "logs": "arn:aws:logs:{region}:{account}:log-group:REPLACE_WITH_LOG_GROUP:*",
    "rds": "arn:aws:rds:{region}:{account}:db:REPLACE_WITH_DB_ID",
}


@dataclass
class PolicyRecommendation:
    policy_name: str
    original_policy: dict[str, Any]
    risky_statements: list[dict[str, Any]]
    recommended_policy: dict[str, Any]
    permission_boundary_suggestion: str
    changes_explanation: list[str]
    validation_results: dict[str, Any]
    risk_reduction_estimate: int
    review_status: str = "PENDING_REVIEW"


def _narrow_actions(actions: list[str]) -> tuple[list[str], list[str]]:
    new_actions: list[str] = []
    notes: list[str] = []
    for action in actions:
        low = action.lower()
        if action in ("*", "*:*"):
            new_actions.extend(["sts:GetCallerIdentity", "ec2:DescribeInstances", "s3:ListBucket"])
            notes.append("Replaced unrestricted wildcard '*' with read-only starter actions; customize to exact workload APIs.")
        elif low.endswith(":*"):
            svc = low.split(":")[0]
            suggested = _SERVICE_READ_ONLY_SUGGESTIONS.get(svc, [f"{svc}:Describe*", f"{svc}:List*"])
            new_actions.extend(suggested)
            notes.append(f"Narrowed service wildcard '{action}' to least-privilege starter actions: {', '.join(suggested)}.")
        else:
            new_actions.append(action)
    # Deduplicate preserving order
    return list(dict.fromkeys(new_actions)), notes


def _narrow_resources(resources: list[str], actions: list[str], account_id: str | None, region: str) -> tuple[list[str], list[str]]:
    acct = account_id or "123456789012"
    if not any(r.strip() == "*" for r in resources):
        return resources, []

    suggested_arns: list[str] = []
    for act in actions:
        if ":" in act:
            svc = act.split(":")[0].lower()
            tpl = _SERVICE_ARN_PLACEHOLDER.get(svc)
            if tpl:
                suggested_arns.append(tpl.format(account=acct, region=region))
    if not suggested_arns:
        return resources, []
    return list(dict.fromkeys(suggested_arns)), [
        "Replaced broad Resource '*' with scoped placeholder ARN(s). Replace placeholder names with verified production ARNs before approval."
    ]


def generate_least_privilege_recommendation(
    policy_input: dict[str, Any] | str,
    *,
    policy_name: str = "ReviewedPolicy",
    aws_account_id: str | None = None,
    region: str = "us-east-1",
    analysis: PolicyAnalysisReport | None = None,
    call_aws_validator: bool = False,
) -> PolicyRecommendation:
    """Build a human-reviewable least-privilege policy recommendation without mutating AWS."""
    parsed = parse_policy_document(policy_input)
    report = analysis or analyze_iam_policy(parsed.raw_document, policy_name=policy_name, aws_account_id=aws_account_id)

    risky_statements: list[dict[str, Any]] = []
    changes: list[str] = []
    recommended_statements: list[dict[str, Any]] = []

    for stmt in parsed.statements:
        new_stmt = copy.deepcopy(stmt.raw)
        modified = False

        if stmt.effect == "Allow":
            if stmt.actions:
                narrowed_actions, act_notes = _narrow_actions(stmt.actions)
                if narrowed_actions != stmt.actions:
                    new_stmt["Action"] = narrowed_actions
                    changes.extend(act_notes)
                    modified = True

            # Scope resource wildcards when possible
            current_actions = new_stmt.get("Action", stmt.actions)
            if isinstance(current_actions, str):
                current_actions = [current_actions]
            if stmt.resources:
                narrowed_res, res_notes = _narrow_resources(stmt.resources, current_actions, aws_account_id, region)
                if narrowed_res != stmt.resources:
                    new_stmt["Resource"] = narrowed_res
                    changes.extend(res_notes)
                    modified = True

            # Add iam:PassedToService condition when iam:PassRole is present
            if any(a.lower() == "iam:passrole" for a in current_actions):
                cond = dict(new_stmt.get("Condition") or {})
                string_eq = dict(cond.get("StringEquals") or {})
                if "iam:PassedToService" not in string_eq:
                    string_eq["iam:PassedToService"] = "ec2.amazonaws.com"
                    cond["StringEquals"] = string_eq
                    new_stmt["Condition"] = cond
                    changes.append("Added iam:PassedToService condition to iam:PassRole (adjust target service principal as needed).")
                    modified = True

            # Fix ForAllValues missing Null guard
            cond = dict(new_stmt.get("Condition") or {})
            for op_name, op_body in list(cond.items()):
                if op_name.startswith("ForAllValues:") and isinstance(op_body, dict):
                    null_block = dict(cond.get("Null") or {})
                    for key in op_body.keys():
                        if str(null_block.get(key, "")).lower() != "false":
                            null_block[key] = "false"
                            modified = True
                            changes.append(f"Added Null: {{'{key}': 'false'}} guard to prevent ForAllValues vacuous truth.")
                    if null_block:
                        cond["Null"] = null_block
                        new_stmt["Condition"] = cond

            # Trust policy confused-deputy protection
            if parsed.is_trust_policy and stmt.principals:
                has_guard = any(
                    k in ("sts:ExternalId", "aws:SourceAccount", "aws:SourceArn")
                    for op_body in cond.values()
                    if isinstance(op_body, dict)
                    for k in op_body.keys()
                )
                if not has_guard:
                    string_eq = dict(cond.get("StringEquals") or {})
                    if any(p.startswith("Service:") for p in stmt.principals):
                        string_eq["aws:SourceAccount"] = aws_account_id or "123456789012"
                        changes.append("Added aws:SourceAccount condition to service trust policy for confused-deputy protection.")
                    else:
                        string_eq["sts:ExternalId"] = "REPLACE_WITH_UNIQUE_EXTERNAL_ID"
                        changes.append("Added sts:ExternalId condition to cross-account trust policy for confused-deputy protection.")
                    cond["StringEquals"] = string_eq
                    new_stmt["Condition"] = cond
                    modified = True

        elif stmt.effect == "Deny":
            # Fix case-sensitive aws:TagKeys Deny
            cond = dict(new_stmt.get("Condition") or {})
            for op_name in ("ForAnyValue:StringEquals", "StringEquals"):
                if op_name in cond and isinstance(cond[op_name], dict) and "aws:TagKeys" in cond[op_name]:
                    new_op = "ForAnyValue:StringEqualsIgnoreCase"
                    cond.setdefault(new_op, {})["aws:TagKeys"] = cond[op_name].pop("aws:TagKeys")
                    if not cond[op_name]:
                        cond.pop(op_name)
                    new_stmt["Condition"] = cond
                    modified = True
                    changes.append("Changed aws:TagKeys Deny operator to ForAnyValue:StringEqualsIgnoreCase to prevent case-bypass.")

        if modified:
            risky_statements.append(stmt.raw)
        recommended_statements.append(new_stmt)

    recommended_doc = {
        "Version": parsed.version,
        "Statement": recommended_statements,
    }

    if not changes:
        changes.append("No automatic narrowing rules triggered. Perform manual least-privilege review using CloudTrail access history.")

    # Compute estimated risk reduction via re-scoring the proposed document
    re_analysis = analyze_iam_policy(recommended_doc, policy_name=policy_name, aws_account_id=aws_account_id)
    reduction = max(0, report.overall_risk_score - re_analysis.overall_risk_score)

    # Validation status (explicitly honest when AWS Access Analyzer isn't called)
    if call_aws_validator:
        validation_results = validate_policy_with_access_analyzer(
            json.dumps(recommended_doc),
            policy_type="RESOURCE_POLICY" if parsed.is_trust_policy else "IDENTITY_POLICY",
        )
    else:
        validation_results = {
            "validated_by_aws_access_analyzer": False,
            "local_syntax_valid": True,
            "findings": [],
            "notice": "Policy was NOT validated with AWS IAM Access Analyzer — manual review required before attachment.",
        }
    validation_results["post_recommendation_risk_score"] = re_analysis.overall_risk_score
    validation_results["post_recommendation_severity"] = re_analysis.highest_severity

    boundary_suggestion = (
        "Attach an IAM Permissions Boundary restricting maximum effective permissions to approved services, "
        "blocking iam:CreatePolicyVersion, iam:AttachRolePolicy, iam:PutRolePolicy, and iam:DeletePermissionsBoundary."
    )

    return PolicyRecommendation(
        policy_name=policy_name,
        original_policy=parsed.raw_document,
        risky_statements=risky_statements,
        recommended_policy=recommended_doc,
        permission_boundary_suggestion=boundary_suggestion,
        changes_explanation=changes,
        validation_results=validation_results,
        risk_reduction_estimate=reduction,
        review_status="PENDING_REVIEW",
    )
