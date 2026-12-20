"""Unit tests for IAM policy parser, wildcard detection, privilege escalation, and recommendations."""

from __future__ import annotations

import pytest

from app.analyzer.engine import analyze_iam_policy
from app.analyzer.parser import parse_policy_document
from app.core.exceptions import ValidationAppError
from app.recommendations.engine import generate_least_privilege_recommendation


def test_detect_full_admin_wildcard():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Sid": "All", "Effect": "Allow", "Action": "*", "Resource": "*"}],
    }
    report = analyze_iam_policy(policy, policy_name="AdminAll", iam_principal="arn:aws:iam::123456789012:role/Admin")
    codes = {f.rule_code for f in report.findings}
    assert "IAM_WILDCARD_ADMIN" in codes
    assert report.highest_severity == "CRITICAL"
    assert report.overall_risk_score >= 90


def test_detect_service_wildcard_and_privesc_actions():
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["iam:*", "iam:CreatePolicyVersion", "iam:AttachRolePolicy", "iam:CreateAccessKey"],
                "Resource": "*",
            }
        ],
    }
    report = analyze_iam_policy(policy, policy_name="RiskyIAM")
    codes = {f.rule_code for f in report.findings}
    assert "IAM_SERVICE_WILDCARD" in codes
    assert "IAM_PRIVESC_POLICY_MUTATION" in codes
    assert "IAM_DANGEROUS_ACTION" in codes
    assert any(f.finding_type == "PRIVILEGE_ESCALATION_INDICATOR" for f in report.findings)


def test_detect_passrole_compute_combination():
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"},
            {"Effect": "Allow", "Action": "lambda:CreateFunction", "Resource": "*"},
        ],
    }
    report = analyze_iam_policy(policy, policy_name="LambdaEsc")
    codes = {f.rule_code for f in report.findings}
    assert "IAM_PASSROLE_COMPUTE_ESCALATION" in codes


def test_detect_trust_policy_missing_external_id_and_wildcard():
    trust_wildcard = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}],
    }
    r1 = analyze_iam_policy(trust_wildcard, policy_name="OpenTrust")
    assert r1.is_trust_policy is True
    assert "IAM_TRUST_WILDCARD_PRINCIPAL" in {f.rule_code for f in r1.findings}

    trust_no_ext = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999999999999:root"}, "Action": "sts:AssumeRole"}],
    }
    r2 = analyze_iam_policy(trust_no_ext, policy_name="CrossAcctTrust", aws_account_id="123456789012")
    assert "IAM_TRUST_MISSING_EXTERNAL_ID" in {f.rule_code for f in r2.findings}


def test_detect_forallvalues_without_null_and_case_sensitive_deny():
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "ec2:RunInstances",
                "Resource": "*",
                "Condition": {"ForAllValues:StringEquals": {"aws:TagKeys": ["Env"]}},
            },
            {
                "Effect": "Deny",
                "Action": "ec2:DeleteTags",
                "Resource": "*",
                "Condition": {"ForAnyValue:StringEquals": {"aws:TagKeys": ["Protected"]}},
            },
        ],
    }
    report = analyze_iam_policy(policy, policy_name="ConditionChecks")
    codes = {f.rule_code for f in report.findings}
    assert "IAM_FORALLVALUES_WITHOUT_NULL" in codes
    assert "IAM_DENY_TAGKEYS_CASE_SENSITIVE" in codes
    assert report.has_explicit_deny is True
    assert "IAM_EXPLICIT_DENY_PRESENT" in codes


def test_detect_notaction_and_notresource():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "NotAction": "iam:DeleteUser", "NotResource": "arn:aws:s3:::protected/*"}],
    }
    report = analyze_iam_policy(policy, policy_name="NotPolicy")
    codes = {f.rule_code for f in report.findings}
    assert "IAM_NOTACTION_ALLOW" in codes
    assert "IAM_NOTRESOURCE_ALLOW" in codes


def test_recommendation_engine_narrows_and_adds_guards():
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
            {
                "Effect": "Allow",
                "Action": "ec2:RunInstances",
                "Resource": "*",
                "Condition": {"ForAllValues:StringEquals": {"aws:TagKeys": ["Owner"]}},
            },
            {
                "Effect": "Deny",
                "Action": "ec2:DeleteTags",
                "Resource": "*",
                "Condition": {"ForAnyValue:StringEquals": {"aws:TagKeys": ["Protected"]}},
            },
        ],
    }
    rec = generate_least_privilege_recommendation(policy, policy_name="NarrowMe", aws_account_id="111122223333")
    assert rec.review_status == "PENDING_REVIEW"
    assert rec.risk_reduction_estimate > 0
    assert rec.recommended_policy["Statement"][0]["Action"] == ["s3:GetObject", "s3:ListBucket"]
    assert rec.recommended_policy["Statement"][1]["Condition"]["Null"]["aws:TagKeys"] == "false"
    assert "ForAnyValue:StringEqualsIgnoreCase" in rec.recommended_policy["Statement"][2]["Condition"]
    assert rec.validation_results["validated_by_aws_access_analyzer"] is False


def test_parser_rejects_malformed_or_deeply_nested_policy():
    with pytest.raises(ValidationAppError):
        parse_policy_document("{bad json")
    nested = {"Version": "2012-10-17", "Statement": []}
    cur = nested
    for _ in range(18):
        cur["child"] = {}
        cur = cur["child"]
    with pytest.raises(ValidationAppError):
        parse_policy_document(nested)
