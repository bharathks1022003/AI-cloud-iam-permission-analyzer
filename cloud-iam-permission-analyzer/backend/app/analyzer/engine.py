"""Deterministic, explainable AWS IAM policy analyzer and risk scoring engine."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.analyzer.parser import NormalizedStatement, ParsedPolicy, parse_policy_document
from app.analyzer.rules import (
    COMPUTE_PASSROLE_PAIR_ACTIONS,
    DIRECT_IAM_PRIVESC_ACTIONS,
    RULE_MAP,
    SENSITIVE_NON_IAM_ACTIONS,
)


EVALUATION_DISCLAIMER = (
    "Static analysis identifies risk indicators and privilege-escalation indicator combinations from policy documents. "
    "It does not simulate full AWS runtime evaluation (SCPs, permissions boundaries, VPC endpoint policies, session policies, "
    "and resource-based policies across accounts)."
)


@dataclass
class DetectedFinding:
    rule_code: str
    fingerprint: str
    iam_principal: str
    policy_name: str
    risk_category: str
    finding_type: str
    severity: str
    risk_score: int
    affected_actions: list[str]
    affected_resources: list[str]
    explanation: str
    potential_impact: str
    recommended_remediation: str
    evidence: dict[str, Any]
    detected_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class PolicyAnalysisReport:
    policy_name: str
    iam_principal: str
    aws_account_id: str | None
    is_trust_policy: bool
    has_explicit_deny: bool
    overall_risk_score: int
    highest_severity: str
    findings: list[DetectedFinding]
    severity_counts: dict[str, int]
    statement_count: int
    evaluation_disclaimer: str = EVALUATION_DISCLAIMER


_SEVERITY_ORDER = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFORMATIONAL": 1,
}


def _severity_from_score(score: int) -> str:
    if score >= 85:
        return "CRITICAL"
    if score >= 65:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    if score >= 20:
        return "LOW"
    return "INFORMATIONAL"


def _make_fingerprint(
    aws_account_id: str | None,
    iam_principal: str,
    policy_name: str,
    rule_code: str,
    statement_index: int,
    key_token: str,
) -> str:
    raw = f"{aws_account_id or 'imported'}|{iam_principal}|{policy_name}|{rule_code}|{statement_index}|{key_token}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _has_null_guard(conditions: dict[str, Any], target_key: str) -> bool:
    null_block = conditions.get("Null")
    if not isinstance(null_block, dict):
        return False
    val = null_block.get(target_key)
    return str(val).lower() == "false"


def _condition_has_any_key(conditions: dict[str, Any], candidates: set[str]) -> bool:
    lowered = {c.lower() for c in candidates}
    for op_body in conditions.values():
        if isinstance(op_body, dict):
            for key in op_body.keys():
                if str(key).lower() in lowered:
                    return True
    return False


def _is_high_risk_service_wildcard(action: str) -> bool:
    low = action.lower()
    return low.endswith(":*") and low != "s3:get*"


def _analyze_allow_statement(
    stmt: NormalizedStatement,
    *,
    aws_account_id: str | None,
    iam_principal: str,
    policy_name: str,
) -> tuple[list[DetectedFinding], set[str]]:
    findings: list[DetectedFinding] = []
    seen_actions: set[str] = set()
    actions_lower = [a.lower() for a in stmt.actions]
    seen_actions.update(actions_lower)
    has_wildcard_resource = any(r.strip() == "*" for r in stmt.resources)
    has_wildcard_action = any(a.strip() in ("*", "*:*") for a in stmt.actions)
    has_conditions = bool(stmt.conditions)

    def add_finding(
        rule_code: str,
        *,
        actions: list[str],
        resources: list[str],
        explanation: str,
        impact: str,
        remediation: str | None = None,
        severity_override: str | None = None,
        score_override: int | None = None,
        key_token: str = "",
    ) -> None:
        rule = RULE_MAP[rule_code]
        score = score_override if score_override is not None else rule.base_score
        sev = severity_override or rule.severity
        fp = _make_fingerprint(aws_account_id, iam_principal, policy_name, rule_code, stmt.index, key_token or ",".join(sorted(actions))[:64])
        findings.append(
            DetectedFinding(
                rule_code=rule_code,
                fingerprint=fp,
                iam_principal=iam_principal,
                policy_name=policy_name,
                risk_category=rule.category,
                finding_type=rule.finding_type,
                severity=sev,
                risk_score=max(0, min(100, score)),
                affected_actions=actions[:50],
                affected_resources=resources[:50],
                explanation=explanation,
                potential_impact=impact,
                recommended_remediation=remediation or rule.remediation_guidance,
                evidence={"statement_index": stmt.index, "sid": stmt.sid, "effect": stmt.effect, "has_conditions": has_conditions},
            )
        )

    # Full admin wildcard
    if has_wildcard_action and has_wildcard_resource:
        add_finding(
            "IAM_WILDCARD_ADMIN",
            actions=stmt.actions,
            resources=stmt.resources,
            explanation=f"Statement {stmt.sid or stmt.index} grants Action '*' on Resource '*', which is equivalent to full AWS AdministratorAccess unless blocked by a boundary or explicit Deny.",
            impact="Full compromise of all AWS resources, IAM identities, billing, and data inside the account.",
            key_token="*:*",
        )
    elif has_wildcard_action:
        add_finding(
            "IAM_WILDCARD_ACTION",
            actions=stmt.actions,
            resources=stmt.resources,
            explanation=f"Statement {stmt.sid or stmt.index} grants Action '*' on scoped resources.",
            impact="Allows destructive and administrative operations on matched resources, including policy or permission changes where supported.",
            key_token="*",
        )

    # Service-level wildcards
    svc_wildcards = [a for a in stmt.actions if _is_high_risk_service_wildcard(a)]
    if svc_wildcards:
        high_priv_svcs = {"iam:*", "sts:*", "organizations:*", "kms:*", "s3:*", "ec2:*", "lambda:*"}
        contains_critical_svc = any(a.lower() in high_priv_svcs for a in svc_wildcards)
        score = 86 if (contains_critical_svc and has_wildcard_resource) else (76 if contains_critical_svc else 66)
        sev = _severity_from_score(score)
        add_finding(
            "IAM_SERVICE_WILDCARD",
            actions=svc_wildcards,
            resources=stmt.resources,
            explanation=f"Statement {stmt.sid or stmt.index} grants service-level wildcard action(s): {', '.join(svc_wildcards)}.",
            impact="Grants future and current mutating/destructive API calls for the listed AWS services.",
            severity_override=sev,
            score_override=score,
            key_token=",".join(sorted(svc_wildcards)),
        )

    # NotAction / NotResource in Allow
    if stmt.not_actions:
        add_finding(
            "IAM_NOTACTION_ALLOW",
            actions=[f"NotAction:{a}" for a in stmt.not_actions],
            resources=stmt.resources,
            explanation=f"Statement {stmt.sid or stmt.index} uses NotAction with Effect 'Allow', granting every AWS API except the excluded list.",
            impact="Implicitly expands privileges whenever AWS introduces new actions or services.",
            key_token="not_action",
        )
    if stmt.not_resources:
        add_finding(
            "IAM_NOTRESOURCE_ALLOW",
            actions=stmt.actions,
            resources=[f"NotResource:{r}" for r in stmt.not_resources],
            explanation=f"Statement {stmt.sid or stmt.index} uses NotResource with Effect 'Allow'.",
            impact="Grants access to unintended resources outside the excluded list.",
            key_token="not_resource",
        )

    # Direct IAM policy mutation privilege escalation indicators
    privesc_hits = [a for a in stmt.actions if a.lower() in DIRECT_IAM_PRIVESC_ACTIONS]
    if privesc_hits:
        details = "; ".join(f"{a}: {DIRECT_IAM_PRIVESC_ACTIONS[a.lower()]}" for a in privesc_hits[:4])
        score = 92 if has_wildcard_resource else 84
        add_finding(
            "IAM_PRIVESC_POLICY_MUTATION",
            actions=privesc_hits,
            resources=stmt.resources,
            explanation=f"Direct IAM policy manipulation indicator(s) detected: {details}",
            impact="An attacker holding these permissions may elevate privileges to account administrator (subject to permissions boundaries and SCPs).",
            score_override=score,
            severity_override=_severity_from_score(score),
            key_token="privesc_policy",
        )

    # Other dangerous non-wildcard actions
    for action in stmt.actions:
        low = action.lower()
        if low in SENSITIVE_NON_IAM_ACTIONS:
            sev, score, desc = SENSITIVE_NON_IAM_ACTIONS[low]
            if low == "iam:passrole" and has_wildcard_resource and not _condition_has_any_key(stmt.conditions, {"iam:PassedToService"}):
                score = 86
                sev = "CRITICAL"
                desc = "iam:PassRole with Resource '*' and no iam:PassedToService condition allows passing privileged roles to compute services."
            elif low == "iam:passrole" and _condition_has_any_key(stmt.conditions, {"iam:PassedToService"}) and not has_wildcard_resource:
                score = 35
                sev = "LOW"
            add_finding(
                "IAM_DANGEROUS_ACTION",
                actions=[action],
                resources=stmt.resources,
                explanation=desc,
                impact="Potential unauthorized privilege delegation, persistence, data exposure, or key destruction.",
                severity_override=sev,
                score_override=score,
                key_token=low,
            )

    # Broad wildcard resource (avoid duplicate noise if already flagged as full admin)
    if has_wildcard_resource and not has_wildcard_action and stmt.resources:
        read_only_prefixes = ("get", "list", "describe", "head", "batchget")
        all_read_only = bool(actions_lower) and all(
            a.split(":")[-1].startswith(read_only_prefixes) for a in actions_lower if ":" in a
        )
        score = 30 if all_read_only else 56
        sev = "LOW" if all_read_only else "MEDIUM"
        add_finding(
            "IAM_WILDCARD_RESOURCE",
            actions=stmt.actions,
            resources=["*"],
            explanation=f"Statement {stmt.sid or stmt.index} uses Resource '*'. {'Read-only actions may require Resource *.' if all_read_only else 'Mutating actions on Resource * increase blast radius.'}",
            impact="Broadens permission scope to all resources in the account for matched actions.",
            severity_override=sev,
            score_override=score,
            key_token="res_star",
        )

    # ForAllValues without Null guard (AWS IAM vacuous truth pitfall)
    for op_name, op_body in stmt.conditions.items():
        if op_name.startswith("ForAllValues:") and isinstance(op_body, dict):
            for cond_key in op_body.keys():
                if not _has_null_guard(stmt.conditions, cond_key):
                    add_finding(
                        "IAM_FORALLVALUES_WITHOUT_NULL",
                        actions=stmt.actions,
                        resources=stmt.resources,
                        explanation=f"Condition operator '{op_name}' on key '{cond_key}' lacks a paired Null: {{'{cond_key}': 'false'}} guard.",
                        impact="When the context key is missing or empty, ForAllValues evaluates to true (vacuous truth), unintentionally allowing access.",
                        key_token=f"forall_{cond_key}",
                    )

    # Missing conditions on privileged statements
    if (has_wildcard_action or svc_wildcards or privesc_hits) and not has_conditions:
        add_finding(
            "IAM_MISSING_CONDITIONS_PRIVILEGED",
            actions=stmt.actions[:10],
            resources=stmt.resources[:10],
            explanation=f"Privileged Allow statement {stmt.sid or stmt.index} has no Condition block (e.g., MFA, SourceIp, VPC endpoint, or tag restriction).",
            impact="Compromised credentials can exercise these permissions from any network or session context.",
            key_token="no_cond",
        )

    return findings, seen_actions


def _analyze_deny_statement(
    stmt: NormalizedStatement,
    *,
    aws_account_id: str | None,
    iam_principal: str,
    policy_name: str,
) -> list[DetectedFinding]:
    findings: list[DetectedFinding] = []
    for op_name, op_body in stmt.conditions.items():
        if op_name in ("ForAnyValue:StringEquals", "StringEquals") and isinstance(op_body, dict):
            for cond_key in op_body.keys():
                if cond_key.lower() == "aws:tagkeys":
                    rule = RULE_MAP["IAM_DENY_TAGKEYS_CASE_SENSITIVE"]
                    fp = _make_fingerprint(aws_account_id, iam_principal, policy_name, rule.rule_code, stmt.index, "tagkeys_case")
                    findings.append(
                        DetectedFinding(
                            rule_code=rule.rule_code,
                            fingerprint=fp,
                            iam_principal=iam_principal,
                            policy_name=policy_name,
                            risk_category=rule.category,
                            finding_type=rule.finding_type,
                            severity=rule.severity,
                            risk_score=rule.base_score,
                            affected_actions=stmt.actions[:20],
                            affected_resources=stmt.resources[:20],
                            explanation="Deny statement checks aws:TagKeys with case-sensitive StringEquals. aws:TagKeys values are case-sensitive while tag keys in other contexts are not, allowing a re-cased key bypass.",
                            potential_impact="Protected tag guardrails can be bypassed using differently cased tag names.",
                            recommended_remediation=rule.remediation_guidance,
                            evidence={"statement_index": stmt.index, "condition_operator": op_name},
                        )
                    )
    return findings


def _analyze_trust_statement(
    stmt: NormalizedStatement,
    *,
    aws_account_id: str | None,
    iam_principal: str,
    policy_name: str,
) -> list[DetectedFinding]:
    findings: list[DetectedFinding] = []
    if stmt.effect != "Allow":
        return findings

    has_wildcard_principal = any(p == "*" or p.endswith(":*") for p in stmt.principals)
    has_confused_deputy_cond = _condition_has_any_key(
        stmt.conditions, {"sts:ExternalId", "aws:SourceAccount", "aws:SourceArn"}
    )
    if has_wildcard_principal:
        rule = RULE_MAP["IAM_TRUST_WILDCARD_PRINCIPAL"]
        fp = _make_fingerprint(aws_account_id, iam_principal, policy_name, rule.rule_code, stmt.index, "trust_star")
        findings.append(
            DetectedFinding(
                rule_code=rule.rule_code,
                fingerprint=fp,
                iam_principal=iam_principal,
                policy_name=policy_name,
                risk_category=rule.category,
                finding_type=rule.finding_type,
                severity=rule.severity,
                risk_score=rule.base_score,
                affected_actions=stmt.actions,
                affected_resources=stmt.principals,
                explanation=f"Trust policy statement {stmt.sid or stmt.index} allows wildcard principal ({', '.join(stmt.principals)}).",
                potential_impact="Any external AWS account or caller may attempt to assume this role if no restricting conditions exist.",
                recommended_remediation=rule.remediation_guidance,
                evidence={"statement_index": stmt.index, "principals": stmt.principals},
            )
        )
    elif not has_confused_deputy_cond:
        is_cross_account_or_service = any(
            p.startswith("Service:") or (p.startswith("AWS:") and (aws_account_id is None or aws_account_id not in p))
            for p in stmt.principals
        )
        if is_cross_account_or_service:
            rule = RULE_MAP["IAM_TRUST_MISSING_EXTERNAL_ID"]
            fp = _make_fingerprint(aws_account_id, iam_principal, policy_name, rule.rule_code, stmt.index, "trust_no_cond")
            findings.append(
                DetectedFinding(
                    rule_code=rule.rule_code,
                    fingerprint=fp,
                    iam_principal=iam_principal,
                    policy_name=policy_name,
                    risk_category=rule.category,
                    finding_type=rule.finding_type,
                    severity=rule.severity,
                    risk_score=rule.base_score,
                    affected_actions=stmt.actions,
                    affected_resources=stmt.principals,
                    explanation=f"Trust policy statement {stmt.sid or stmt.index} grants assumption to {', '.join(stmt.principals)} without sts:ExternalId, aws:SourceAccount, or aws:SourceArn.",
                    potential_impact="Vulnerable to confused-deputy attacks where an unintended caller tricks the trusted principal into assuming this role.",
                    recommended_remediation=rule.remediation_guidance,
                    evidence={"statement_index": stmt.index, "principals": stmt.principals},
                )
            )
    return findings


def analyze_iam_policy(
    policy_input: dict[str, Any] | str,
    *,
    policy_name: str = "ImportedPolicy",
    iam_principal: str = "unattached",
    aws_account_id: str | None = None,
) -> PolicyAnalysisReport:
    """Analyze an IAM policy document deterministically and return scored findings."""
    parsed: ParsedPolicy = parse_policy_document(policy_input)
    all_findings: list[DetectedFinding] = []
    combined_allow_actions: set[str] = set()
    passrole_resources: list[str] = []

    for stmt in parsed.statements:
        if parsed.is_trust_policy and stmt.principals:
            all_findings.extend(
                _analyze_trust_statement(
                    stmt, aws_account_id=aws_account_id, iam_principal=iam_principal, policy_name=policy_name
                )
            )
        if stmt.effect == "Allow":
            stmt_findings, stmt_actions = _analyze_allow_statement(
                stmt, aws_account_id=aws_account_id, iam_principal=iam_principal, policy_name=policy_name
            )
            all_findings.extend(stmt_findings)
            combined_allow_actions.update(stmt_actions)
            if "iam:passrole" in stmt_actions:
                passrole_resources.extend(stmt.resources)
        elif stmt.effect == "Deny":
            all_findings.extend(
                _analyze_deny_statement(
                    stmt, aws_account_id=aws_account_id, iam_principal=iam_principal, policy_name=policy_name
                )
            )

    # Cross-statement privilege escalation combination: iam:PassRole + compute action
    compute_hits = sorted(a for a in combined_allow_actions if a in COMPUTE_PASSROLE_PAIR_ACTIONS or a in ("ec2:*", "lambda:*", "ecs:*"))
    if ("iam:passrole" in combined_allow_actions or "iam:*" in combined_allow_actions) and compute_hits:
        rule = RULE_MAP["IAM_PASSROLE_COMPUTE_ESCALATION"]
        fp = _make_fingerprint(aws_account_id, iam_principal, policy_name, rule.rule_code, -1, ",".join(compute_hits))
        all_findings.append(
            DetectedFinding(
                rule_code=rule.rule_code,
                fingerprint=fp,
                iam_principal=iam_principal,
                policy_name=policy_name,
                risk_category=rule.category,
                finding_type=rule.finding_type,
                severity=rule.severity,
                risk_score=rule.base_score,
                affected_actions=["iam:PassRole", *compute_hits],
                affected_resources=list(dict.fromkeys(passrole_resources)) or ["*"],
                explanation=f"Policy combines iam:PassRole with compute provisioning action(s) ({', '.join(compute_hits)}).",
                potential_impact="Static privilege-escalation indicator: principal may launch or modify compute workloads with a more privileged passable role.",
                recommended_remediation=rule.remediation_guidance,
                evidence={"combined_actions": ["iam:PassRole", *compute_hits], "note": "Requires verification of passable target role permissions and boundaries."},
            )
        )

    # Informational note if explicit Deny exists
    if parsed.has_explicit_deny:
        rule = RULE_MAP["IAM_EXPLICIT_DENY_PRESENT"]
        fp = _make_fingerprint(aws_account_id, iam_principal, policy_name, rule.rule_code, -1, "deny")
        all_findings.append(
            DetectedFinding(
                rule_code=rule.rule_code,
                fingerprint=fp,
                iam_principal=iam_principal,
                policy_name=policy_name,
                risk_category=rule.category,
                finding_type=rule.finding_type,
                severity=rule.severity,
                risk_score=rule.base_score,
                affected_actions=[],
                affected_resources=[],
                explanation=rule.description,
                potential_impact="Reduces effective permissions where Deny matches the request context.",
                recommended_remediation=rule.remediation_guidance,
                evidence={"has_explicit_deny": True},
            )
        )

    # Deduplicate by fingerprint keeping highest score
    deduped_map: dict[str, DetectedFinding] = {}
    for finding in all_findings:
        existing = deduped_map.get(finding.fingerprint)
        if existing is None or finding.risk_score > existing.risk_score:
            deduped_map[finding.fingerprint] = finding
    deduped = sorted(
        deduped_map.values(),
        key=lambda f: (_SEVERITY_ORDER.get(f.severity, 0), f.risk_score),
        reverse=True,
    )

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFORMATIONAL": 0}
    max_score = 0
    for f in deduped:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        if f.severity != "INFORMATIONAL" and f.risk_score > max_score:
            max_score = f.risk_score

    # Weighted aggregation bonus for multiple high/critical findings, capped at 100
    extra_risk = min(10, max(0, (counts["CRITICAL"] * 3 + counts["HIGH"] * 2) - 3))
    overall_score = min(100, max_score + extra_risk) if max_score > 0 else (5 if counts["INFORMATIONAL"] else 0)
    highest_sev = _severity_from_score(overall_score) if overall_score > 0 else "INFORMATIONAL"

    return PolicyAnalysisReport(
        policy_name=policy_name,
        iam_principal=iam_principal,
        aws_account_id=aws_account_id,
        is_trust_policy=parsed.is_trust_policy,
        has_explicit_deny=parsed.has_explicit_deny,
        overall_risk_score=overall_score,
        highest_severity=highest_sev,
        findings=deduped,
        severity_counts=counts,
        statement_count=len(parsed.statements),
    )
