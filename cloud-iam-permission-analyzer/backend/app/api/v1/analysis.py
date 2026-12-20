"""IAM policy analyzer, risk findings, and least-privilege recommendation APIs."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.ai_security.owasp_asi import inspect_untrusted_content
from app.analyzer.engine import analyze_iam_policy
from app.api.deps import AuthContext, get_current_auth, require_roles
from app.audit.service import record_audit_event
from app.core.database import get_db
from app.core.exceptions import NotFoundError
from app.core.security import utcnow
from app.models.aws import AWSAccount, IAMPolicy
from app.models.security import AIAgentAction, PolicyFinding, Recommendation, RiskAssessment, RiskRule
from app.recommendations.engine import generate_least_privilege_recommendation
from app.schemas.iam import AnalyzePolicyRequest, FindingReviewRequest, RecommendationReviewRequest

analyzer_router = APIRouter(prefix="/analyzer", tags=["IAM Policy Analyzer"])
findings_router = APIRouter(prefix="/findings", tags=["Policy Findings"])
recommendations_router = APIRouter(prefix="/recommendations", tags=["Recommendations"])


@analyzer_router.get("/rules")
def list_risk_rules(auth: AuthContext = Depends(get_current_auth), db: Session = Depends(get_db)) -> list[dict]:
    rules = db.scalars(select(RiskRule).order_by(RiskRule.base_score.desc())).all()
    return [
        {
            "rule_code": r.rule_code,
            "title": r.title,
            "category": r.category,
            "severity": r.severity,
            "base_score": r.base_score,
            "finding_type": r.finding_type,
            "description": r.description,
            "remediation_guidance": r.remediation_guidance,
            "is_enabled": r.is_enabled,
        }
        for r in rules
    ]


@analyzer_router.post("/analyze")
def analyze_policy(
    payload: AnalyzePolicyRequest,
    auth: AuthContext = Depends(require_roles("ADMIN", "SECURITY_ANALYST")),
    db: Session = Depends(get_db),
) -> dict:
    """Statically analyze an imported or pasted IAM JSON policy with OWASP ASI01/ASI05 checks."""
    raw_text = (
        payload.policy_document
        if isinstance(payload.policy_document, str)
        else json.dumps(payload.policy_document)
    )
    # OWASP ASI01: inspect untrusted policy content for prompt-injection payloads
    asi01_check = inspect_untrusted_content(raw_text)
    if asi01_check["threat_detected"]:
        db.add(
            AIAgentAction(
                tenant_id=auth.tenant_id,
                actor_user_id=auth.user.id,
                tool_name="analyze_iam_policy_static",
                action_status="ALLOWED",
                owasp_category="ASI01",
                reason="Untrusted content flagged for prompt-injection indicators; scored strictly deterministically.",
                input_summary_json={"policy_name": payload.policy_name, "sha256": asi01_check["content_sha256"]},
            )
        )

    account_row = None
    aws_acct_id = None
    region = "us-east-1"
    if payload.account_id:
        account_row = db.scalar(
            select(AWSAccount).where(AWSAccount.id == payload.account_id, AWSAccount.tenant_id == auth.tenant_id)
        )
        if account_row is None:
            raise NotFoundError("AWS account not found.")
        aws_acct_id = account_row.aws_account_id
        region = account_row.region

    report = analyze_iam_policy(
        payload.policy_document,
        policy_name=payload.policy_name.strip(),
        iam_principal=payload.iam_principal.strip(),
        aws_account_id=aws_acct_id,
    )

    rec = None
    if payload.generate_recommendation:
        rec = generate_least_privilege_recommendation(
            payload.policy_document,
            policy_name=payload.policy_name.strip(),
            aws_account_id=aws_acct_id,
            region=region,
            analysis=report,
            call_aws_validator=payload.call_aws_validator,
        )

    policy_id: str | None = None
    recommendation_id: str | None = None
    if payload.persist:
        doc_dict = json.loads(raw_text) if isinstance(payload.policy_document, str) else payload.policy_document
        pol_row = IAMPolicy(
            tenant_id=auth.tenant_id,
            account_id=account_row.id if account_row else None,
            policy_name=payload.policy_name.strip(),
            arn=None,
            policy_type="TRUST" if report.is_trust_policy else "IMPORTED",
            principal_name=payload.iam_principal.strip(),
            principal_type="IMPORTED",
            default_version_id="v1",
            document_json=doc_dict,
            attachment_count=0,
            risk_score=report.overall_risk_score,
            highest_severity=report.highest_severity,
        )
        db.add(pol_row)
        db.flush()
        policy_id = pol_row.id

        for f in report.findings:
            existing = db.scalar(
                select(PolicyFinding).where(
                    PolicyFinding.tenant_id == auth.tenant_id,
                    PolicyFinding.fingerprint == f.fingerprint,
                )
            )
            if existing:
                existing.occurrence_count += 1
                existing.policy_id = pol_row.id
                existing.detected_at = f.detected_at
            else:
                db.add(
                    PolicyFinding(
                        tenant_id=auth.tenant_id,
                        account_id=account_row.id if account_row else None,
                        aws_account_id=aws_acct_id,
                        policy_id=pol_row.id,
                        rule_code=f.rule_code,
                        fingerprint=f.fingerprint,
                        iam_principal=f.iam_principal,
                        policy_name=f.policy_name,
                        risk_category=f.risk_category,
                        finding_type=f.finding_type,
                        severity=f.severity,
                        risk_score=f.risk_score,
                        status="OPEN",
                        affected_actions_json=f.affected_actions,
                        affected_resources_json=f.affected_resources,
                        explanation=f.explanation,
                        potential_impact=f.potential_impact,
                        recommended_remediation=f.recommended_remediation,
                        evidence_json=f.evidence,
                        detected_at=f.detected_at,
                    )
                )

        db.add(
            RiskAssessment(
                tenant_id=auth.tenant_id,
                account_id=account_row.id if account_row else None,
                policy_id=pol_row.id,
                risk_score=report.overall_risk_score,
                severity=report.highest_severity,
                critical_count=report.severity_counts["CRITICAL"],
                high_count=report.severity_counts["HIGH"],
                medium_count=report.severity_counts["MEDIUM"],
                low_count=report.severity_counts["LOW"],
                info_count=report.severity_counts["INFORMATIONAL"],
                evaluation_notes=report.evaluation_disclaimer,
            )
        )

        if rec is not None:
            rec_row = Recommendation(
                tenant_id=auth.tenant_id,
                account_id=account_row.id if account_row else None,
                policy_id=pol_row.id,
                policy_name=rec.policy_name,
                original_policy_json=rec.original_policy,
                risky_statements_json=rec.risky_statements,
                recommended_policy_json=rec.recommended_policy,
                permission_boundary_suggestion=rec.permission_boundary_suggestion,
                changes_explanation_json=rec.changes_explanation,
                validation_results_json=rec.validation_results,
                risk_reduction_estimate=rec.risk_reduction_estimate,
                review_status="PENDING_REVIEW",
            )
            db.add(rec_row)
            db.flush()
            recommendation_id = rec_row.id

        record_audit_event(
            db,
            tenant_id=auth.tenant_id,
            actor_user_id=auth.user.id,
            actor_email=auth.user.email,
            action="IAM_POLICY_ANALYZED",
            resource_type="iam_policy",
            resource_id=pol_row.id,
            ip_address=auth.ip_address,
            details={
                "policy_name": payload.policy_name,
                "risk_score": report.overall_risk_score,
                "findings_count": len(report.findings),
                "asi01_threat_detected": asi01_check["threat_detected"],
            },
        )
        db.commit()

    return {
        "policy_id": policy_id,
        "recommendation_id": recommendation_id,
        "policy_name": report.policy_name,
        "iam_principal": report.iam_principal,
        "is_trust_policy": report.is_trust_policy,
        "has_explicit_deny": report.has_explicit_deny,
        "overall_risk_score": report.overall_risk_score,
        "highest_severity": report.highest_severity,
        "severity_counts": report.severity_counts,
        "statement_count": report.statement_count,
        "evaluation_disclaimer": report.evaluation_disclaimer,
        "ai_input_security": asi01_check,
        "findings": [
            {
                "rule_code": f.rule_code,
                "fingerprint": f.fingerprint,
                "iam_principal": f.iam_principal,
                "policy_name": f.policy_name,
                "risk_category": f.risk_category,
                "finding_type": f.finding_type,
                "severity": f.severity,
                "risk_score": f.risk_score,
                "affected_actions": f.affected_actions,
                "affected_resources": f.affected_resources,
                "explanation": f.explanation,
                "potential_impact": f.potential_impact,
                "recommended_remediation": f.recommended_remediation,
                "evidence": f.evidence,
                "detected_at": f.detected_at.isoformat(),
            }
            for f in report.findings
        ],
        "recommendation": (
            {
                "id": recommendation_id,
                "policy_name": rec.policy_name,
                "original_policy": rec.original_policy,
                "risky_statements": rec.risky_statements,
                "recommended_policy": rec.recommended_policy,
                "permission_boundary_suggestion": rec.permission_boundary_suggestion,
                "changes_explanation": rec.changes_explanation,
                "validation_results": rec.validation_results,
                "risk_reduction_estimate": rec.risk_reduction_estimate,
                "review_status": rec.review_status,
            }
            if rec
            else None
        ),
    }


# ----------------- FINDINGS -----------------
@findings_router.get("/summary")
def findings_summary(auth: AuthContext = Depends(get_current_auth), db: Session = Depends(get_db)) -> dict:
    rows = db.scalars(select(PolicyFinding).where(PolicyFinding.tenant_id == auth.tenant_id)).all()
    by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFORMATIONAL": 0}
    by_status = {"OPEN": 0, "IN_REVIEW": 0, "RESOLVED": 0, "FALSE_POSITIVE": 0, "SUPPRESSED": 0}
    for r in rows:
        by_sev[r.severity] = by_sev.get(r.severity, 0) + 1
        by_status[r.status] = by_status.get(r.status, 0) + 1
    avg_score = round(sum(r.risk_score for r in rows) / len(rows), 1) if rows else 0.0
    return {
        "total": len(rows),
        "average_risk_score": avg_score,
        "by_severity": by_sev,
        "by_status": by_status,
    }


@findings_router.get("")
def list_findings(
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    account_id: str | None = Query(default=None),
    search: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> dict:
    stmt = select(PolicyFinding).where(PolicyFinding.tenant_id == auth.tenant_id)
    if severity:
        stmt = stmt.where(PolicyFinding.severity == severity.upper())
    if status:
        stmt = stmt.where(PolicyFinding.status == status.upper())
    if account_id:
        stmt = stmt.where(PolicyFinding.account_id == account_id)
    if search:
        p = f"%{search.strip()}%"
        stmt = stmt.where(PolicyFinding.policy_name.ilike(p) | PolicyFinding.iam_principal.ilike(p) | PolicyFinding.rule_code.ilike(p))

    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(PolicyFinding.risk_score.desc(), PolicyFinding.detected_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    items = [
        {
            "id": f.id,
            "aws_account_id": f.aws_account_id,
            "iam_principal": f.iam_principal,
            "policy_name": f.policy_name,
            "policy_id": f.policy_id,
            "rule_code": f.rule_code,
            "risk_category": f.risk_category,
            "finding_type": f.finding_type,
            "severity": f.severity,
            "risk_score": f.risk_score,
            "status": f.status,
            "affected_actions": f.affected_actions_json,
            "affected_resources": f.affected_resources_json,
            "explanation": f.explanation,
            "potential_impact": f.potential_impact,
            "recommended_remediation": f.recommended_remediation,
            "evidence": f.evidence_json,
            "occurrence_count": f.occurrence_count,
            "review_notes": f.review_notes,
            "detected_at": f.detected_at.isoformat(),
        }
        for f in rows
    ]
    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": max(1, (total + page_size - 1) // page_size),
    }


@findings_router.put("/{finding_id}/review")
def review_finding(
    finding_id: str,
    payload: FindingReviewRequest,
    auth: AuthContext = Depends(require_roles("ADMIN", "SECURITY_ANALYST")),
    db: Session = Depends(get_db),
) -> dict:
    finding = db.scalar(
        select(PolicyFinding).where(PolicyFinding.id == finding_id, PolicyFinding.tenant_id == auth.tenant_id)
    )
    if finding is None:
        raise NotFoundError("Finding not found.")
    finding.status = payload.status
    finding.review_notes = payload.review_notes
    finding.reviewed_by_id = auth.user.id
    finding.reviewed_at = utcnow()
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="FINDING_REVIEWED",
        resource_type="policy_finding",
        resource_id=finding.id,
        ip_address=auth.ip_address,
        details={"new_status": finding.status, "rule_code": finding.rule_code},
    )
    db.commit()
    return {"id": finding.id, "status": finding.status, "review_notes": finding.review_notes}


# ----------------- RECOMMENDATIONS -----------------
@recommendations_router.get("")
def list_recommendations(
    review_status: str | None = Query(default=None),
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> list[dict]:
    stmt = select(Recommendation).where(Recommendation.tenant_id == auth.tenant_id)
    if review_status:
        stmt = stmt.where(Recommendation.review_status == review_status.upper())
    rows = db.scalars(stmt.order_by(Recommendation.created_at.desc()).limit(100)).all()
    return [
        {
            "id": r.id,
            "policy_id": r.policy_id,
            "policy_name": r.policy_name,
            "original_policy": r.original_policy_json,
            "risky_statements": r.risky_statements_json,
            "recommended_policy": r.recommended_policy_json,
            "permission_boundary_suggestion": r.permission_boundary_suggestion,
            "changes_explanation": r.changes_explanation_json,
            "validation_results": r.validation_results_json,
            "risk_reduction_estimate": r.risk_reduction_estimate,
            "review_status": r.review_status,
            "review_comment": r.review_comment,
            "reviewed_at": r.reviewed_at.isoformat() if r.reviewed_at else None,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@recommendations_router.put("/{recommendation_id}/review")
def review_recommendation(
    recommendation_id: str,
    payload: RecommendationReviewRequest,
    auth: AuthContext = Depends(require_roles("ADMIN", "SECURITY_ANALYST")),
    db: Session = Depends(get_db),
) -> dict:
    rec = db.scalar(
        select(Recommendation).where(Recommendation.id == recommendation_id, Recommendation.tenant_id == auth.tenant_id)
    )
    if rec is None:
        raise NotFoundError("Recommendation not found.")
    rec.review_status = payload.review_status
    rec.review_comment = payload.review_comment
    rec.reviewed_by_id = auth.user.id
    rec.reviewed_at = utcnow()
    record_audit_event(
        db,
        tenant_id=auth.tenant_id,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        action="RECOMMENDATION_REVIEWED",
        resource_type="recommendation",
        resource_id=rec.id,
        ip_address=auth.ip_address,
        details={"policy_name": rec.policy_name, "review_status": rec.review_status},
    )
    db.commit()
    return {"id": rec.id, "review_status": rec.review_status, "review_comment": rec.review_comment}
