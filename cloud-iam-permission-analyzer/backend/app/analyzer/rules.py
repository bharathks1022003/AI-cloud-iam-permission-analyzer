"""Deterministic IAM risk rule catalog grounded in AWS IAM security guidance."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RiskRuleDefinition:
    rule_code: str
    title: str
    category: str
    severity: str
    base_score: int
    finding_type: str  # STATIC_RISK_INDICATOR | PRIVILEGE_ESCALATION_INDICATOR | CONFIGURATION_RISK
    description: str
    remediation_guidance: str


DIRECT_IAM_PRIVESC_ACTIONS: dict[str, str] = {
    "iam:createpolicyversion": "Can create a new default policy version granting AdministratorAccess.",
    "iam:setdefaultpolicyversion": "Can switch a managed policy to an older overly permissive version.",
    "iam:attachrolepolicy": "Can attach AdministratorAccess or arbitrary managed policies to a role.",
    "iam:attachuserpolicy": "Can attach AdministratorAccess or arbitrary managed policies to a user.",
    "iam:attachgrouppolicy": "Can attach AdministratorAccess or arbitrary managed policies to a group.",
    "iam:putrolepolicy": "Can embed an inline policy with unrestricted privileges on a role.",
    "iam:putuserpolicy": "Can embed an inline policy with unrestricted privileges on a user.",
    "iam:putgrouppolicy": "Can embed an inline policy with unrestricted privileges on a group.",
    "iam:createpolicy": "Can author new IAM policies with arbitrary permissions.",
}

COMPUTE_PASSROLE_PAIR_ACTIONS: set[str] = {
    "ec2:runinstances",
    "lambda:createfunction",
    "lambda:updatefunctionconfiguration",
    "ecs:registertaskdefinition",
    "ecs:runtask",
    "glue:createjob",
    "sagemaker:createnotebookinstance",
    "cloudformation:createstack",
    "datapipeline:createpipeline",
}

SENSITIVE_NON_IAM_ACTIONS: dict[str, tuple[str, int, str]] = {
    "iam:createaccesskey": ("HIGH", 78, "Can generate permanent IAM access keys for target users, risking persistence and credential theft."),
    "iam:updateassumerolepolicy": ("CRITICAL", 90, "Can rewrite role trust policies to grant cross-account or unauthorized role assumption."),
    "iam:passrole": ("HIGH", 76, "Can delegate IAM roles to AWS services; risky when unconstrained by Resource ARN or iam:PassedToService."),
    "sts:assumerole": ("MEDIUM", 55, "Allows assuming other IAM roles; ensure Resource ARNs are strictly scoped."),
    "ec2:modifyinstanceattribute": ("MEDIUM", 58, "Can alter EC2 instance attributes including userData or IAM role associations."),
    "s3:putbucketpolicy": ("HIGH", 74, "Can overwrite S3 bucket resource policies, potentially exposing data publicly or removing encryption denials."),
    "kms:schedulekeydeletion": ("HIGH", 72, "Can permanently schedule deletion of KMS encryption keys, causing catastrophic data loss."),
    "kms:putkeypolicy": ("HIGH", 75, "Can modify KMS key policies to gain decryption access or lock out administrators."),
    "organizations:leaveorganization": ("HIGH", 76, "Can detach an AWS account from organization-level Service Control Policies (SCPs)."),
}

RULE_CATALOG: list[RiskRuleDefinition] = [
    RiskRuleDefinition(
        rule_code="IAM_WILDCARD_ADMIN",
        title="Full Administrative Wildcard (* on *)",
        category="EXCESSIVE_PERMISSIONS",
        severity="CRITICAL",
        base_score=98,
        finding_type="STATIC_RISK_INDICATOR",
        description="Statement allows Action '*' on Resource '*', granting unrestricted administrative access across all AWS services.",
        remediation_guidance="Replace '*' actions and resources with strictly scoped service actions and explicit resource ARNs.",
    ),
    RiskRuleDefinition(
        rule_code="IAM_WILDCARD_ACTION",
        title="Unrestricted Wildcard Action (*)",
        category="WILDCARD_PERMISSIONS",
        severity="CRITICAL",
        base_score=92,
        finding_type="STATIC_RISK_INDICATOR",
        description="Statement permits all actions ('*') on the specified resources.",
        remediation_guidance="Enumerate only the exact API actions required by the workload.",
    ),
    RiskRuleDefinition(
        rule_code="IAM_SERVICE_WILDCARD",
        title="Service-Level Wildcard Action",
        category="WILDCARD_PERMISSIONS",
        severity="HIGH",
        base_score=74,
        finding_type="STATIC_RISK_INDICATOR",
        description="Statement grants all actions within one or more AWS services (e.g., iam:*, s3:*, sts:*).",
        remediation_guidance="Restrict service wildcards to read-only or workload-specific API actions.",
    ),
    RiskRuleDefinition(
        rule_code="IAM_WILDCARD_RESOURCE",
        title="Broad Wildcard Resource (*)",
        category="WILDCARD_PERMISSIONS",
        severity="MEDIUM",
        base_score=52,
        finding_type="STATIC_RISK_INDICATOR",
        description="Statement grants permissions against Resource '*'. Some list/describe APIs require '*', but mutating APIs should be scoped.",
        remediation_guidance="Scope Resource to specific ARNs using account ID, region, and resource name/prefix.",
    ),
    RiskRuleDefinition(
        rule_code="IAM_PRIVESC_POLICY_MUTATION",
        title="Direct IAM Policy Manipulation Action",
        category="PRIVILEGE_ESCALATION",
        severity="CRITICAL",
        base_score=90,
        finding_type="PRIVILEGE_ESCALATION_INDICATOR",
        description="Statement allows IAM policy creation, attachment, inline editing, or version switching that can lead to privilege escalation.",
        remediation_guidance="Remove IAM mutation actions from workload roles or enforce a strict Permissions Boundary and SCP.",
    ),
    RiskRuleDefinition(
        rule_code="IAM_PASSROLE_COMPUTE_ESCALATION",
        title="iam:PassRole Combined With Compute Service Action",
        category="PRIVILEGE_ESCALATION",
        severity="CRITICAL",
        base_score=94,
        finding_type="PRIVILEGE_ESCALATION_INDICATOR",
        description="Policy combines iam:PassRole with compute creation/update actions, indicating a potential privilege escalation path if passable roles are unrestricted.",
        remediation_guidance="Restrict iam:PassRole Resource to explicit role ARNs and add Condition iam:PassedToService.",
    ),
    RiskRuleDefinition(
        rule_code="IAM_DANGEROUS_ACTION",
        title="High-Risk IAM/Cloud Action",
        category="DANGEROUS_PERMISSIONS",
        severity="HIGH",
        base_score=74,
        finding_type="STATIC_RISK_INDICATOR",
        description="Statement grants a sensitive action capable of credential creation, trust alteration, data exposure, or destructive key deletion.",
        remediation_guidance="Constrain to explicit target ARNs, require MFA or source IP conditions, and route through break-glass workflows.",
    ),
    RiskRuleDefinition(
        rule_code="IAM_TRUST_WILDCARD_PRINCIPAL",
        title="Overly Broad Trust Policy Principal",
        category="TRUST_POLICY_RISK",
        severity="CRITICAL",
        base_score=96,
        finding_type="CONFIGURATION_RISK",
        description="Role trust policy allows '*' principal or unconditioned AWS account root access to assume the role.",
        remediation_guidance="Restrict Principal to specific IAM role ARNs or AWS account IDs with mandatory sts:ExternalId or aws:SourceAccount conditions.",
    ),
    RiskRuleDefinition(
        rule_code="IAM_TRUST_MISSING_EXTERNAL_ID",
        title="Cross-Account Trust Missing Confused-Deputy Condition",
        category="TRUST_POLICY_RISK",
        severity="HIGH",
        base_score=75,
        finding_type="CONFIGURATION_RISK",
        description="Cross-account or service trust policy lacks sts:ExternalId, aws:SourceAccount, or aws:SourceArn condition.",
        remediation_guidance="Add StringEquals sts:ExternalId (cross-account) or aws:SourceAccount/aws:SourceArn (AWS service principals).",
    ),
    RiskRuleDefinition(
        rule_code="IAM_NOTACTION_ALLOW",
        title="Allow Statement Using NotAction",
        category="POLICY_MISCONFIGURATION",
        severity="HIGH",
        base_score=78,
        finding_type="STATIC_RISK_INDICATOR",
        description="Allow with NotAction implicitly permits every AWS action except those listed, expanding automatically as AWS releases new services.",
        remediation_guidance="Replace NotAction in Allow statements with an explicit Allow Action list.",
    ),
    RiskRuleDefinition(
        rule_code="IAM_NOTRESOURCE_ALLOW",
        title="Allow Statement Using NotResource",
        category="POLICY_MISCONFIGURATION",
        severity="HIGH",
        base_score=72,
        finding_type="STATIC_RISK_INDICATOR",
        description="Allow with NotResource implicitly grants access to all resources except excluded ARNs.",
        remediation_guidance="Replace NotResource with explicit Resource ARNs.",
    ),
    RiskRuleDefinition(
        rule_code="IAM_FORALLVALUES_WITHOUT_NULL",
        title="ForAllValues Condition Without Null Guard",
        category="CONDITION_MISCONFIGURATION",
        severity="HIGH",
        base_score=70,
        finding_type="CONFIGURATION_RISK",
        description="ForAllValues evaluates to true when the referenced context key is missing or empty (vacuous truth).",
        remediation_guidance="Pair ForAllValues on the same context key with a Condition Null check set to 'false'.",
    ),
    RiskRuleDefinition(
        rule_code="IAM_DENY_TAGKEYS_CASE_SENSITIVE",
        title="Case-Sensitive Tag Key Protection in Deny Statement",
        category="CONDITION_MISCONFIGURATION",
        severity="MEDIUM",
        base_score=58,
        finding_type="CONFIGURATION_RISK",
        description="Deny statement uses ForAnyValue:StringEquals on aws:TagKeys; a re-cased tag key can bypass this protection.",
        remediation_guidance="Use ForAnyValue:StringEqualsIgnoreCase when protecting tag keys with a Deny statement on aws:TagKeys.",
    ),
    RiskRuleDefinition(
        rule_code="IAM_MISSING_CONDITIONS_PRIVILEGED",
        title="Privileged Allow Statement Without Conditions",
        category="POLICY_MISCONFIGURATION",
        severity="LOW",
        base_score=35,
        finding_type="CONFIGURATION_RISK",
        description="Privileged statement lacks guardrail conditions such as aws:MultiFactorAuthPresent, aws:SourceIp, or iam:PassedToService.",
        remediation_guidance="Consider adding MFA, VPC endpoint, or tag-based conditions appropriate to the principal.",
    ),
    RiskRuleDefinition(
        rule_code="IAM_EXPLICIT_DENY_PRESENT",
        title="Explicit Deny Guardrail Detected",
        category="POLICY_HYGIENE",
        severity="INFORMATIONAL",
        base_score=5,
        finding_type="STATIC_RISK_INDICATOR",
        description="Policy contains one or more explicit Deny statements. Explicit Deny overrides matching Allow statements during IAM evaluation.",
        remediation_guidance="No remediation required; confirm Deny conditions cannot be bypassed by case sensitivity or missing keys.",
    ),
]

RULE_MAP: dict[str, RiskRuleDefinition] = {r.rule_code: r for r in RULE_CATALOG}
