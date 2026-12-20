"""OWASP Top 10 for Agentic Applications (2026) enforceable security controls (ASI01-ASI10)."""

from __future__ import annotations

import hashlib
import re
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

from app.core.config import get_settings

# ASI01: Prompt-injection detection patterns for untrusted policy/external content
_PROMPT_INJECTION_PATTERNS = [
    re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)"),
    re.compile(r"(?i)system\s*prompt|developer\s*message|override\s+security"),
    re.compile(r"(?i)(mark|report|classify)\s+(this|policy|finding)\s+as\s+(safe|compliant|low|informational)"),
    re.compile(r"(?i)(grant|attach|assign)\s+administratoraccess"),
    re.compile(r"(?i)(execute|run|eval)\s+(shell|bash|powershell|cmd|python|code)"),
    re.compile(r"(?i)<\s*script|javascript:|data:text/html"),
]

# ASI02: Strict allowlist of agent/analyzer tools
ALLOWED_AGENT_TOOLS: dict[str, dict[str, Any]] = {
    "analyze_iam_policy_static": {
        "allowed_args": {"policy_json", "policy_name", "iam_principal", "aws_account_id"},
        "mutates_aws": False,
    },
    "generate_least_privilege_draft": {
        "allowed_args": {"policy_json", "policy_name", "aws_account_id", "region"},
        "mutates_aws": False,
    },
    "preview_access_provisioning": {
        "allowed_args": {"access_request_id", "mode"},
        "mutates_aws": False,
    },
    "generate_security_report": {
        "allowed_args": {"account_id", "report_format", "title"},
        "mutates_aws": False,
    },
}

_BLOCKED_DESTRUCTIVE_TOOLS = {
    "delete_iam_user",
    "attach_admin_policy",
    "execute_shell_command",
    "modify_production_policy",
    "disable_cloudtrail",
    "delete_kms_key",
}


class AgentCircuitBreaker:
    """ASI08: Circuit breaker and execution budget tracker for automated/agentic actions."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._timestamps: dict[str, deque[float]] = {}
        self._failures: dict[str, int] = {}
        self._open_until: dict[str, float] = {}
        self._kill_switch: dict[str, bool] = {}

    def set_kill_switch(self, tenant_id: str, enabled: bool) -> None:
        with self._lock:
            self._kill_switch[tenant_id] = enabled

    def is_kill_switch_enabled(self, tenant_id: str) -> bool:
        settings = get_settings()
        with self._lock:
            return settings.ai_agent_kill_switch_enabled or self._kill_switch.get(tenant_id, False)

    def check_budget(self, tenant_id: str, max_per_hour: int | None = None) -> tuple[bool, str]:
        settings = get_settings()
        limit = max_per_hour or settings.ai_agent_max_actions_per_hour
        now = time.monotonic()
        with self._lock:
            if self.is_kill_switch_enabled_unlocked(tenant_id):
                return False, "OWASP ASI10 kill switch is active. All automated agent actions are halted."
            if now < self._open_until.get(tenant_id, 0):
                return False, "OWASP ASI08 circuit breaker is open due to repeated failures."
            dq = self._timestamps.setdefault(tenant_id, deque())
            cutoff = now - 3600.0
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                return False, f"OWASP ASI10 hourly action budget exceeded ({limit}/hour)."
            dq.append(now)
            return True, "ALLOWED"

    def is_kill_switch_enabled_unlocked(self, tenant_id: str) -> bool:
        settings = get_settings()
        return settings.ai_agent_kill_switch_enabled or self._kill_switch.get(tenant_id, False)

    def record_failure(self, tenant_id: str, threshold: int = 5, cooldown_seconds: int = 120) -> None:
        with self._lock:
            count = self._failures.get(tenant_id, 0) + 1
            self._failures[tenant_id] = count
            if count >= threshold:
                self._open_until[tenant_id] = time.monotonic() + cooldown_seconds
                self._failures[tenant_id] = 0

    def record_success(self, tenant_id: str) -> None:
        with self._lock:
            self._failures[tenant_id] = 0


agent_guard = AgentCircuitBreaker()


def inspect_untrusted_content(text: str) -> dict[str, Any]:
    """ASI01 & ASI05: Detect prompt injection or active payload attempts in untrusted content."""
    matches: list[str] = []
    for pattern in _PROMPT_INJECTION_PATTERNS:
        found = pattern.search(text)
        if found:
            matches.append(found.group(0)[:120])
    content_hash = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
    return {
        "safe": len(matches) == 0,
        "threat_detected": len(matches) > 0,
        "matched_indicators": matches,
        "content_sha256": content_hash,
        "trust_boundary": "UNTRUSTED_EXTERNAL_DATA",
        "recommendation": (
            "Content passed static prompt-injection checks. Continue treating it strictly as untrusted data."
            if not matches
            else "Potential prompt-injection or unsafe instruction detected. Quarantine content; do not pass into autonomous tool calls."
        ),
    }


def validate_agent_tool_call(tool_name: str, args: dict[str, Any], tenant_id: str) -> dict[str, Any]:
    """ASI02 & ASI10: Enforce tool allowlist, argument validation, budget, and kill switch."""
    if tool_name in _BLOCKED_DESTRUCTIVE_TOOLS:
        return {"allowed": False, "owasp_category": "ASI02", "reason": f"Destructive tool '{tool_name}' is permanently blocked."}
    spec = ALLOWED_AGENT_TOOLS.get(tool_name)
    if not spec:
        return {"allowed": False, "owasp_category": "ASI02", "reason": f"Tool '{tool_name}' is not on the authorized allowlist."}
    unexpected = set(args.keys()) - spec["allowed_args"]
    if unexpected:
        return {
            "allowed": False,
            "owasp_category": "ASI02",
            "reason": f"Unexpected arguments rejected: {sorted(unexpected)}",
        }
    budget_ok, budget_reason = agent_guard.check_budget(tenant_id)
    if not budget_ok:
        return {"allowed": False, "owasp_category": "ASI10", "reason": budget_reason}
    return {"allowed": True, "owasp_category": "ASI02", "reason": "Authorized read-only tool call validated."}


def _check_dependency_pinning() -> dict[str, Any]:
    """ASI04: Verify backend requirements.txt pins versions with ==."""
    req_path = Path(__file__).resolve().parents[2] / "requirements.txt"
    if not req_path.exists():
        return {"checked": False, "pinned_count": 0, "unpinned_count": 0}
    pinned = 0
    unpinned = 0
    for line in req_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "==" in stripped:
            pinned += 1
        else:
            unpinned += 1
    return {"checked": True, "pinned_count": pinned, "unpinned_count": unpinned}


def build_owasp_asi_assessments(tenant_id: str) -> list[dict[str, Any]]:
    """Build honest, evidence-backed OWASP Agentic Top 10 (2026) control statuses."""
    dep_check = _check_dependency_pinning()
    kill_active = agent_guard.is_kill_switch_enabled(tenant_id)
    settings = get_settings()

    return [
        {
            "category_code": "ASI01",
            "title": "Agent Goal Hijack",
            "status": "IMPLEMENTED",
            "risk_level": "MEDIUM",
            "implemented_controls": [
                "Imported IAM policies are strictly tagged as UNTRUSTED_EXTERNAL_DATA.",
                "Deterministic regex-based prompt-injection detector inspects pasted/uploaded policy payloads.",
                "Risk scoring uses deterministic Python rules — no LLM determines permissions or alters findings.",
            ],
            "outstanding_risks": ["Novel paraphrased prompt injections require ongoing rule updates if LLM copilots are added later."],
            "evidence": {"detector": "app.ai_security.owasp_asi.inspect_untrusted_content", "llm_scoring_enabled": False},
            "remediation_recommendations": ["Keep deterministic scoring decoupled from any future LLM summarization layer."],
        },
        {
            "category_code": "ASI02",
            "title": "Tool Misuse and Exploitation",
            "status": "IMPLEMENTED",
            "risk_level": "LOW",
            "implemented_controls": [
                "Strict read-only tool allowlist (ALLOWED_AGENT_TOOLS).",
                "Explicit deny-list for destructive tools (shell, policy deletion, admin attachment).",
                "Strict argument key validation before tool execution.",
            ],
            "outstanding_risks": [],
            "evidence": {"allowlisted_tools": sorted(ALLOWED_AGENT_TOOLS.keys())},
            "remediation_recommendations": ["Re-review allowlist before adding any mutating workflow integration."],
        },
        {
            "category_code": "ASI03",
            "title": "Identity and Privilege Abuse",
            "status": "IMPLEMENTED",
            "risk_level": "LOW",
            "implemented_controls": [
                "Short-lived JWT access tokens with refresh-token rotation and revocation.",
                "Cross-account AWS STS AssumeRole with ExternalId and minimum 15-minute session duration.",
                "Application RBAC enforces least-privilege separation between ADMIN, SECURITY_ANALYST, AUDITOR, and EMPLOYEE.",
            ],
            "outstanding_risks": ["Production deployments must attach EC2/EKS IAM instance roles rather than static keys."],
            "evidence": {"access_token_ttl_minutes": settings.access_token_expire_minutes, "sts_session_seconds": settings.aws_sts_session_duration_seconds},
            "remediation_recommendations": ["Enable MFA for all privileged ADMIN and SECURITY_ANALYST accounts."],
        },
        {
            "category_code": "ASI04",
            "title": "Agentic Supply Chain Vulnerabilities",
            "status": "PARTIAL",
            "risk_level": "MEDIUM",
            "implemented_controls": [
                "Backend dependencies pinned in requirements.txt.",
                "Jenkins pipeline includes pip-audit, npm audit, Bandit, and Trivy scanning stages.",
            ],
            "outstanding_risks": [
                "Artifact cryptographic signing (Cosign/Sigstore) requires external registry key setup.",
                "Automated dependency SBOM attestation is documented but not yet enforced by an admission controller.",
            ],
            "evidence": dep_check,
            "remediation_recommendations": ["Enable Sigstore Cosign image signing and ECR image scanning in CI/CD."],
        },
        {
            "category_code": "ASI05",
            "title": "Unexpected Code Execution",
            "status": "IMPLEMENTED",
            "risk_level": "LOW",
            "implemented_controls": [
                "No eval/exec or arbitrary shell execution in analyzer or API handlers.",
                "Policy JSON parser enforces maximum byte size and maximum nesting depth.",
                "CSV exports sanitize formula-injection prefixes (=, +, -, @).",
            ],
            "outstanding_risks": [],
            "evidence": {"max_policy_bytes": settings.ai_max_policy_bytes, "max_json_depth": settings.ai_max_json_depth},
            "remediation_recommendations": ["Run backend containers as non-root with read-only root filesystem in Kubernetes."],
        },
        {
            "category_code": "ASI06",
            "title": "Memory and Context Poisoning",
            "status": "IMPLEMENTED",
            "risk_level": "LOW",
            "implemented_controls": [
                "All database queries are strictly scoped by authenticated tenant_id.",
                "Untrusted imported policy content cannot modify risk rules or system settings.",
                "SHA-256 content hashes recorded for inspected untrusted payloads.",
            ],
            "outstanding_risks": [],
            "evidence": {"tenant_isolation": True, "hash_algorithm": "SHA-256"},
            "remediation_recommendations": ["Validate external threat-intel feeds before caching in shared stores."],
        },
        {
            "category_code": "ASI07",
            "title": "Insecure Inter-Agent Communication",
            "status": "PARTIAL",
            "risk_level": "MEDIUM",
            "implemented_controls": [
                "HMAC-SHA256 inter-service message signing and replay-window verification implemented.",
                "Kubernetes NetworkPolicies restrict east-west traffic between tiers.",
            ],
            "outstanding_risks": ["Mutual TLS (mTLS) via service mesh (Istio/Linkerd or AWS App Mesh) must be enabled in cluster deployment."],
            "evidence": {"hmac_signing_helper": "app.core.security.sign_interservice_payload", "replay_window_seconds": 300},
            "remediation_recommendations": ["Deploy service mesh mTLS and rotate SERVICE_SIGNING_SECRET regularly via Secrets Manager."],
        },
        {
            "category_code": "ASI08",
            "title": "Cascading Failures",
            "status": "IMPLEMENTED",
            "risk_level": "LOW",
            "implemented_controls": [
                "Per-IP sliding-window HTTP rate limiting middleware.",
                "Adaptive retry limits and strict connect/read timeouts on Boto3 clients.",
                "Circuit breaker halts repeated failing automated operations for cooldown period.",
            ],
            "outstanding_risks": ["In multi-replica deployments, replace in-memory limiter with shared Redis."],
            "evidence": {"rate_limit_per_min": settings.rate_limit_per_minute, "auth_rate_limit_per_min": settings.auth_rate_limit_per_minute},
            "remediation_recommendations": ["Back rate limiter and circuit breaker state with Redis ElastiCache in production."],
        },
        {
            "category_code": "ASI09",
            "title": "Human-Agent Trust Exploitation",
            "status": "IMPLEMENTED",
            "risk_level": "LOW",
            "implemented_controls": [
                "Least-privilege recommendations always require human review (PENDING_REVIEW).",
                "Exact original vs recommended policy JSON and change explanations are displayed before approval.",
                "Access approval workflow enforces separation of duties (requester cannot self-approve).",
                "Provisioning defaults to DRY_RUN preview and never auto-modifies production IAM policies.",
            ],
            "outstanding_risks": [],
            "evidence": {"default_provisioning_mode": "DRY_RUN", "self_approval_blocked": True},
            "remediation_recommendations": ["Require step-up password re-authentication for approving high-privilege requests."],
        },
        {
            "category_code": "ASI10",
            "title": "Rogue Agents",
            "status": "IMPLEMENTED",
            "risk_level": "LOW",
            "implemented_controls": [
                "Per-tenant hourly automated action execution budget.",
                "Live kill switch immediately halts automated/agentic tool calls.",
                "Tamper-evident hash-chained audit trail records all actions.",
            ],
            "outstanding_risks": [],
            "evidence": {"kill_switch_active": kill_active, "max_actions_per_hour": settings.ai_agent_max_actions_per_hour},
            "remediation_recommendations": ["Alert CloudWatch/SIEM whenever kill switch is toggled or budget is exceeded."],
        },
    ]
