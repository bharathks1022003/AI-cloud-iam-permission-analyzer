# API Reference Summary

Base prefix: `/api/v1` (interactive OpenAPI docs available at `/docs` in non-production environments).

| Group | Endpoints | Purpose |
| --- | --- | --- |
| Health | `GET /health`, `/health/live`, `/health/ready` | Liveness and DB readiness probes |
| Auth | `/auth/register`, `/login`, `/refresh`, `/logout`, `/me`, `/profile`, `/change-password`, `/reauth`, `/forgot-password`, `/reset-password`, `/verify-email`, `/mfa/setup`, `/mfa/enable`, `/mfa/disable`, `/sessions` | Complete auth lifecycle |
| Users & Org | `/users`, `/employees`, `/departments`, `/roles` | User CRUD, RBAC assignments, employee onboarding/offboarding, identity mappings |
| AWS | `/aws/accounts`, `/aws/connections`, `/aws/connections/templates`, `/aws/scans` | Multi-account registration, STS verify, least-privilege templates, IAM scanning |
| IAM Inventory | `/iam/users`, `/iam/roles`, `/iam/policies` | Scanned IAM inventory |
| Analyzer | `/analyzer/analyze`, `/analyzer/rules`, `/findings`, `/findings/summary`, `/findings/{id}/review`, `/recommendations`, `/recommendations/{id}/review` | Deterministic IAM analysis & drafts |
| Workflows | `/access-requests`, `/approvals`, `/provisioning` | Separation-of-duties approval & dry-run provisioning |
| Governance | `/reports`, `/audit-logs`, `/audit-logs/verify-integrity`, `/audit-logs/export`, `/ai-security/controls`, `/ai-security/inspect-content`, `/ai-security/validate-tool`, `/ai-security/kill-switch`, `/dashboard/summary`, `/notifications`, `/settings` | Reports, tamper-evident logs, OWASP ASI01-10 |
