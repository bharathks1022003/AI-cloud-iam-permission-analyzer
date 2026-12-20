# Architecture Overview

```mermaid
flowchart LR
    U["Users (Admin / Analyst / Auditor / Employee)"] -->|HTTPS| N["Nginx Reverse Proxy / Ingress TLS"]
    N -->|/| FE["React + TypeScript + Three.js SPA"]
    N -->|/api/v1| BE["FastAPI Backend (Non-Root)"]
    BE --> DB[("PostgreSQL (Private Subnet / RDS)")]
    BE --> SM["AWS Secrets Manager (External IDs)"]
    BE -->|STS AssumeRole + ExternalId| TARGET["Target AWS Accounts (Read-Only Scanner Role)"]
    BE --> RPT["PDF / CSV / JSON Reports + Audit Hash Chain"]
    CI["Jenkins 14-Stage Pipeline"] --> ECR["Amazon ECR"]
    ECR --> K8S["Kubernetes / Helm Cluster"]
```

## Security Boundaries
1. **Tenant Isolation**: Every table carries `tenant_id`; all queries scope strictly by the authenticated JWT tenant claim.
2. **Application RBAC vs AWS IAM**: Platform roles (`ADMIN`, `SECURITY_ANALYST`, `AUDITOR`, `EMPLOYEE`) control API access only and never directly equate to AWS IAM privileges.
3. **Read-Only Default**: Cross-account scanning uses read-only IAM policies via short-lived STS credentials (15–60 min).
4. **Provisioning Separation**: Access requests require separation of duties (no self-approval) and default to `DRY_RUN` mode.
5. **OWASP Agentic AI Isolation**: Imported policy documents are tagged as untrusted data and scored deterministically without autonomous LLM mutation.
