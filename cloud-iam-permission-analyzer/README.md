# Cloud IAM Permission Analyzer

**Enterprise Cloud Identity Security Platform** for analyzing AWS IAM permissions, detecting excessive privileges and escalation indicators, generating least-privilege recommendations, governing employee access workflows, securing agentic AI integrations (OWASP Agentic Top 10 2026), and producing tamper-evident audit trails and compliance reports.

---

## Key Capabilities

- **Deterministic AWS IAM Policy Analyzer Engine**: Parses IAM users, roles, groups, managed, inline, trust, and imported JSON policies. Detects wildcard permissions (`*:*`, `Resource: *`, service wildcards), dangerous actions, the 8+ direct IAM policy-mutation privilege-escalation actions, `iam:PassRole` + compute service combinations, cross-account trust risks (confused deputy), `NotAction`/`NotResource` Allow statements, `ForAllValues` without `Null` guard, and case-sensitive `aws:TagKeys` Deny bypasses.
- **Least-Privilege Recommendation Engine**: Produces side-by-side original vs proposed narrowed policy JSON, guardrail conditions, permission boundary guidance, and human-review status (`PENDING_REVIEW`). Never auto-modifies production IAM policies.
- **Multi-Account AWS Integration**: Cross-account read-only scanning via AWS STS `AssumeRole` + encrypted `ExternalId` (stored via AWS Secrets Manager or Fernet encryption). Zero plaintext credentials.
- **Enterprise Auth & Application RBAC**: Argon2id password hashing, short-lived JWT access tokens, refresh-token rotation with replay-attack session revocation, TOTP MFA, account lockout, rate limiting, and strict tenant isolation across `ADMIN`, `SECURITY_ANALYST`, `AUDITOR`, and `EMPLOYEE` roles.
- **Access Approval & Dry-Run Provisioning**: Employee onboarding/offboarding, IAM Identity Center mapping, separation of duties (requester cannot self-approve), optional step-up re-authentication, and `DRY_RUN` default provisioning with rollback instructions.
- **OWASP Top 10 for Agentic Applications (2026)**: Controls and honest evidence tracking for `ASI01`–`ASI10` including prompt-injection inspection, strict tool allowlists, execution budgets, HMAC-SHA256 inter-service signing, and an operator kill switch.
- **Tamper-Evident Audit Logging & Reports**: SHA-256 hash-chained audit logs with automatic secret redaction, integrity verification endpoint, and downloadable PDF (with charts), formula-injection-safe CSV, and JSON reports.
- **Interactive 3D Dark Cybersecurity UI**: React + TypeScript + Vite + Tailwind CSS + Three.js (interactive 3D Security Globe & Cloud Topology) + Recharts + Framer Motion.
- **DevSecOps & AWS Deployment**: Non-root Dockerfiles, Docker Compose (dev & prod), Kubernetes manifests (NetworkPolicies, HPA, restricted PodSecurity), Helm chart, 14-stage Jenkinsfile, Ansible EC2 playbook, Terraform VPC/RDS/ECR/IAM templates, Nginx HTTPS config, and operational scripts.

---

## Quick Start (Local Development)

### Backend (FastAPI + Python 3.12+)
```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate  |  Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
# Optional bootstrap with SQLite (local dev default):
uvicorn app.main:app --reload --port 8000
```
API docs (non-production): `http://localhost:8000/docs`

### Frontend (React + Vite + TypeScript)
```bash
cd frontend
npm ci
npm run dev
```
Open `http://localhost:5173`. Register your organization on `/register` (the first user in a new organization receives `ADMIN`).

### Docker Compose (with PostgreSQL + Nginx)
```bash
cp .env.example .env
# Edit .env and replace all CHANGE_ME secrets
docker compose up -d --build
```

---

## Running Tests

```bash
# Backend unit, integration & security tests
cd backend
pytest -v --cov=app

# Backend SAST scan
bandit -r app -ll

# Frontend tests & production build
cd frontend
npm run test
npm run build
```

---

## Documentation Index

- [Architecture](docs/architecture.md)
- [Installation Guide](docs/installation.md)
- [AWS Setup & Least-Privilege Policy](docs/aws-setup.md)
- [Cross-Account Setup](docs/cross-account-setup.md)
- [Security & OWASP ASI01-ASI10](docs/security.md)
- [API Reference](docs/api.md)
- [Deployment (Docker, K8s, Helm, Jenkins, Ansible, HTTPS)](docs/deployment.md)
- [Production Hosting Runbook (fast repeatable hosting and updates)](docs/production-hosting-runbook.md)
- [Troubleshooting](docs/troubleshooting.md)
- [User Guide](docs/user-guide.md)

## Security & Operational Disclaimer

- Never commit `.env` files, AWS keys, private keys, or customer data.
- Static IAM policy analysis identifies risk indicators and privilege-escalation indicator combinations; it does not replace live AWS IAM evaluation (SCPs, permissions boundaries, session policies, VPC endpoint policies).
- Recommended least-privilege policies must be validated with AWS IAM Access Analyzer `validate-policy` and human review before attachment.
