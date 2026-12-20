# Security Architecture & Production Checklist

## Implemented Security Controls
- **Passwords**: Argon2id hashing (`argon2-cffi`) with automatic rehash check on login.
- **Sessions**: Short-lived HS256 JWT access tokens (15m default), refresh-token rotation with replay-attack session revocation, and per-session revocation endpoint.
- **MFA**: RFC 6238 TOTP authenticator support with Fernet-encrypted secrets at rest.
- **Brute-Force Defense**: Sliding-window rate limiting + automatic account lockout after 5 failed attempts.
- **HTTP Hardening**: HSTS (production), CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `X-Request-ID`.
- **Injection & DoS Defenses**: SQLAlchemy parameterized queries, policy JSON max byte & nesting depth limits, CSV formula-injection neutralization, strict Pydantic v2 validation.
- **Audit Integrity**: SHA-256 hash-chained `audit_logs` per tenant with monotonic `sequence_num`, automatic secret redaction, and `/api/v1/audit-logs/verify-integrity`.
- **OWASP Top 10 for Agentic Applications (2026)**: Controls documented and surfaced honestly in **OWASP AI Security Center** (`ASI01`–`ASI10`). Note: `ASI04` (Cosign image signing) and `ASI07` (service-mesh mTLS) are marked `PARTIAL` pending external cluster PKI setup.

## Pre-Production Checklist
- [ ] Replace all `CHANGE_ME` values in `.env` / Kubernetes Secrets via AWS Secrets Manager.
- [ ] Set `APP_ENV=production`, `DEBUG=false`, and PostgreSQL `DATABASE_URL`.
- [ ] Configure `ALLOWED_ORIGINS` to your exact HTTPS domain (no wildcard `*`).
- [ ] Enable `AWS_SECRETS_MANAGER_ENABLED=true`.
- [ ] Ensure PostgreSQL and Kubernetes API are NOT publicly reachable.
- [ ] Enable TLS/HTTPS (ACM or Certbot) and verify HSTS header.
- [ ] Enable MFA for all `ADMIN` and `SECURITY_ANALYST` accounts.
- [ ] Run `bandit`, `pip-audit`, `npm audit`, and `trivy` in CI/CD before release.
