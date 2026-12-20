# User Guide

1. **Register & Enable MFA**: Create your organization at `/register`, then visit **Profile & MFA** to bind a TOTP authenticator app.
2. **Connect AWS Accounts**: Register a 12-digit AWS account ID, download the read-only scanner & trust policy templates, configure the Role ARN + External ID, click **Verify STS**, then **Scan IAM**.
3. **Analyze Policies**: Use **Policy Analyzer** to paste any IAM identity or trust JSON policy, review deterministic findings, and inspect the narrowed least-privilege draft.
4. **Govern Access**: Onboard employees in **Employees**, manage app-level RBAC in **App Role RBAC**, and process access requests via **Access Approvals** (defaulting to `DRY_RUN` preview).
5. **Audit & Report**: Download PDF/CSV/JSON reports under **Security Reports** and verify hash-chain integrity under **Audit Logs**.
6. **OWASP AI Security Center**: Review `ASI01`–`ASI10` status, screen untrusted content for prompt injections, and operate the `ASI10` kill switch when needed.
