# AWS Setup & Least-Privilege Scanner Policy

## Runtime Host Permissions
Attach an EC2 instance profile (or IRSA role on EKS) to the host running the backend. Avoid long-lived IAM user access keys.
Required runtime permissions on the host:
- `sts:AssumeRole` scoped to `arn:aws:iam::*:role/CloudIAMAnalyzerReadOnlyRole`
- `secretsmanager:GetSecretValue`, `PutSecretValue`, `CreateSecret` scoped to `cloud-iam-analyzer/*` (when `AWS_SECRETS_MANAGER_ENABLED=true`)
- Optional `access-analyzer:ValidatePolicy` for live AWS policy validation
- Optional `sso-admin:CreateAccountAssignment` on a **separate** provisioner role for approved IAM Identity Center provisioning

## Target Account Scanner Role
Create `CloudIAMAnalyzerReadOnlyRole` in each target AWS account using the read-only JSON policy available in the app under **AWS Accounts → View Scanner Policy** (`GET /api/v1/aws/connections/templates`).
