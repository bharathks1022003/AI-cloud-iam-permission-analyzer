# Production Hosting Runbook

## Cloud IAM Permission Analyzer

This runbook is the saved, repeatable procedure for hosting and updating the project. It is written for the current production design:

- Domain: `https://bharathdigital.site`
- AWS region: `us-east-1`
- AWS account: `832896310001`
- Application EC2 instance: `i-0fd8ba1e1ccb3baaf`
- Jenkins EC2 instance: `i-0996e93e3b9c309cc`
- Production runtime: private EC2, Docker Compose, ECR, private PostgreSQL RDS, ALB, WAF, Route 53, ACM, Secrets Manager, SSM
- Kubernetes and Helm: optional path for an existing EKS cluster; not the current production baseline

## 1. Current implementation baseline

The latest production update includes:

- Manual read-only IAM role ARN entry for AWS account registration.
- Validation that rejects IAM user ARNs for cross-account scanning.
- Soft-deleted AWS account re-registration without a duplicate-account failure.
- Automatic scanning when an authenticated dashboard session opens.
- Automatic refresh of the IAM Users and IAM Roles pages after a scan.
- Reconciliation of deleted AWS IAM users after a successful full scan.
- Preservation of existing inventory when an STS scan fails.
- Scan and audit output showing how many stale IAM users were removed.

Latest production application ref at the time of writing: `3dfe36c` on branch `codex/auto-scan-on-page-open`.

## 2. Hosting architecture

```text
Internet
   |
Route 53 -> ACM certificate -> AWS WAF -> public ALB :443
                                      |
                                      v
                         private application EC2
                         Docker Compose:
                         Nginx -> React frontend
                              -> FastAPI backend
                                      |
                   +------------------+------------------+
                   |                  |                  |
             private RDS       Secrets Manager     AWS services
             PostgreSQL        application env     STS/IAM/CloudWatch

private Jenkins EC2 -> tests -> security scans -> Docker -> ECR -> SSM deployment
```

Jenkins is intentionally private. Do not open port 8080 or SSH to the internet. Access the GUI through SSM port forwarding.

## 3. One-time prerequisites

Install or verify these tools on the administrator workstation:

- AWS CLI v2
- AWS Systems Manager Session Manager Plugin
- Git
- Docker Desktop, if building locally
- Terraform 1.10 or newer, if provisioning infrastructure
- An authenticated AWS profile with permission to use SSM, ECR, Terraform state, and the approved deployment resources

Use IAM Identity Center or a named least-privilege administrator profile. Do not use AWS root credentials for routine hosting.

## 4. Fast path: update an already-provisioned production host

Use this path when VPC, EC2, RDS, ECR, ALB, DNS, WAF, secrets, and Jenkins already exist.

### Step 1: authenticate AWS

PowerShell:

```powershell
aws login
aws sts get-caller-identity --region us-east-1
```

If a named profile is required:

```powershell
aws login --profile <profile-name>
aws sts get-caller-identity --profile <profile-name> --region us-east-1
```

Never paste the resulting credentials or tokens into chat, Jenkins, Git, or `.env` files.

### Step 2: open Jenkins GUI through SSM

Run this in PowerShell. Keep the terminal open for the whole Jenkins session:

```powershell
aws ssm start-session --target i-0996e93e3b9c309cc --document-name AWS-StartPortForwardingSession --parameters "portNumber=8080,localPortNumber=18080" --region us-east-1
```

Open [http://127.0.0.1:18080](http://127.0.0.1:18080).

If Jenkins is still on its first-run unlock screen, retrieve the one-time password in a second SSM session:

```powershell
aws ssm start-session --target i-0996e93e3b9c309cc --region us-east-1
```

Inside the EC2 shell:

```bash
sudo cat /var/lib/jenkins/secrets/initialAdminPassword
```

After unlocking Jenkins, create a named administrator account. Do not use the initial password for routine login.

### Step 3: run the Jenkins pipeline

Create or open a Pipeline job that points to:

```text
infrastructure/jenkins/Jenkinsfile.production
```

For a normal application update, use these parameters:

| Parameter | Value |
|---|---|
| `APPLY_PRODUCTION` | `false` unless Terraform infrastructure changes are approved |
| `DEPLOY_APPLICATION` | `true` |
| `DEPLOY_TO_EKS` | `false` for the current EC2/Compose deployment |
| `APP_INSTANCE_ID` | `i-0fd8ba1e1ccb3baaf` |
| `TF_STATE_BUCKET` | the approved Terraform state bucket name |
| `EKS_CLUSTER_NAME` | blank for EC2/Compose |

The pipeline performs checkout, tests, frontend build, Bandit, pip-audit, npm audit, Docker builds, Trivy scans, ECR publication, and SSM/Ansible deployment.

### Step 4: verify the deployment

From PowerShell:

```powershell
Invoke-WebRequest https://bharathdigital.site/api/v1/health
Invoke-WebRequest https://bharathdigital.site/api/v1/health/live
```

Then verify in the dashboard:

1. Open `https://bharathdigital.site`.
2. Hard-refresh with `Ctrl+F5`.
3. Confirm the connected AWS account is `CONNECTED`.
4. Open **IAM Users** and **IAM Roles**.
5. Confirm the automatic scan runs and inventory refreshes.
6. Confirm a user deleted in AWS disappears after a successful scan.
7. Review scan jobs, audit logs, findings, and CloudWatch alarms.

## 5. First-time hosting from infrastructure code

Use this only when the AWS infrastructure has not already been provisioned.

### Step 1: bootstrap Terraform state

Create the encrypted, versioned state bucket from `infrastructure/terraform-production/bootstrap/`. The bucket name must be globally unique.

```powershell
terraform -chdir=infrastructure/terraform-production/bootstrap init
terraform -chdir=infrastructure/terraform-production/bootstrap validate
terraform -chdir=infrastructure/terraform-production/bootstrap plan
terraform -chdir=infrastructure/terraform-production/bootstrap apply
```

### Step 2: initialize production Terraform

```powershell
terraform -chdir=infrastructure/terraform-production init `
  -backend-config="bucket=<state-bucket>" `
  -backend-config="key=cloud-iam-permission-analyzer/production.tfstate" `
  -backend-config="region=us-east-1" `
  -backend-config="use_lockfile=true"
```

### Step 3: validate and review the plan

```powershell
terraform -chdir=infrastructure/terraform-production fmt -recursive
terraform -chdir=infrastructure/terraform-production validate
terraform -chdir=infrastructure/terraform-production plan -out=tfplan
terraform -chdir=infrastructure/terraform-production show tfplan
```

Review VPC, private subnets, NAT gateways, EC2, RDS, ECR, ALB, ACM validation, WAF, IAM policy changes, CloudTrail, GuardDuty, Access Analyzer, alarms, and deletion-protection settings before applying.

### Step 4: apply only after approval

```powershell
terraform -chdir=infrastructure/terraform-production apply tfplan
```

The normal production defaults are:

- Two availability zones.
- Two NAT gateways.
- Multi-AZ encrypted RDS.
- RDS deletion protection enabled.
- ALB deletion protection enabled.
- Private application and Jenkins instances.
- No public SSH or Jenkins ingress.

### Step 5: configure Secrets Manager

Populate `cloud-iam-analyzer/app-env` with the production environment values. At minimum set:

- `APP_ENV=production`
- `DEBUG=false`
- PostgreSQL `DATABASE_URL` using the RDS endpoint
- Strong JWT access and refresh secrets
- Strong field-encryption key
- Strong service-signing secret
- Exact HTTPS `ALLOWED_ORIGINS`
- `AWS_SECRETS_MANAGER_ENABLED=true`
- `AWS_DEFAULT_REGION=us-east-1`

Do not commit the secret or place real credentials in Jenkins parameters.

## 6. Target AWS account connection

The scanner connects through an IAM role, not an IAM user ARN.

1. In each target account create `CloudIAMAnalyzerReadOnlyRole`.
2. Attach the read-only scanner policy shown by **AWS Accounts -> View Scanner Policy**.
3. Set a unique External ID of at least 16 characters in the trust policy.
4. Trust the platform host account only as required.
5. Register the 12-digit target account in the dashboard.
6. Enter the role ARN and External ID.
7. Click **Verify STS**.
8. Click **Scan IAM**, or let the dashboard scan on session open.

The application never deletes the real AWS IAM user. It only removes a stale dashboard inventory row after a successful authoritative AWS snapshot.

## 7. Emergency manual deployment

Use the Jenkins pipeline first. If Jenkins is unavailable, deploy with an approved deployment role and immutable ECR image tag. Do not create broad or permanent temporary IAM policies.

```bash
export AWS_DEFAULT_REGION=us-east-1
export ECR_REGISTRY=832896310001.dkr.ecr.us-east-1.amazonaws.com
export PROJECT_NAME=cloud-iam-permission-analyzer
export IMAGE_TAG=<approved-commit-or-release-tag>

aws ecr get-login-password --region "$AWS_DEFAULT_REGION" \
  | docker login --username AWS --password-stdin "$ECR_REGISTRY"

docker compose --project-directory /opt/cloud-iam-permission-analyzer \
  -f /opt/cloud-iam-permission-analyzer/docker-compose.prod.yml pull

docker compose --project-directory /opt/cloud-iam-permission-analyzer \
  -f /opt/cloud-iam-permission-analyzer/docker-compose.prod.yml up -d --no-build

docker compose --project-directory /opt/cloud-iam-permission-analyzer \
  -f /opt/cloud-iam-permission-analyzer/docker-compose.prod.yml ps
```

After deployment, verify both containers show `healthy` and run the HTTPS health checks.

## 8. Rollback

1. Identify the last known-good immutable ECR tag.
2. Stop new Jenkins deployments.
3. Set `IMAGE_TAG` to the known-good tag in the deployment workflow.
4. Pull and restart the backend/frontend containers.
5. Verify `/api/v1/health/live` and the login page.
6. Check audit logs and recent scan jobs.

Do not roll back a database schema migration without checking migration compatibility and taking a database snapshot.

## 9. Routine maintenance

- Review IAM findings and unexpected access keys.
- Confirm MFA for all application administrators and security analysts.
- Rotate secrets through Secrets Manager.
- Keep ECR image tags immutable.
- Review Trivy, Bandit, pip-audit, and npm audit results.
- Review WAF, CloudWatch, GuardDuty, and CloudTrail findings.
- Confirm RDS backups and Terraform state versioning.
- Patch EC2 hosts through SSM.
- Keep Jenkins plugins and pinned build tools current.
- Test the rollback path periodically.

## 10. Safe termination

Full termination is destructive. Back up first.

1. Disable Jenkins webhooks and scheduled builds.
2. Export required reports.
3. Take or verify the final RDS snapshot.
4. Preserve CloudTrail S3 logs and Terraform state.
5. Disconnect target AWS accounts from the dashboard.
6. Remove target-account trust policies only after confirming they are unused.
7. Disable or remove scheduled SSM patch associations and alarms if no longer needed.
8. Explicitly review deletion protection for RDS and ALB.
9. Create and review a destroy plan:

```powershell
terraform -chdir=infrastructure/terraform-production plan -destroy -out=destroy.tfplan
terraform -chdir=infrastructure/terraform-production show destroy.tfplan
terraform -chdir=infrastructure/terraform-production apply destroy.tfplan
```

10. Verify EC2, ALB, NAT gateways, EIPs, RDS, ECR, WAF, Route 53, CloudTrail, GuardDuty, Access Analyzer, SNS, and CloudWatch resources.

Never run an unreviewed `terraform destroy -auto-approve` against production.

## 11. Fast hosting checklist for the next request

When hosting is requested again, follow this short sequence:

1. Read this runbook and inspect `git status`.
2. Confirm the target commit or branch.
3. Run backend tests and frontend lint/test/build.
4. Confirm AWS authentication and the EC2/Jenkins instance IDs.
5. Use Jenkins parameters for a normal deployment.
6. Wait for ECR publish and SSM deployment to finish.
7. Verify container health and HTTPS endpoints.
8. Confirm the dashboard auto-scan and IAM inventory refresh.
9. Record the deployed immutable image tag and rollback tag.

This procedure keeps future hosting work focused on the changed code and avoids rebuilding infrastructure that is already provisioned.
