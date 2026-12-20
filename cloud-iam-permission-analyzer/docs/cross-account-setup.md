# Cross-Account Role Integration (Confused-Deputy Protected)

1. Generate a cryptographically unique **External ID** (minimum 16 characters) per target AWS account:
   ```bash
   python -c "import secrets; print(secrets.token_urlsafe(24))"
   ```
2. Create IAM role `CloudIAMAnalyzerReadOnlyRole` in the target account with the trust policy:
   ```json
   {
     "Version": "2012-10-17",
     "Statement": [{
       "Sid": "AllowCloudIAMAnalyzerReadOnlyAssumeRole",
       "Effect": "Allow",
       "Principal": { "AWS": "arn:aws:iam::<HOST_ACCOUNT_ID>:root" },
       "Action": "sts:AssumeRole",
       "Condition": { "StringEquals": { "sts:ExternalId": "<UNIQUE_EXTERNAL_ID>" } }
     }]
   }
   ```
3. Attach the read-only scanner permissions policy (never `AdministratorAccess`).
4. In the web app: **AWS Accounts → Connect Account → Configure Role → Verify STS → Scan IAM**.
