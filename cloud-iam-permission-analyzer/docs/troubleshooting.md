# Troubleshooting

- **STS AssumeRole fails (`AccessDenied`)**: Confirm the target role trust policy allows your host AWS account ID and matches the exact `sts:ExternalId`.
- **`No AWS credentials found`**: Configure an EC2 instance role, EKS IRSA, or local AWS profile; do not hardcode static keys.
- **Account locked after failed logins**: Wait `ACCOUNT_LOCKOUT_MINUTES` (default 15m) or reset password via `/auth/reset-password`.
- **Database rejected in production**: `APP_ENV=production` strictly blocks `sqlite://` URLs; configure a PostgreSQL `DATABASE_URL`.
- **3D globe renders flat circle**: WebGL is disabled or unavailable in the browser/headless environment; the component gracefully falls back without crashing.
