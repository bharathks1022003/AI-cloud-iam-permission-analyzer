"""Thread-safe AWS STS AssumeRole and read-only IAM client factory."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

from app.core.exceptions import ExternalServiceError

logger = logging.getLogger(__name__)

BOTO_DEFAULT_CONFIG = Config(
    retries={"total_max_attempts": 3, "mode": "adaptive"},
    connect_timeout=5,
    read_timeout=20,
    max_pool_connections=25,
)


@dataclass(frozen=True)
class AssumedCredentials:
    access_key_id: str
    secret_access_key: str
    session_token: str
    expiration: datetime
    assumed_role_arn: str
    assumed_role_id: str


def assume_cross_account_role(
    *,
    role_arn: str,
    region: str,
    external_id: str | None = None,
    session_name: str = "CloudIAMAnalyzerScanner",
    duration_seconds: int = 900,
) -> AssumedCredentials:
    """Assume a target AWS IAM role using STS with least-privilege short-lived credentials."""
    sts_client = boto3.client("sts", region_name=region, config=BOTO_DEFAULT_CONFIG)
    params: dict[str, Any] = {
        "RoleArn": role_arn,
        "RoleSessionName": session_name[:64],
        "DurationSeconds": max(900, min(duration_seconds, 3600)),
    }
    if external_id:
        params["ExternalId"] = external_id

    try:
        response = sts_client.assume_role(**params)
    except sts_client.exceptions.ExpiredTokenException as exc:
        raise ExternalServiceError("AWS base credentials have expired. Refresh host IAM credentials.") from exc
    except NoCredentialsError as exc:
        raise ExternalServiceError(
            "No AWS credentials found on the host runtime. Configure an EC2 instance role or IAM Identity Center session."
        ) from exc
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "ClientError")
        logger.warning("STS AssumeRole failed for %s: %s", role_arn, code)
        raise ExternalServiceError(f"STS AssumeRole failed ({code}). Verify role ARN, trust policy, and External ID.") from exc
    except BotoCoreError as exc:
        logger.warning("STS transport error for %s: %s", role_arn, type(exc).__name__)
        raise ExternalServiceError("Unable to reach AWS STS endpoint.") from exc

    creds = response["Credentials"]
    exp = creds["Expiration"]
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    return AssumedCredentials(
        access_key_id=creds["AccessKeyId"],
        secret_access_key=creds["SecretAccessKey"],
        session_token=creds["SessionToken"],
        expiration=exp,
        assumed_role_arn=response["AssumedRoleUser"]["Arn"],
        assumed_role_id=response["AssumedRoleUser"]["AssumedRoleId"],
    )


def create_boto_session_from_credentials(creds: AssumedCredentials, region: str) -> boto3.Session:
    """Create an isolated boto3.Session bound to temporary STS credentials."""
    return boto3.Session(
        aws_access_key_id=creds.access_key_id,
        aws_secret_access_key=creds.secret_access_key,
        aws_session_token=creds.session_token,
        region_name=region,
    )


def verify_cross_account_connection(
    *,
    role_arn: str,
    region: str,
    external_id: str | None = None,
    duration_seconds: int = 900,
) -> dict[str, Any]:
    """Verify STS AssumeRole and read caller identity without mutating AWS state."""
    creds = assume_cross_account_role(
        role_arn=role_arn,
        region=region,
        external_id=external_id,
        session_name="CloudIAMVerifyConnection",
        duration_seconds=duration_seconds,
    )
    session = create_boto_session_from_credentials(creds, region)
    sts = session.client("sts", config=BOTO_DEFAULT_CONFIG)
    identity = sts.get_caller_identity()
    return {
        "verified": True,
        "account": identity.get("Account"),
        "arn": identity.get("Arn"),
        "expiration": creds.expiration.isoformat(),
    }
