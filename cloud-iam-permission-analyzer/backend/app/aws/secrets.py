"""Secret management abstraction using AWS Secrets Manager or encrypted local storage."""

from __future__ import annotations

import json
import logging

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from app.core.config import get_settings
from app.core.exceptions import ExternalServiceError
from app.core.security import decrypt_field, encrypt_field

logger = logging.getLogger(__name__)

_BOTO_CONFIG = Config(
    retries={"total_max_attempts": 2, "mode": "adaptive"},
    connect_timeout=5,
    read_timeout=10,
)


def store_connection_external_id(account_id: str, external_id: str) -> tuple[str | None, str | None]:
    """Store cross-account External ID securely. Returns (encrypted_value, secret_ref)."""
    settings = get_settings()
    if settings.aws_secrets_manager_enabled:
        secret_name = f"{settings.aws_secrets_manager_prefix}accounts/{account_id}/external-id"
        client = boto3.client("secretsmanager", region_name=settings.aws_default_region, config=_BOTO_CONFIG)
        payload = json.dumps({"external_id": external_id})
        try:
            try:
                client.put_secret_value(SecretId=secret_name, SecretString=payload)
            except client.exceptions.ResourceNotFoundException:
                client.create_secret(
                    Name=secret_name,
                    Description=f"External ID for Cloud IAM Permission Analyzer account {account_id}",
                    SecretString=payload,
                )
            return None, secret_name
        except (ClientError, BotoCoreError) as exc:
            logger.error("Secrets Manager write failed for account %s: %s", account_id, type(exc).__name__)
            raise ExternalServiceError("Unable to store connection secret in AWS Secrets Manager.") from exc

    return encrypt_field(external_id), None


def retrieve_connection_external_id(encrypted_value: str | None, secret_ref: str | None) -> str | None:
    """Retrieve decrypted cross-account External ID from Secrets Manager or encrypted field."""
    settings = get_settings()
    if secret_ref and settings.aws_secrets_manager_enabled:
        client = boto3.client("secretsmanager", region_name=settings.aws_default_region, config=_BOTO_CONFIG)
        try:
            response = client.get_secret_value(SecretId=secret_ref)
            data = json.loads(response.get("SecretString", "{}"))
            return data.get("external_id")
        except (ClientError, BotoCoreError, json.JSONDecodeError) as exc:
            logger.error("Secrets Manager read failed for %s: %s", secret_ref, type(exc).__name__)
            raise ExternalServiceError("Unable to retrieve connection secret from AWS Secrets Manager.") from exc
    if encrypted_value:
        return decrypt_field(encrypted_value)
    return None
