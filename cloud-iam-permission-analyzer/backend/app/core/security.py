"""Cryptographic primitives: Argon2id password hashing, JWT tokens, TOTP MFA, field encryption."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken

from app.core.config import get_settings
from app.core.exceptions import AuthenticationError

_password_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against an Argon2id hash."""
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    try:
        return _password_hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


def hash_token(raw_token: str) -> str:
    """Return SHA-256 hex digest of an opaque token for safe DB storage."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_opaque_token(nbytes: int = 32) -> str:
    """Generate a cryptographically secure URL-safe token."""
    return secrets.token_urlsafe(nbytes)


def _derive_fernet_key(raw_key: str) -> bytes:
    """Derive a valid 32-byte URL-safe base64 Fernet key from config secret."""
    try:
        decoded = base64.urlsafe_b64decode(raw_key.encode("utf-8"))
        if len(decoded) == 32:
            return raw_key.encode("utf-8")
    except Exception:
        pass
    digest = hashlib.sha256(raw_key.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def encrypt_field(plaintext: str) -> str:
    """Encrypt sensitive metadata fields (e.g., External IDs, MFA secrets) at rest."""
    settings = get_settings()
    fernet = Fernet(_derive_fernet_key(settings.field_encryption_key))
    return fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_field(ciphertext: str) -> str:
    """Decrypt a Fernet-encrypted field value."""
    settings = get_settings()
    fernet = Fernet(_derive_fernet_key(settings.field_encryption_key))
    try:
        return fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise AuthenticationError("Unable to decrypt protected field.") from exc


def create_access_token(
    subject: str,
    tenant_id: str,
    roles: list[str],
    session_id: str,
    expires_minutes: int | None = None,
) -> tuple[str, str, datetime]:
    """Create a short-lived signed JWT access token. Returns (token, jti, expires_at)."""
    settings = get_settings()
    now = utcnow()
    jti = str(uuid.uuid4())
    exp = now + timedelta(minutes=expires_minutes or settings.access_token_expire_minutes)
    payload: dict[str, Any] = {
        "sub": subject,
        "tid": tenant_id,
        "roles": roles,
        "sid": session_id,
        "jti": jti,
        "type": "access",
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    token = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    return token, jti, exp


def create_refresh_token(
    subject: str,
    tenant_id: str,
    session_id: str,
    expires_days: int | None = None,
) -> tuple[str, str, datetime]:
    """Create a signed JWT refresh token with unique jti for rotation."""
    settings = get_settings()
    now = utcnow()
    jti = str(uuid.uuid4())
    exp = now + timedelta(days=expires_days or settings.refresh_token_expire_days)
    payload: dict[str, Any] = {
        "sub": subject,
        "tid": tenant_id,
        "sid": session_id,
        "jti": jti,
        "type": "refresh",
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    token = jwt.encode(payload, settings.jwt_refresh_secret_key, algorithm=settings.jwt_algorithm)
    return token, jti, exp


def decode_access_token(token: str) -> dict[str, Any]:
    settings = get_settings()
    try:
        payload = jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm])
    except jwt.PyJWTError as exc:
        raise AuthenticationError("Invalid or expired access token.") from exc
    if payload.get("type") != "access":
        raise AuthenticationError("Invalid token type.")
    return payload


def decode_refresh_token(token: str) -> dict[str, Any]:
    settings = get_settings()
    try:
        payload = jwt.decode(token, settings.jwt_refresh_secret_key, algorithms=[settings.jwt_algorithm])
    except jwt.PyJWTError as exc:
        raise AuthenticationError("Invalid or expired refresh token.") from exc
    if payload.get("type") != "refresh":
        raise AuthenticationError("Invalid token type.")
    return payload


# Pure-stdlib RFC 6238 TOTP MFA (no extra native dependency needed)
def generate_totp_secret() -> str:
    """Generate a base32-encoded 160-bit TOTP secret."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _totp_code(secret_b32: str, counter: int, digits: int = 6) -> str:
    padding = "=" * ((8 - len(secret_b32) % 8) % 8)
    key = base64.b32decode(secret_b32.upper() + padding, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code_int).zfill(digits)


def current_totp_code(secret_b32: str, step: int = 30, digits: int = 6) -> str:
    return _totp_code(secret_b32, int(time.time() // step), digits)


def verify_totp_code(secret_b32: str, code: str, window: int = 1, step: int = 30) -> bool:
    if not code or not code.isdigit() or len(code) != 6:
        return False
    current_counter = int(time.time() // step)
    for delta in range(-window, window + 1):
        expected = _totp_code(secret_b32, current_counter + delta)
        if hmac.compare_digest(expected, code):
            return True
    return False


def build_totp_uri(secret_b32: str, account_email: str, issuer: str = "Cloud IAM Permission Analyzer") -> str:
    label = quote(f"{issuer}:{account_email}")
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}&digits=6&period=30"


def sign_interservice_payload(payload_bytes: bytes, timestamp: str | None = None) -> tuple[str, str]:
    """HMAC-SHA256 signature for authenticated inter-service communication (OWASP ASI07)."""
    settings = get_settings()
    ts = timestamp or str(int(time.time()))
    message = ts.encode("utf-8") + b"." + payload_bytes
    sig = hmac.new(settings.service_signing_secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
    return ts, sig


def verify_interservice_signature(
    payload_bytes: bytes,
    timestamp: str,
    signature: str,
    max_skew_seconds: int = 300,
) -> bool:
    """Verify HMAC-SHA256 signature and timestamp freshness (OWASP ASI07)."""
    try:
        ts_int = int(timestamp)
    except ValueError:
        return False
    if abs(int(time.time()) - ts_int) > max_skew_seconds:
        return False
    _, expected = sign_interservice_payload(payload_bytes, timestamp)
    return hmac.compare_digest(expected, signature)
