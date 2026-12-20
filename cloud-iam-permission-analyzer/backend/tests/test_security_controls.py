"""Security control regression tests: headers, SQLi resilience, CSV injection, secret redaction."""

from __future__ import annotations

from app.audit.service import sanitize_audit_details
from app.core.security import sign_interservice_payload, verify_interservice_signature
from app.reports.generator import sanitize_csv_cell
from tests.conftest import auth_headers, register_user

STRONG_PW = "Secur3!Passw0rd#2026"


def test_security_headers_and_request_id(client):
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("X-Request-ID") is not None


def test_sqli_parameter_safety_in_search(client):
    admin = register_user(client, "sqli@sec.com", STRONG_PW, "SQLi Tester", "SecTest Org")
    headers = auth_headers(admin["access_token"])
    resp = client.get("/api/v1/findings?search=' OR '1'='1", headers=headers)
    assert resp.status_code == 200
    assert resp.json()["total"] == 0


def test_csv_formula_injection_sanitized():
    assert sanitize_csv_cell("=CMD|' /C calc'!A0").startswith("'")
    assert sanitize_csv_cell("+1+2").startswith("'")
    assert sanitize_csv_cell("-danger").startswith("'")
    assert sanitize_csv_cell("@SUM(A1)").startswith("'")
    assert sanitize_csv_cell("safe_value") == "safe_value"


def test_audit_secret_redaction():
    dirty = {
        "aws_account_id": "123456789012",
        "password": "SuperSecretPassword!",
        "external_id": "secret-external-id-999",
        "note": "leaked AKIAIOSFODNN7EXAMPLE in message",
    }
    clean = sanitize_audit_details(dirty)
    assert clean["password"] == "[REDACTED]"
    assert clean["external_id"] == "[REDACTED]"
    assert "AKIAIOSFODNN7EXAMPLE" not in clean["note"]


def test_interservice_hmac_signing_asi07():
    payload = b'{"action":"scan","account":"123456789012"}'
    ts, sig = sign_interservice_payload(payload)
    assert verify_interservice_signature(payload, ts, sig) is True
    assert verify_interservice_signature(b"tampered", ts, sig) is False
