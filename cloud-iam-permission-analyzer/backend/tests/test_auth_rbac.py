"""Authentication, refresh rotation, MFA, lockout, RBAC, and multi-tenant isolation tests."""

from __future__ import annotations

from app.core.security import current_totp_code
from tests.conftest import auth_headers, register_user

STRONG_PW = "Secur3!Passw0rd#2026"


def test_register_login_me_and_refresh_rotation(client):
    reg = register_user(client, "admin@acme.com", STRONG_PW, "Alice Admin", "Acme Security")
    assert "ADMIN" in reg["user"]["roles"]
    access = reg["access_token"]
    refresh = reg["refresh_token"]

    me_resp = client.get("/api/v1/auth/me", headers=auth_headers(access))
    assert me_resp.status_code == 200
    assert me_resp.json()["email"] == "admin@acme.com"

    # Rotate refresh token
    ref_resp = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh})
    assert ref_resp.status_code == 200
    new_refresh = ref_resp.json()["refresh_token"]
    assert new_refresh != refresh

    # Replay old refresh token must fail and revoke session
    replay_resp = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh})
    assert replay_resp.status_code == 401

    # Revoked session invalidates access token too
    revoked_me = client.get("/api/v1/auth/me", headers=auth_headers(access))
    assert revoked_me.status_code == 401


def test_mfa_setup_enable_and_login(client):
    reg = register_user(client, "mfa@acme.com", STRONG_PW, "MFA User", "MFA Org")
    headers = auth_headers(reg["access_token"])

    setup = client.post("/api/v1/auth/mfa/setup", headers=headers)
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    code = current_totp_code(secret)

    enable = client.post("/api/v1/auth/mfa/enable", headers=headers, json={"code": code})
    assert enable.status_code == 200

    # Login without code must fail
    no_code = client.post("/api/v1/auth/login", json={"email": "mfa@acme.com", "password": STRONG_PW})
    assert no_code.status_code == 401

    # Login with valid code succeeds
    ok = client.post("/api/v1/auth/login", json={"email": "mfa@acme.com", "password": STRONG_PW, "totp_code": current_totp_code(secret)})
    assert ok.status_code == 200


def test_account_lockout_after_failed_attempts(client):
    register_user(client, "lock@acme.com", STRONG_PW, "Lock User", "Lock Org")
    for _ in range(5):
        r = client.post("/api/v1/auth/login", json={"email": "lock@acme.com", "password": "WrongPassword!123"})
        assert r.status_code == 401
    # Even valid password is blocked while locked
    locked = client.post("/api/v1/auth/login", json={"email": "lock@acme.com", "password": STRONG_PW})
    assert locked.status_code == 401
    assert "locked" in locked.json()["error"]["message"].lower()


def test_rbac_enforcement_and_tenant_isolation(client):
    admin = register_user(client, "admin1@org1.com", STRONG_PW, "Admin One", "Org One")
    emp = register_user(client, "emp1@org1.com", STRONG_PW, "Emp One", "Org One")
    other_admin = register_user(client, "admin2@org2.com", STRONG_PW, "Admin Two", "Org Two")

    # Employee cannot create AWS accounts or list audit logs
    assert client.post(
        "/api/v1/aws/accounts",
        headers=auth_headers(emp["access_token"]),
        json={"account_name": "Prod", "aws_account_id": "123456789012", "region": "us-east-1"},
    ).status_code == 403
    assert client.get("/api/v1/audit-logs", headers=auth_headers(emp["access_token"])).status_code == 403

    # Admin Org1 creates AWS account
    acct_resp = client.post(
        "/api/v1/aws/accounts",
        headers=auth_headers(admin["access_token"]),
        json={"account_name": "Org1 Prod", "aws_account_id": "123456789012", "region": "us-east-1"},
    )
    assert acct_resp.status_code == 201
    acct_id = acct_resp.json()["id"]

    # Admin Org2 cannot see or delete Org1 account (IDOR & tenant isolation test)
    org2_accts = client.get("/api/v1/aws/accounts", headers=auth_headers(other_admin["access_token"]))
    assert org2_accts.status_code == 200
    assert len(org2_accts.json()) == 0
    assert client.delete(f"/api/v1/aws/accounts/{acct_id}", headers=auth_headers(other_admin["access_token"])).status_code == 404
