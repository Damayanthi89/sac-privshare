"""Authentication, email verification, and session lifecycle tests."""

from datetime import datetime, timedelta, timezone
import re
import time

from auth.service import _hash_token
from models.database import get_connection
from tests.conftest import create_user_record, extract_csrf, login_client


def _register_user(client, email="newuser@adityatekkali.edu.in", role="student", designation="Student"):
    reg_page = client.get("/register")
    csrf = extract_csrf(reg_page.data)
    return client.post(
        "/register",
        data={
            "csrf_token": csrf,
            "full_name": "Test Student",
            "email": email,
            "password": "Password123",
            "confirm_password": "Password123",
            "organization": "AITAM",
            "department": "CSE",
            "role": role,
            "designation": designation,
        },
        follow_redirects=False,
    )


def test_01_user_registration_and_unverified_block(app, client):
    resp = _register_user(client, email="alice@adityatekkali.edu.in")
    assert resp.status_code == 302
    assert "/verify-notice" in resp.location

    login_resp = login_client(client, "alice@adityatekkali.edu.in", "Password123")
    assert login_resp.status_code == 403


def test_02_duplicate_email_rejection(client):
    resp1 = _register_user(client, email="dup@adityatekkali.edu.in")
    assert resp1.status_code == 302

    resp2 = _register_user(client, email="dup@adityatekkali.edu.in")
    assert resp2.status_code == 409


def test_03_valid_login(app, client):
    create_user_record(app, email="fac@adityatekkali.edu.in", role="faculty", is_verified=1)
    resp = login_client(client, "fac@adityatekkali.edu.in")
    assert resp.status_code == 302
    assert "/dashboard" in resp.location

    dash = client.get("/dashboard")
    assert dash.status_code == 200


def test_04_invalid_password_rejection(app, client):
    create_user_record(app, email="user1@adityatekkali.edu.in", role="student", is_verified=1)
    resp = login_client(client, "user1@adityatekkali.edu.in", "WrongPassword99")
    assert resp.status_code == 401

    with app.app_context():
        conn = get_connection()
        log = conn.execute(
            "SELECT * FROM audit_logs WHERE action = 'LOGIN_FAILURE' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        conn.close()
        assert log is not None
        assert log["status"] == "DENIED"


def test_05_email_verification_and_token_reuse_and_expiry(app, client):
    _register_user(client, email="verifyme@adityatekkali.edu.in")
    notice = client.get("/verify-notice")
    assert notice.status_code == 200
    # Verification link must NOT be exposed in the web UI
    assert b"/verify-email/" not in notice.data
    assert b"adityatekkali.edu.in" in notice.data

    verify_url = app.extensions.get("last_verify_url", "")
    m = re.search(r"(/verify-email/[A-Za-z0-9_-]+)", verify_url)
    assert m is not None
    verify_path = m.group(1)

    v1 = client.get(verify_path, follow_redirects=False)
    assert v1.status_code == 302
    assert "/login" in v1.location

    v2 = client.get(verify_path, follow_redirects=False)
    assert v2.status_code == 400

    login_resp = login_client(client, "verifyme@adityatekkali.edu.in", "Password123")
    assert login_resp.status_code == 302

    create_user_record(app, email="expired@adityatekkali.edu.in", is_verified=0)
    with app.app_context():
        conn = get_connection()
        uid = conn.execute("SELECT id FROM users WHERE email = 'expired@adityatekkali.edu.in'").fetchone()["id"]
        expired_ts = (datetime.now(timezone.utc) - timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S")
        raw_tok = "expired-token-value-1234567890"
        conn.execute(
            "INSERT INTO email_verification_tokens (user_id, token_hash, expires_at) VALUES (?, ?, ?)",
            (uid, _hash_token(raw_tok), expired_ts),
        )
        conn.commit()
        conn.close()

    exp_resp = client.get(f"/verify-email/{raw_tok}")
    assert exp_resp.status_code == 400
    assert b"expired" in exp_resp.data.lower()


def test_06_logout(app, client):
    create_user_record(app, email="logout@adityatekkali.edu.in", is_verified=1)
    login_client(client, "logout@adityatekkali.edu.in")

    dash = client.get("/dashboard")
    csrf = extract_csrf(dash.data)
    out = client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
    assert out.status_code == 302

    after = client.get("/dashboard", follow_redirects=False)
    assert after.status_code == 302
    assert "/login" in after.location


def test_07_expired_session_rejection(app, client):
    create_user_record(app, email="timeout@adityatekkali.edu.in", is_verified=1)
    login_client(client, "timeout@adityatekkali.edu.in")

    with client.session_transaction() as sess:
        sess["last_active"] = time.time() - (app.config["SESSION_TIMEOUT_SECONDS"] + 60)

    resp = client.get("/dashboard", follow_redirects=False)
    assert resp.status_code == 302
    assert "/login" in resp.location


def test_08_password_change_and_resend_rate_limit(app, client):
    create_user_record(app, email="pwchange@adityatekkali.edu.in", password="OldPassword1", is_verified=1)
    login_client(client, "pwchange@adityatekkali.edu.in", "OldPassword1")

    prof = client.get("/profile")
    assert prof.status_code == 200
    csrf = extract_csrf(prof.data)

    bad = client.post(
        "/profile/change-password",
        data={
            "csrf_token": csrf,
            "current_password": "WrongOldPassword1",
            "new_password": "NewPassword2",
            "confirm_password": "NewPassword2",
        },
        follow_redirects=False,
    )
    assert bad.status_code == 302
    assert login_client(client, "pwchange@adityatekkali.edu.in", "OldPassword1").status_code == 302

    csrf = extract_csrf(client.get("/profile").data)
    good = client.post(
        "/profile/change-password",
        data={
            "csrf_token": csrf,
            "current_password": "OldPassword1",
            "new_password": "NewPassword2",
            "confirm_password": "NewPassword2",
        },
        follow_redirects=False,
    )
    assert good.status_code == 302
    assert login_client(client, "pwchange@adityatekkali.edu.in", "OldPassword1").status_code == 401
    assert login_client(client, "pwchange@adityatekkali.edu.in", "NewPassword2").status_code == 302

    create_user_record(app, email="unver_rl@adityatekkali.edu.in", is_verified=0)
    with client.session_transaction() as sess:
        sess.clear()
    csrf = extract_csrf(client.get("/verify-notice").data)
    r1 = client.post("/resend-verification", data={"csrf_token": csrf, "email": "unver_rl@adityatekkali.edu.in"}, follow_redirects=False)
    assert r1.status_code == 302
    r2 = client.post("/resend-verification", data={"csrf_token": csrf, "email": "unver_rl@adityatekkali.edu.in"}, follow_redirects=False)
    assert r2.status_code == 429


def test_09_non_institutional_email_rejected_and_admin_manual_verify(app, client):
    for bad_email in ("fake@gmail.com", "user@example.com", "spoof@eviladityatekkali.edu.in"):
        resp = _register_user(client, email=bad_email)
        assert resp.status_code == 400
        assert b"Only @adityatekkali.edu.in institutional emails are allowed." in resp.data

    # Register valid AITAM email (case-insensitive) -> unverified until admin approves
    ok_resp = _register_user(client, email="23A51A0547@ADITYATEKKALI.EDU.IN")
    assert ok_resp.status_code == 302

    assert login_client(client, "23a51a0547@adityatekkali.edu.in", "Password123").status_code == 403

    create_user_record(app, email="admin@adityatekkali.edu.in", role="admin", organization="AITAM", department="Administration")
    login_client(client, "admin@adityatekkali.edu.in")
    admin_html = client.get("/admin/")
    assert admin_html.status_code == 200
    assert b"Verify" in admin_html.data

    with app.app_context():
        conn = get_connection()
        stu_id = conn.execute(
            "SELECT id FROM users WHERE email = '23a51a0547@adityatekkali.edu.in'"
        ).fetchone()["id"]
        conn.close()

    csrf = extract_csrf(admin_html.data)
    verify_resp = client.post(
        f"/admin/users/{stu_id}/verify",
        data={"csrf_token": csrf},
        follow_redirects=False,
    )
    assert verify_resp.status_code == 302

    # Now student login succeeds
    assert login_client(client, "23a51a0547@adityatekkali.edu.in", "Password123").status_code == 302


def test_10_brevo_http_email_delivery_and_error_handling(app, client, monkeypatch, caplog):
    import json
    import urllib.error
    import urllib.request

    captured = []

    class _FakeResp:
        status = 201

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(req, timeout=15):
        captured.append(req)
        return _FakeResp()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    app.config["BREVO_API_KEY"] = "xkeysib-test-key"
    app.config["BREVO_SENDER_EMAIL"] = "noreply@adityatekkali.edu.in"
    app.config["BREVO_SENDER_NAME"] = "PrivShare AITAM"
    app.config["TESTING"] = False

    resp = _register_user(client, email="brevo.student@adityatekkali.edu.in")
    assert resp.status_code == 302
    assert "/verify-notice" in resp.location
    assert len(captured) == 1

    req = captured[0]
    assert req.full_url == "https://api.brevo.com/v3/smtp/email"
    assert req.get_method() == "POST"
    hdrs = {k.lower(): v for k, v in req.header_items()}
    assert hdrs["accept"] == "application/json"
    assert hdrs["api-key"] == "xkeysib-test-key"
    assert hdrs["content-type"] == "application/json"

    body = json.loads(req.data.decode("utf-8"))
    assert body["sender"] == {"name": "PrivShare AITAM", "email": "noreply@adityatekkali.edu.in"}
    assert body["to"][0]["email"] == "brevo.student@adityatekkali.edu.in"
    assert "verify" in body["subject"].lower()
    assert "/verify-email/" in body["htmlContent"]

    # Non-2xx Brevo error should log a warning without crashing registration
    def fake_urlopen_fail(req, timeout=15):
        raise urllib.error.HTTPError(
            req.full_url, 401, "Unauthorized", {}, None
        )

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen_fail)
    caplog.clear()
    resp_fail = _register_user(client, email="brevo.fail@adityatekkali.edu.in")
    assert resp_fail.status_code == 302
    assert "/verify-notice" in resp_fail.location
    assert any("Brevo email API returned HTTP 401" in r.message for r in caplog.records)
