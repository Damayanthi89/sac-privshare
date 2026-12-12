"""Authentication, email verification, and session lifecycle tests."""

from datetime import datetime, timedelta, timezone
import re
import time

from auth.service import _hash_token
from models.database import get_connection
from tests.conftest import create_user_record, extract_csrf, login_client


def _register_user(client, email="newuser@college.edu", role="student", designation="Student"):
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
            "organization": "A",
            "department": "CSE",
            "role": role,
            "designation": designation,
        },
        follow_redirects=False,
    )


def test_01_user_registration_and_unverified_block(app, client):
    resp = _register_user(client, email="alice@college.edu")
    assert resp.status_code == 302
    assert "/verify-notice" in resp.location

    login_resp = login_client(client, "alice@college.edu", "Password123")
    assert login_resp.status_code == 403


def test_02_duplicate_email_rejection(client):
    resp1 = _register_user(client, email="dup@college.edu")
    assert resp1.status_code == 302

    resp2 = _register_user(client, email="dup@college.edu")
    assert resp2.status_code == 409


def test_03_valid_login(app, client):
    create_user_record(app, email="fac@college.edu", role="faculty", is_verified=1)
    resp = login_client(client, "fac@college.edu")
    assert resp.status_code == 302
    assert "/dashboard" in resp.location

    dash = client.get("/dashboard")
    assert dash.status_code == 200


def test_04_invalid_password_rejection(app, client):
    create_user_record(app, email="user1@college.edu", role="student", is_verified=1)
    resp = login_client(client, "user1@college.edu", "WrongPassword99")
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
    _register_user(client, email="verifyme@college.edu")
    notice = client.get("/verify-notice")
    assert notice.status_code == 200

    m = re.search(r"(/verify-email/[A-Za-z0-9_-]+)", notice.data.decode("utf-8"))
    assert m is not None
    verify_path = m.group(1)

    v1 = client.get(verify_path, follow_redirects=False)
    assert v1.status_code == 302
    assert "/login" in v1.location

    v2 = client.get(verify_path, follow_redirects=False)
    assert v2.status_code == 400

    login_resp = login_client(client, "verifyme@college.edu", "Password123")
    assert login_resp.status_code == 302

    create_user_record(app, email="expired@college.edu", is_verified=0)
    with app.app_context():
        conn = get_connection()
        uid = conn.execute("SELECT id FROM users WHERE email = 'expired@college.edu'").fetchone()["id"]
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
    create_user_record(app, email="logout@college.edu", is_verified=1)
    login_client(client, "logout@college.edu")

    dash = client.get("/dashboard")
    csrf = extract_csrf(dash.data)
    out = client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
    assert out.status_code == 302

    after = client.get("/dashboard", follow_redirects=False)
    assert after.status_code == 302
    assert "/login" in after.location


def test_07_expired_session_rejection(app, client):
    create_user_record(app, email="timeout@college.edu", is_verified=1)
    login_client(client, "timeout@college.edu")

    with client.session_transaction() as sess:
        sess["last_active"] = time.time() - (app.config["SESSION_TIMEOUT_SECONDS"] + 60)

    resp = client.get("/dashboard", follow_redirects=False)
    assert resp.status_code == 302
    assert "/login" in resp.location


def test_08_password_change_and_resend_rate_limit(app, client):
    create_user_record(app, email="pwchange@college.edu", password="OldPassword1", is_verified=1)
    login_client(client, "pwchange@college.edu", "OldPassword1")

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
    assert login_client(client, "pwchange@college.edu", "OldPassword1").status_code == 302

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
    assert login_client(client, "pwchange@college.edu", "OldPassword1").status_code == 401
    assert login_client(client, "pwchange@college.edu", "NewPassword2").status_code == 302

    create_user_record(app, email="unver_rl@college.edu", is_verified=0)
    with client.session_transaction() as sess:
        sess.clear()
    csrf = extract_csrf(client.get("/verify-notice").data)
    r1 = client.post("/resend-verification", data={"csrf_token": csrf, "email": "unver_rl@college.edu"}, follow_redirects=False)
    assert r1.status_code == 302
    r2 = client.post("/resend-verification", data={"csrf_token": csrf, "email": "unver_rl@college.edu"}, follow_redirects=False)
    assert r2.status_code == 429
