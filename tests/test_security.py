"""Security hardening tests: file checks, traversal, CSRF, headers, rate limit, SQLi, XSS."""

from io import BytesIO
from security.validators import ValidationError, safe_resolve_under
from tests.conftest import create_user_record, extract_csrf, login_client


def test_01_invalid_file_uploads_rejected(app, client):
    create_user_record(app, email="sec_fac@college.edu", role="faculty")
    login_client(client, "sec_fac@college.edu")
    csrf = extract_csrf(client.get("/upload").data)

    r1 = client.post(
        "/upload",
        data={
            "csrf_token": csrf,
            "policy_mode": "custom",
            "access_policy": "organization_a and department_cse and role_faculty",
            "file": (BytesIO(b"MZbinary"), "malware.exe"),
        },
        content_type="multipart/form-data",
    )
    assert r1.status_code == 400

    r2 = client.post(
        "/upload",
        data={
            "csrf_token": csrf,
            "policy_mode": "custom",
            "access_policy": "organization_a and department_cse and role_faculty",
            "file": (BytesIO(b"MZ\x90\x00fake_pdf"), "spoof.pdf"),
        },
        content_type="multipart/form-data",
    )
    assert r2.status_code == 400


def test_02_oversized_file_rejected(app, client):
    create_user_record(app, email="big_fac@college.edu", role="faculty")
    login_client(client, "big_fac@college.edu")
    csrf = extract_csrf(client.get("/upload").data)

    oversized = b"A" * (app.config["MAX_UPLOAD_SIZE"] + 512)
    resp = client.post(
        "/upload",
        data={
            "csrf_token": csrf,
            "policy_mode": "custom",
            "access_policy": "organization_a and department_cse and role_faculty",
            "file": (BytesIO(oversized), "huge.txt"),
        },
        content_type="multipart/form-data",
    )
    assert resp.status_code == 413


def test_03_path_traversal_attempts_blocked(app, client):
    create_user_record(app, email="pt_fac@college.edu", role="faculty")
    login_client(client, "pt_fac@college.edu")
    csrf = extract_csrf(client.get("/upload").data)

    resp = client.post(
        "/upload",
        data={
            "csrf_token": csrf,
            "policy_mode": "custom",
            "access_policy": "organization_a and department_cse and role_faculty",
            "file": (BytesIO(b"hello"), "../../etc/passwd.txt"),
        },
        content_type="multipart/form-data",
    )
    assert resp.status_code == 400

    try:
        safe_resolve_under(app.config["ENCRYPTED_FOLDER"], "/etc/passwd")
        assert False, "Expected ValidationError for path traversal escape"
    except ValidationError:
        pass


def test_04_csrf_validation_enforced(app, client):
    create_user_record(app, email="csrf_u@college.edu", role="student")
    resp = client.post(
        "/login",
        data={"email": "csrf_u@college.edu", "password": "StrongPass1!"},
    )
    assert resp.status_code == 400


def test_05_session_and_security_headers(app, client):
    create_user_record(app, email="hdr@college.edu", role="student")
    login_resp = login_client(client, "hdr@college.edu")
    set_cookie = login_resp.headers.get("Set-Cookie", "")
    assert "HttpOnly" in set_cookie
    assert "SameSite=Lax" in set_cookie

    dash = client.get("/dashboard")
    assert dash.headers.get("X-Content-Type-Options") == "nosniff"
    assert dash.headers.get("X-Frame-Options") == "SAMEORIGIN"
    assert "Content-Security-Policy" in dash.headers
    assert "no-store" in dash.headers.get("Cache-Control", "")


def test_06_login_rate_limiting(app, client):
    create_user_record(app, email="rl@college.edu", role="student")
    for _ in range(app.config["LOGIN_RATE_LIMIT_ATTEMPTS"]):
        r = login_client(client, "rl@college.edu", "WrongPass99")
        assert r.status_code == 401

    blocked = login_client(client, "rl@college.edu", "WrongPass99")
    assert blocked.status_code == 429


def test_07_sql_injection_attempts_rejected(app, client):
    create_user_record(app, email="sqli@college.edu", role="admin")
    resp = login_client(client, "' OR '1'='1", "anything")
    assert resp.status_code == 401


def test_08_xss_input_handling_escaped(app, client):
    xss_name = "<script>alert('xss')</script>"
    create_user_record(app, email="xss@college.edu", role="student", full_name=xss_name)
    login_client(client, "xss@college.edu")
    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert b"<script>alert('xss')</script>" not in dash.data
    assert b"&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in dash.data


def test_09_unauthorized_api_and_static_encrypted_blocked(app, client):
    r = client.post("/api/validate-policy", json={"policy": "organization_a and role_faculty"})
    assert r.status_code in (400, 401)

    assert client.get("/encrypted/nonexistent.abe").status_code == 404
    assert client.get("/keys/abe_parameters.bin").status_code == 404


def test_10_health_endpoint_fast_ok(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok"}
