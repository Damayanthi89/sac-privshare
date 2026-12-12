"""Pytest fixtures providing isolated temp DB, encrypted storage, and Flask test client."""

import os
import re
import sys

import pytest
from werkzeug.security import generate_password_hash

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("PRIVSHARE_SECRET_KEY", "test-only-ephemeral-secret-key-for-pytest-32bytes")

from access_control.attributes import sync_user_attributes
from app import create_app
from config import TestingConfig
from encryption.cpabe_service import _service_cache, get_cpabe_service
from models.database import get_connection
from security.rate_limit import rate_limiter


@pytest.fixture(autouse=True)
def reset_rate_limiter_and_crypto_cache():
    rate_limiter.reset()
    _service_cache.clear()
    yield
    rate_limiter.reset()
    _service_cache.clear()


@pytest.fixture
def app(tmp_path):
    db_path = str(tmp_path / "test_privshare.db")
    enc_dir = str(tmp_path / "encrypted")
    key_dir = str(tmp_path / "keys")

    test_app = create_app(
        TestingConfig,
        config_overrides={
            "SECRET_KEY": "pytest-secret-key-do-not-use-in-prod",
            "DATABASE_PATH": db_path,
            "ENCRYPTED_FOLDER": enc_dir,
            "KEY_FOLDER": key_dir,
            "MAX_UPLOAD_SIZE": 64 * 1024,
            "MAX_CONTENT_LENGTH": 128 * 1024,
            "LOGIN_RATE_LIMIT_ATTEMPTS": 5,
            "LOGIN_RATE_LIMIT_WINDOW": 300,
        },
    )
    yield test_app


@pytest.fixture
def client(app):
    return app.test_client()


def extract_csrf(html_bytes: bytes) -> str:
    html = html_bytes.decode("utf-8", errors="ignore")
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    if match:
        return match.group(1)
    meta = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]+)"', html)
    if meta:
        return meta.group(1)
    raise AssertionError("CSRF token not found in HTML response")


def create_user_record(
    app,
    *,
    email: str,
    password: str = "StrongPass1!",
    role: str = "student",
    organization: str = "A",
    department: str = "CSE",
    designation: str = "",
    full_name: str = "Test User",
    is_verified: int = 1,
    is_active: int = 1,
) -> dict:
    username = email.split("@")[0]
    with app.app_context():
        conn = get_connection()
        try:
            cur = conn.execute(
                """
                INSERT INTO users
                (username, full_name, email, password_hash, role, organization, department, designation, is_verified, is_active)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    username,
                    full_name,
                    email.lower(),
                    generate_password_hash(password),
                    role,
                    organization,
                    department,
                    designation or role.title(),
                    is_verified,
                    is_active,
                ),
            )
            uid = cur.lastrowid
            attrs = sync_user_attributes(
                uid,
                organization,
                department,
                role,
                designation or role.title(),
                conn=conn,
            )
            conn.commit()
            user = dict(conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone())
        finally:
            conn.close()

        cpabe = get_cpabe_service(app.config["KEY_FOLDER"], app.config["PAIRING_GROUP"])
        cpabe.regenerate_user_key(uid, attrs)
        return user


def login_client(client, email: str, password: str = "StrongPass1!"):
    with client.session_transaction() as sess:
        sess.clear()
    resp = client.get("/login")
    token = extract_csrf(resp.data)
    return client.post(
        "/login",
        data={"csrf_token": token, "email": email, "password": password},
        follow_redirects=False,
    )
