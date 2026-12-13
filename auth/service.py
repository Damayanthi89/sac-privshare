"""Authentication, registration, password management, and college email verification."""

from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
import hashlib
import logging
import secrets
import smtplib
import sqlite3

from flask import current_app, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from access_control.attributes import (
    AITAM_ACADEMIC_BRANCHES,
    get_user_attribute_tokens,
    sync_user_attributes,
)
from audit.logger import log_event
from encryption.cpabe_service import get_cpabe_service
from models.database import get_connection
from security.validators import (
    ValidationError,
    sanitize_text,
    validate_email,
    validate_org_or_dept,
    validate_password_strength,
)

logger = logging.getLogger(__name__)


class AuthError(Exception):
    """Domain error raised during authentication or verification flows."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _format_ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _parse_ts(ts_val) -> datetime:
    if isinstance(ts_val, datetime):
        return ts_val if ts_val.tzinfo else ts_val.replace(tzinfo=timezone.utc)
    return datetime.strptime(str(ts_val), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)


def _generate_unique_username(conn: sqlite3.Connection, email: str) -> str:
    base = email.split("@", 1)[0].lower()
    base = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in base)[:30] or "user"
    candidate = base
    suffix = 1
    while conn.execute("SELECT 1 FROM users WHERE username = ?", (candidate,)).fetchone():
        candidate = f"{base}_{suffix}"
        suffix += 1
    return candidate


def send_verification_email(recipient_email: str, full_name: str, verify_url: str) -> tuple[bool, str]:
    """Send verification link via SMTP or simulate locally when MAIL_DEV_MODE=true."""
    dev_mode = current_app.config.get("MAIL_DEV_MODE", True)
    mail_server = current_app.config.get("MAIL_SERVER", "")
    mail_username = current_app.config.get("MAIL_USERNAME", "")
    mail_password = current_app.config.get("MAIL_PASSWORD", "")

    if dev_mode or not mail_server:
        logger.info("DEV EMAIL VERIFICATION for %s -> %s", recipient_email, verify_url)
        return True, "dev"

    msg = EmailMessage()
    msg["Subject"] = "Verify your PrivShare college email address"
    msg["From"] = current_app.config.get("MAIL_DEFAULT_SENDER", "noreply@privshare.local")
    msg["To"] = recipient_email
    msg.set_content(
        f"Hello {full_name},\n\n"
        "Please verify your PrivShare college email address by opening the link below:\n"
        f"{verify_url}\n\n"
        "This link expires automatically and can only be used once.\n"
    )

    port = int(current_app.config.get("MAIL_PORT", 587))
    use_ssl = bool(current_app.config.get("MAIL_USE_SSL", False))
    use_tls = bool(current_app.config.get("MAIL_USE_TLS", True))

    try:
        if use_ssl:
            with smtplib.SMTP_SSL(mail_server, port, timeout=15) as server:
                if mail_username and mail_password:
                    server.login(mail_username, mail_password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(mail_server, port, timeout=15) as server:
                if use_tls:
                    server.starttls()
                if mail_username and mail_password:
                    server.login(mail_username, mail_password)
                server.send_message(msg)
        return True, "smtp"
    except Exception as exc:
        logger.error("SMTP delivery error for %s: %s", recipient_email, exc)
        return False, "error"


def create_verification_token(user_id: int, conn: sqlite3.Connection | None = None) -> str:
    """Create a single-use expiring verification token and invalidate prior unused tokens."""
    own_conn = conn is None
    if own_conn:
        conn = get_connection()

    try:
        expiry_secs = int(current_app.config.get("EMAIL_VERIFICATION_EXPIRY_SECONDS", 3600))
        raw_token = secrets.token_urlsafe(32)
        token_hash = _hash_token(raw_token)
        expires_at = _format_ts(_utc_now() + timedelta(seconds=expiry_secs))

        conn.execute(
            "UPDATE email_verification_tokens SET used_at = CURRENT_TIMESTAMP WHERE user_id = ? AND used_at IS NULL",
            (user_id,),
        )
        conn.execute(
            "INSERT INTO email_verification_tokens (user_id, token_hash, expires_at) VALUES (?, ?, ?)",
            (user_id, token_hash, expires_at),
        )
        if own_conn:
            conn.commit()
        return raw_token
    finally:
        if own_conn:
            conn.close()


def register_new_user(
    *,
    full_name: str,
    email: str,
    password: str,
    confirm_password: str,
    organization: str = "AITAM",
    department: str = "CSE",
    role: str = "student",
    designation: str = "",
) -> tuple[dict, str]:
    full_name_clean = sanitize_text(full_name, max_length=100)
    if len(full_name_clean) < 2:
        raise AuthError("Full name must be at least 2 characters.", 400)

    allowed_domains = current_app.config.get("ALLOWED_EMAIL_DOMAINS") or ["adityatekkali.edu.in"]
    try:
        email_clean = validate_email(email)
        domain = email_clean.rsplit("@", 1)[1]
        if domain not in {d.lower() for d in allowed_domains}:
            raise AuthError(
                "Only @adityatekkali.edu.in institutional emails are allowed.",
                400,
            )
        validate_password_strength(password)
        branch_map = {b.upper(): b for b in AITAM_ACADEMIC_BRANCHES}
        dept_key = sanitize_text(department, max_length=50).upper()
        if dept_key not in branch_map:
            raise AuthError(
                f"Please select a valid AITAM branch ({', '.join(AITAM_ACADEMIC_BRANCHES)}).",
                400,
            )
        dept_clean = branch_map[dept_key]
    except ValidationError as exc:
        raise AuthError(str(exc), 400) from exc

    if password != confirm_password:
        raise AuthError("Password and confirm password do not match.", 400)

    # Public self-registration is strictly locked to Organization=AITAM and Role=Student.
    # Only an authenticated Admin (/admin/) can elevate a user to Faculty/HOD/Admin.
    org_clean = "AITAM"
    role_clean = "student"
    desig_clean = "Student"
    requested_role = (role or "").strip().lower()
    requested_desig = sanitize_text(designation, max_length=50)
    attempted_escalation = (
        (requested_role and requested_role != "student")
        or (requested_desig and requested_desig.lower() not in {"", "student"})
    )

    conn = get_connection()
    try:
        existing = conn.execute(
            "SELECT id FROM users WHERE LOWER(email) = ?",
            (email_clean,),
        ).fetchone()
        if existing:
            raise AuthError("An account with this email address already exists.", 409)

        username = _generate_unique_username(conn, email_clean)
        password_hash = generate_password_hash(password)

        cursor = conn.execute(
            """
            INSERT INTO users
            (username, full_name, email, password_hash, role, organization, department, designation, is_verified, is_active)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 1)
            """,
            (
                username,
                full_name_clean,
                email_clean,
                password_hash,
                role_clean,
                org_clean,
                dept_clean,
                desig_clean,
            ),
        )
        user_id = cursor.lastrowid
        sync_user_attributes(
            user_id,
            org_clean,
            dept_clean,
            role_clean,
            desig_clean,
            assigned_by=None,
            conn=conn,
        )
        raw_token = create_verification_token(user_id, conn=conn)
        conn.commit()
        user_dict = dict(conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone())
    finally:
        conn.close()

    cpabe_service = get_cpabe_service(
        key_folder=current_app.config["KEY_FOLDER"],
        pairing_group=current_app.config["PAIRING_GROUP"],
    )
    attrs = get_user_attribute_tokens(user_dict)
    cpabe_service.regenerate_user_key(user_dict["id"], attrs)

    verify_url = url_for("auth.verify_email", token=raw_token, _external=True)
    sent, mode = send_verification_email(email_clean, full_name_clean, verify_url)

    escalation_note = " (non-student form input overridden)" if attempted_escalation else ""
    log_event(
        user_dict["id"],
        "REGISTER",
        details=f"Registered ({role_clean}, {org_clean}/{dept_clean}){escalation_note}; verification via {mode}",
        status="SUCCESS" if sent else "WARNING",
    )
    return user_dict, verify_url


def verify_email_token(raw_token: str) -> dict:
    if not raw_token or len(raw_token) < 16:
        raise AuthError("Invalid verification token.", 400)

    token_hash = _hash_token(raw_token.strip())
    conn = get_connection()
    try:
        row = conn.execute(
            """
            SELECT t.*, u.email, u.full_name, u.is_verified
            FROM email_verification_tokens t
            JOIN users u ON t.user_id = u.id
            WHERE t.token_hash = ?
            """,
            (token_hash,),
        ).fetchone()

        if not row:
            log_event(
                None,
                "EMAIL_VERIFICATION_FAILED",
                details="Invalid verification token",
                status="DENIED",
            )
            raise AuthError("Verification link is invalid.", 400)

        if row["used_at"] is not None:
            log_event(
                row["user_id"],
                "EMAIL_VERIFICATION_FAILED",
                details="Attempted reuse of consumed verification token",
                status="DENIED",
            )
            raise AuthError("This verification link has already been used.", 400)

        if _parse_ts(row["expires_at"]) <= _utc_now():
            log_event(
                row["user_id"],
                "EMAIL_VERIFICATION_FAILED",
                details="Verification token expired",
                status="DENIED",
            )
            raise AuthError("This verification link has expired. Please request a new one.", 400)

        conn.execute(
            "UPDATE email_verification_tokens SET used_at = CURRENT_TIMESTAMP WHERE id = ?",
            (row["id"],),
        )
        conn.execute(
            "UPDATE users SET is_verified = 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
            (row["user_id"],),
        )
        conn.commit()
        user_dict = dict(conn.execute("SELECT * FROM users WHERE id = ?", (row["user_id"],)).fetchone())
    finally:
        conn.close()

    log_event(
        row["user_id"],
        "EMAIL_VERIFIED",
        details="College email verified successfully",
        status="SUCCESS",
    )
    return user_dict


def resend_verification_for_email(email: str) -> tuple[bool, str | None]:
    email_clean = (email or "").strip().lower()
    if not email_clean:
        raise AuthError("Please enter your registered email address.", 400)

    conn = get_connection()
    try:
        user = conn.execute(
            "SELECT * FROM users WHERE LOWER(email) = ?",
            (email_clean,),
        ).fetchone()
        if not user:
            return False, None
        if user["is_verified"]:
            raise AuthError("This email address is already verified. You can log in now.", 400)

        raw_token = create_verification_token(user["id"], conn=conn)
        conn.commit()
    finally:
        conn.close()

    verify_url = url_for("auth.verify_email", token=raw_token, _external=True)
    sent, mode = send_verification_email(user["email"], user["full_name"] or user["username"], verify_url)

    log_event(
        user["id"],
        "VERIFICATION_RESENT",
        details=f"Verification email resent via {mode}",
        status="SUCCESS" if sent else "FAILURE",
    )
    return True, verify_url


def authenticate_user(identifier: str, password: str) -> dict:
    ident_clean = (identifier or "").strip().lower()
    if not ident_clean or not password:
        raise AuthError("Email and password are required.", 400)

    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM users WHERE LOWER(email) = ? OR LOWER(username) = ? LIMIT 1",
            (ident_clean, ident_clean),
        ).fetchone()
    finally:
        conn.close()

    if not row or not check_password_hash(row["password_hash"], password):
        log_event(
            row["id"] if row else None,
            "LOGIN_FAILURE",
            details=f"Failed login attempt for '{ident_clean[:64]}'",
            status="DENIED",
        )
        raise AuthError("Invalid email address or password.", 401)

    if not row["is_active"]:
        log_event(
            row["id"],
            "LOGIN_BLOCKED_INACTIVE",
            details="Login blocked: account is deactivated",
            status="DENIED",
        )
        raise AuthError("Your account has been deactivated by an administrator.", 403)

    if not row["is_verified"]:
        log_event(
            row["id"],
            "LOGIN_BLOCKED_UNVERIFIED",
            details="Login blocked: college email not verified",
            status="DENIED",
        )
        raise AuthError("Please verify your college email address before logging in.", 403)

    user_dict = dict(row)
    log_event(
        user_dict["id"],
        "LOGIN_SUCCESS",
        details=f"Authenticated as {user_dict['role']}",
        status="SUCCESS",
    )
    return user_dict


def change_user_password(
    user_id: int,
    current_password: str,
    new_password: str,
    confirm_password: str,
) -> None:
    if new_password != confirm_password:
        raise AuthError("New password and confirmation do not match.", 400)

    try:
        validate_password_strength(new_password)
    except ValidationError as exc:
        raise AuthError(str(exc), 400) from exc

    conn = get_connection()
    try:
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not user or not check_password_hash(user["password_hash"], current_password):
            log_event(
                user_id,
                "PASSWORD_CHANGE_FAILED",
                details="Incorrect current password provided",
                status="DENIED",
            )
            raise AuthError("Current password is incorrect.", 400)

        new_hash = generate_password_hash(new_password)
        conn.execute(
            "UPDATE users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
            (new_hash, user_id),
        )
        conn.commit()
    finally:
        conn.close()

    log_event(
        user_id,
        "PASSWORD_CHANGE",
        details="User password updated successfully",
        status="SUCCESS",
    )
