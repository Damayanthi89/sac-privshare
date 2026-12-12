"""Authentication, session timeout, and backend RBAC decorators."""

import time
from functools import wraps
from flask import current_app, flash, jsonify, redirect, render_template, request, session, url_for
from audit.logger import log_event
from models.database import get_connection


def _wants_json() -> bool:
    return (
        request.path.startswith("/api/")
        or request.accept_mimetypes.best == "application/json"
        and not request.accept_mimetypes.accept_html
    )


def get_current_user() -> dict | None:
    """Return active verified user dict, or None if missing/inactive/timed out."""
    user_id = session.get("user_id")
    if not user_id:
        return None

    now = time.time()
    timeout = current_app.config.get("SESSION_TIMEOUT_SECONDS", 1800)
    last_active = session.get("last_active")
    if last_active is not None and (now - float(last_active)) > timeout:
        log_event(
            user_id,
            "SESSION_EXPIRED",
            request.path,
            "Session expired due to inactivity",
            status="DENIED",
        )
        session.clear()
        return None

    conn = get_connection()
    try:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    finally:
        conn.close()

    if not row or not row["is_active"] or not row["is_verified"]:
        session.clear()
        return None

    session["last_active"] = now
    return dict(row)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        had_session = "user_id" in session
        user = get_current_user()
        if user is None:
            if not had_session:
                log_event(
                    None,
                    "UNAUTHENTICATED_ACCESS_DENIED",
                    request.path,
                    "Authentication required",
                    status="DENIED",
                )
            if _wants_json():
                return jsonify({"error": "Authentication required or session expired."}), 401
            flash("Please log in to continue.", "warning")
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)

    return wrapped


def roles_required(*allowed_roles: str):
    allowed = {r.lower() for r in allowed_roles}

    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = get_current_user()
            if user is None:
                log_event(
                    None,
                    "UNAUTHENTICATED_ACCESS_DENIED",
                    request.path,
                    "Authentication required",
                    status="DENIED",
                )
                if _wants_json():
                    return jsonify({"error": "Authentication required."}), 401
                flash("Please log in to continue.", "warning")
                return redirect(url_for("auth.login"))

            if user["role"].lower() not in allowed:
                log_event(
                    user["id"],
                    "UNAUTHORIZED_ACCESS",
                    request.path,
                    f"Role '{user['role']}' denied access to restricted route",
                    status="DENIED",
                )
                if _wants_json():
                    return jsonify({"error": "Insufficient permissions."}), 403
                return (
                    render_template(
                        "error.html",
                        code=403,
                        title="Access Denied",
                        message="Your account role does not have permission to access this resource.",
                    ),
                    403,
                )
            return view(*args, **kwargs)

        return wrapped

    return decorator
