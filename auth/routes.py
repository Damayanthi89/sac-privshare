"""Flask routes for authentication, email verification, and profile management."""

import time
from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for

from access_control.attributes import STANDARD_DESIGNATIONS_BY_ROLE, get_user_attribute_tokens
from audit.logger import get_user_logs, log_event
from auth.service import (
    AuthError,
    authenticate_user,
    change_user_password,
    register_new_user,
    resend_verification_for_email,
    verify_email_token,
)
from security.decorators import get_current_user, login_required
from security.rate_limit import rate_limiter

auth_bp = Blueprint("auth", __name__)


def _client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return forwarded or (request.remote_addr or "unknown")


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if get_current_user():
        return redirect(url_for("documents.dashboard"))

    if request.method == "POST":
        form_data = {
            "full_name": request.form.get("full_name", "").strip(),
            "email": request.form.get("email", "").strip(),
            "organization": request.form.get("organization", "").strip(),
            "department": request.form.get("department", "").strip(),
            "role": request.form.get("role", "").strip().lower(),
            "designation": request.form.get("designation", "").strip(),
        }
        try:
            user, verify_url = register_new_user(
                full_name=form_data["full_name"],
                email=form_data["email"],
                password=request.form.get("password", ""),
                confirm_password=request.form.get("confirm_password", ""),
                organization=form_data["organization"],
                department=form_data["department"],
                role=form_data["role"],
                designation=form_data["designation"],
            )
            session["pending_verification_email"] = user["email"]
            if current_app.config.get("MAIL_DEV_MODE", True):
                session["dev_verify_url"] = verify_url
            else:
                session.pop("dev_verify_url", None)

            flash("Account created! Please verify your college email to activate your account.", "success")
            return redirect(url_for("auth.verify_notice"))
        except AuthError as exc:
            return (
                render_template(
                    "register.html",
                    error=exc.message,
                    form_data=form_data,
                    designations_by_role=STANDARD_DESIGNATIONS_BY_ROLE,
                ),
                exc.status_code,
            )

    return render_template(
        "register.html",
        form_data={},
        designations_by_role=STANDARD_DESIGNATIONS_BY_ROLE,
    )


@auth_bp.route("/verify-notice", methods=["GET"])
def verify_notice():
    pending_email = session.get("pending_verification_email", "")
    dev_verify_url = session.get("dev_verify_url") if current_app.config.get("MAIL_DEV_MODE", True) else None
    return render_template(
        "verify_notice.html",
        pending_email=pending_email,
        dev_verify_url=dev_verify_url,
        mail_dev_mode=current_app.config.get("MAIL_DEV_MODE", True),
    )


@auth_bp.route("/verify-email/<token>", methods=["GET"])
def verify_email(token: str):
    try:
        user = verify_email_token(token)
        session.pop("dev_verify_url", None)
        session.pop("pending_verification_email", None)
        flash(f"Email {user['email']} verified successfully! You may now log in.", "success")
        return redirect(url_for("auth.login"))
    except AuthError as exc:
        return (
            render_template(
                "verify_notice.html",
                error=exc.message,
                pending_email=session.get("pending_verification_email", ""),
                dev_verify_url=None,
                mail_dev_mode=current_app.config.get("MAIL_DEV_MODE", True),
            ),
            exc.status_code,
        )


@auth_bp.route("/resend-verification", methods=["POST"])
def resend_verification():
    email = request.form.get("email", "").strip().lower()
    ip = _client_ip()

    cooldown = int(current_app.config.get("RESEND_VERIFICATION_COOLDOWN", 60))
    hourly_max = int(current_app.config.get("RESEND_VERIFICATION_MAX_PER_HOUR", 5))

    allowed_cd, retry_cd = rate_limiter.is_allowed(f"resend:cd:{ip}:{email}", 1, cooldown)
    if not allowed_cd:
        return (
            render_template(
                "verify_notice.html",
                error=f"Please wait {retry_cd} seconds before requesting another verification email.",
                pending_email=email,
                mail_dev_mode=current_app.config.get("MAIL_DEV_MODE", True),
            ),
            429,
        )

    allowed_hr, retry_hr = rate_limiter.is_allowed(f"resend:hr:{ip}", hourly_max, 3600)
    if not allowed_hr:
        return (
            render_template(
                "verify_notice.html",
                error=f"Too many verification requests. Try again in {retry_hr} seconds.",
                pending_email=email,
                mail_dev_mode=current_app.config.get("MAIL_DEV_MODE", True),
            ),
            429,
        )

    rate_limiter.record(f"resend:cd:{ip}:{email}", cooldown)
    rate_limiter.record(f"resend:hr:{ip}", 3600)

    try:
        found, verify_url = resend_verification_for_email(email)
        session["pending_verification_email"] = email
        if found and verify_url and current_app.config.get("MAIL_DEV_MODE", True):
            session["dev_verify_url"] = verify_url
        else:
            session.pop("dev_verify_url", None)
        flash(
            "If an unverified account exists for that email, a fresh verification link has been sent.",
            "info",
        )
        return redirect(url_for("auth.verify_notice"))
    except AuthError as exc:
        return (
            render_template(
                "verify_notice.html",
                error=exc.message,
                pending_email=email,
                mail_dev_mode=current_app.config.get("MAIL_DEV_MODE", True),
            ),
            exc.status_code,
        )


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if get_current_user():
        return redirect(url_for("documents.dashboard"))

    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        ip = _client_ip()

        max_attempts = int(current_app.config.get("LOGIN_RATE_LIMIT_ATTEMPTS", 5))
        window = int(current_app.config.get("LOGIN_RATE_LIMIT_WINDOW", 300))

        ip_key = f"login:ip:{ip}"
        acct_key = f"login:acct:{email.lower()}"

        ok_ip, retry_ip = rate_limiter.is_allowed(ip_key, max_attempts * 3, window)
        ok_acct, retry_acct = rate_limiter.is_allowed(acct_key, max_attempts, window)
        if not ok_ip or not ok_acct:
            retry_after = max(retry_ip, retry_acct)
            log_event(
                None,
                "LOGIN_RATE_LIMITED",
                details=f"Rate limit triggered for login ({email.lower()[:64]})",
                status="DENIED",
            )
            return (
                render_template(
                    "login.html",
                    error=f"Too many failed login attempts. Please try again in {retry_after} seconds.",
                    email=email,
                ),
                429,
            )

        try:
            user = authenticate_user(email, password)
            rate_limiter.reset(acct_key)

            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["full_name"] = user.get("full_name") or user["username"]
            session["email"] = user.get("email") or ""
            session["role"] = user["role"]
            session["last_active"] = time.time()

            flash(f"Welcome back, {session['full_name']}!", "success")
            return redirect(url_for("documents.dashboard"))
        except AuthError as exc:
            if exc.status_code == 401:
                rate_limiter.record(ip_key, window)
                rate_limiter.record(acct_key, window)
            if exc.status_code == 403 and "verify" in exc.message.lower():
                session["pending_verification_email"] = email.lower()
                return (
                    render_template(
                        "login.html",
                        error=exc.message,
                        email=email,
                        show_resend=True,
                    ),
                    403,
                )
            return (
                render_template("login.html", error=exc.message, email=email),
                exc.status_code,
            )

    return render_template("login.html", email="")


@auth_bp.route("/logout", methods=["POST"])
def logout():
    user_id = session.get("user_id")
    if user_id:
        log_event(user_id, "LOGOUT", details="User logged out", status="SUCCESS")
    session.clear()
    flash("You have logged out safely.", "info")
    return redirect(url_for("home"))


@auth_bp.route("/profile", methods=["GET"])
@login_required
def profile():
    user = get_current_user()
    attributes = get_user_attribute_tokens(user)
    recent_activity = get_user_logs(user["id"], limit=15)
    return render_template(
        "profile.html",
        user=user,
        attributes=attributes,
        recent_activity=recent_activity,
    )


@auth_bp.route("/profile/change-password", methods=["POST"])
@login_required
def change_password():
    user = get_current_user()
    try:
        change_user_password(
            user_id=user["id"],
            current_password=request.form.get("current_password", ""),
            new_password=request.form.get("new_password", ""),
            confirm_password=request.form.get("confirm_password", ""),
        )
        flash("Your password has been updated successfully.", "success")
    except AuthError as exc:
        flash(exc.message, "danger")
    return redirect(url_for("auth.profile"))
