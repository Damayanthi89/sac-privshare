"""Email delivery helpers supporting Brevo HTTPS REST API, SMTP fallback, and dev logging."""

from email.message import EmailMessage
import html
import json
import logging
import smtplib
import urllib.error
import urllib.request

from flask import current_app

logger = logging.getLogger(__name__)

BREVO_API_URL = "https://api.brevo.com/v3/smtp/email"


def send_via_brevo(
    *,
    api_key: str,
    sender_email: str,
    sender_name: str,
    recipient_email: str,
    full_name: str,
    verify_url: str,
) -> bool:
    """Send a verification email over HTTPS via Brevo's v3 REST API."""
    safe_name = html.escape(full_name or recipient_email)
    safe_url = html.escape(verify_url)

    payload = {
        "sender": {
            "name": sender_name or "PrivShare AITAM",
            "email": sender_email,
        },
        "to": [
            {
                "email": recipient_email,
                "name": full_name or recipient_email,
            }
        ],
        "subject": "Verify your PrivShare AITAM college email",
        "htmlContent": (
            f"<p>Hello {safe_name},</p>"
            "<p>Please verify your PrivShare AITAM institutional email address by clicking the link below:</p>"
            f'<p><a href="{safe_url}">Verify Email Address</a></p>'
            f"<p>Or open this URL in your browser: <code>{safe_url}</code></p>"
            "<p>This link expires automatically and can only be used once.</p>"
        ),
    }

    headers = {
        "accept": "application/json",
        "api-key": api_key,
        "content-type": "application/json",
    }

    req = urllib.request.Request(
        BREVO_API_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            status = resp.status if hasattr(resp, "status") else resp.getcode()
            if 200 <= int(status) < 300:
                logger.info("Verification email sent via Brevo to %s (HTTP %s)", recipient_email, status)
                return True
            logger.warning(
                "Brevo email API returned non-2xx status %s for %s",
                status,
                recipient_email,
            )
            return False
    except urllib.error.HTTPError as exc:
        logger.warning(
            "Brevo email API returned HTTP %s for %s: %s",
            exc.code,
            recipient_email,
            exc.reason,
        )
        return False
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        logger.warning(
            "Brevo email delivery request failed for %s: %s",
            recipient_email,
            exc,
        )
        return False


def send_via_smtp(
    *,
    smtp_host: str,
    smtp_port: int,
    use_tls: bool,
    use_ssl: bool,
    username: str,
    password: str,
    sender: str,
    recipient_email: str,
    full_name: str,
    verify_url: str,
) -> bool:
    """Send a verification email via standard SMTP."""
    msg = EmailMessage()
    msg["Subject"] = "Verify your PrivShare AITAM college email"
    msg["From"] = sender
    msg["To"] = recipient_email
    msg.set_content(
        f"Hello {full_name or recipient_email},\n\n"
        "Please verify your PrivShare AITAM college email address by opening the link below:\n"
        f"{verify_url}\n\n"
        "This link expires automatically and can only be used once.\n"
    )

    try:
        if use_ssl:
            with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=15) as server:
                if username and password:
                    server.login(username, password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
                if use_tls:
                    server.starttls()
                if username and password:
                    server.login(username, password)
                server.send_message(msg)
        return True
    except Exception as exc:
        logger.warning("SMTP delivery error for %s: %s", recipient_email, exc)
        return False


def send_verification_email(recipient_email: str, full_name: str, verify_url: str) -> tuple[bool, str]:
    """Send verification link via Brevo HTTPS API, SMTP fallback, or local dev logging."""
    is_testing = bool(current_app.config.get("TESTING", False))
    brevo_key = (current_app.config.get("BREVO_API_KEY") or "").strip()
    brevo_sender = (current_app.config.get("BREVO_SENDER_EMAIL") or "").strip()
    brevo_name = (current_app.config.get("BREVO_SENDER_NAME") or "PrivShare AITAM").strip()

    if not is_testing and brevo_key and brevo_sender:
        ok = send_via_brevo(
            api_key=brevo_key,
            sender_email=brevo_sender,
            sender_name=brevo_name,
            recipient_email=recipient_email,
            full_name=full_name,
            verify_url=verify_url,
        )
        return ok, "brevo" if ok else "brevo_error"

    dev_mode = bool(current_app.config.get("MAIL_DEV_MODE", True))
    smtp_host = (
        current_app.config.get("MAIL_SERVER")
        or current_app.config.get("SMTP_HOST")
        or ""
    ).strip()

    if is_testing or dev_mode or not smtp_host:
        logger.info("DEV EMAIL VERIFICATION for %s -> %s", recipient_email, verify_url)
        return True, "dev"

    ok = send_via_smtp(
        smtp_host=smtp_host,
        smtp_port=int(current_app.config.get("MAIL_PORT", 587)),
        use_tls=bool(current_app.config.get("MAIL_USE_TLS", True)),
        use_ssl=bool(current_app.config.get("MAIL_USE_SSL", False)),
        username=current_app.config.get("MAIL_USERNAME", ""),
        password=current_app.config.get("MAIL_PASSWORD", ""),
        sender=current_app.config.get("MAIL_DEFAULT_SENDER", "noreply@privshare.local"),
        recipient_email=recipient_email,
        full_name=full_name,
        verify_url=verify_url,
    )
    return ok, "smtp" if ok else "smtp_error"
