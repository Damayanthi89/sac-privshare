"""Environment-driven configuration for PrivShare."""

import os
from datetime import timedelta


BASE_DIR = os.path.abspath(os.path.dirname(__file__))


def _env_bool(name: str, default: bool = False) -> bool:
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


class Config:
    """Base configuration loaded from environment variables."""

    APP_NAME = "PrivShare"
    BASE_DIR = BASE_DIR

    SECRET_KEY = os.environ.get("PRIVSHARE_SECRET_KEY") or os.environ.get("SECRET_KEY")

    DATABASE_PATH = os.environ.get(
        "PRIVSHARE_DATABASE",
        os.path.join(BASE_DIR, "privshare.db"),
    )
    ENCRYPTED_FOLDER = os.environ.get(
        "PRIVSHARE_ENCRYPTED_FOLDER",
        os.path.join(BASE_DIR, "encrypted"),
    )
    KEY_FOLDER = os.environ.get(
        "PRIVSHARE_KEY_FOLDER",
        os.path.join(BASE_DIR, "keys"),
    )
    PAIRING_GROUP = os.environ.get("PRIVSHARE_PAIRING_GROUP", "BN254")

    MAX_UPLOAD_SIZE = int(os.environ.get("PRIVSHARE_MAX_UPLOAD_SIZE", 16 * 1024 * 1024))
    MAX_CONTENT_LENGTH = MAX_UPLOAD_SIZE + (1024 * 1024)
    ALLOWED_EXTENSIONS = {
        ".txt", ".pdf", ".doc", ".docx",
        ".xls", ".xlsx", ".csv",
        ".png", ".jpg", ".jpeg",
    }

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = os.environ.get("SESSION_COOKIE_SAMESITE", "Lax")
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", False)
    SESSION_TIMEOUT_SECONDS = int(os.environ.get("PRIVSHARE_SESSION_TIMEOUT", 1800))
    PERMANENT_SESSION_LIFETIME = timedelta(seconds=SESSION_TIMEOUT_SECONDS)

    LOGIN_RATE_LIMIT_ATTEMPTS = int(os.environ.get("LOGIN_RATE_LIMIT_ATTEMPTS", 5))
    LOGIN_RATE_LIMIT_WINDOW = int(os.environ.get("LOGIN_RATE_LIMIT_WINDOW", 300))
    RESEND_VERIFICATION_COOLDOWN = int(os.environ.get("RESEND_VERIFICATION_COOLDOWN", 60))
    RESEND_VERIFICATION_MAX_PER_HOUR = int(os.environ.get("RESEND_VERIFICATION_MAX_PER_HOUR", 5))

    BREVO_API_KEY = os.environ.get("BREVO_API_KEY", "").strip()
    BREVO_SENDER_EMAIL = os.environ.get("BREVO_SENDER_EMAIL", "").strip()
    BREVO_SENDER_NAME = os.environ.get("BREVO_SENDER_NAME", "PrivShare AITAM").strip() or "PrivShare AITAM"

    MAIL_DEV_MODE = _env_bool("MAIL_DEV_MODE", True)
    SMTP_HOST = os.environ.get("SMTP_HOST", "").strip()
    MAIL_SERVER = (os.environ.get("MAIL_SERVER") or SMTP_HOST or "").strip()
    MAIL_PORT = int(os.environ.get("MAIL_PORT") or os.environ.get("SMTP_PORT") or 587)
    MAIL_USE_TLS = _env_bool("MAIL_USE_TLS", True)
    MAIL_USE_SSL = _env_bool("MAIL_USE_SSL", False)
    MAIL_USERNAME = os.environ.get("MAIL_USERNAME") or os.environ.get("SMTP_USERNAME", "")
    MAIL_PASSWORD = os.environ.get("MAIL_PASSWORD") or os.environ.get("SMTP_PASSWORD", "")
    MAIL_DEFAULT_SENDER = os.environ.get("MAIL_DEFAULT_SENDER") or BREVO_SENDER_EMAIL or "noreply@privshare.local"
    EMAIL_VERIFICATION_EXPIRY_SECONDS = int(
        os.environ.get("EMAIL_VERIFICATION_EXPIRY_SECONDS", 3600)
    )
    ALLOWED_EMAIL_DOMAINS = [
        d.strip().lower()
        for d in os.environ.get("ALLOWED_EMAIL_DOMAINS", "adityatekkali.edu.in").split(",")
        if d.strip()
    ]

    LOG_LEVEL = os.environ.get("PRIVSHARE_LOG_LEVEL", "INFO")
    APP_ENV = os.environ.get("FLASK_ENV", os.environ.get("PRIVSHARE_ENV", "development"))
    DEFAULT_POLICY = "organization_aitam and department_cse and role_faculty"


class DevelopmentConfig(Config):
    DEBUG = False
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", False)


class ProductionConfig(Config):
    DEBUG = False
    MAIL_DEV_MODE = _env_bool("MAIL_DEV_MODE", False)
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", True)


class TestingConfig(Config):
    TESTING = True
    DEBUG = False
    MAIL_DEV_MODE = True
    WTF_CSRF_ENABLED = True
    SESSION_COOKIE_SECURE = False
    LOGIN_RATE_LIMIT_ATTEMPTS = 5
    LOGIN_RATE_LIMIT_WINDOW = 300
