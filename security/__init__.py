"""Security hardening package: headers, rate limiting, validation, and RBAC decorators."""

from security.decorators import get_current_user, login_required, roles_required
from security.headers import register_security_headers
from security.rate_limit import rate_limiter
from security.validators import (
    ValidationError,
    safe_resolve_under,
    sanitize_text,
    validate_email,
    validate_file_content,
    validate_filename_safe,
    validate_org_or_dept,
    validate_password_strength,
)

__all__ = [
    "ValidationError",
    "get_current_user",
    "login_required",
    "rate_limiter",
    "register_security_headers",
    "roles_required",
    "safe_resolve_under",
    "sanitize_text",
    "validate_email",
    "validate_file_content",
    "validate_filename_safe",
    "validate_org_or_dept",
    "validate_password_strength",
]
