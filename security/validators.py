"""Input validation, file signature checks, and path-traversal guards."""

import os
import re
from werkzeug.utils import secure_filename


class ValidationError(ValueError):
    """Raised when input or uploaded file validation fails."""


_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_ORG_DEPT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _-]{0,49}$")


def sanitize_text(value: str, max_length: int = 120) -> str:
    cleaned = " ".join((value or "").strip().split())
    return cleaned[:max_length]


def validate_email(email: str, allowed_domains: list[str] | None = None) -> str:
    normalized = (email or "").strip().lower()
    if not normalized or len(normalized) > 254 or not _EMAIL_RE.match(normalized):
        raise ValidationError("Please enter a valid college email address.")
    if allowed_domains:
        domain = normalized.rsplit("@", 1)[1]
        if domain not in {d.lower() for d in allowed_domains}:
            raise ValidationError(
                f"Email domain must be one of: {', '.join(allowed_domains)}."
            )
    return normalized


def validate_org_or_dept(value: str, label: str) -> str:
    cleaned = sanitize_text(value, max_length=50)
    if not _ORG_DEPT_RE.match(cleaned):
        raise ValidationError(
            f"{label} must be 1-50 alphanumeric characters (spaces, '-' or '_' allowed)."
        )
    return cleaned


def validate_password_strength(password: str) -> None:
    if not password or len(password) < 8:
        raise ValidationError("Password must contain at least 8 characters.")
    if len(password) > 128:
        raise ValidationError("Password cannot exceed 128 characters.")
    if not any(c.islower() for c in password):
        raise ValidationError("Password must include at least one lowercase letter.")
    if not any(c.isupper() for c in password):
        raise ValidationError("Password must include at least one uppercase letter.")
    if not any(c.isdigit() for c in password):
        raise ValidationError("Password must include at least one digit.")


def validate_filename_safe(raw_filename: str, allowed_extensions: set[str]) -> tuple[str, str]:
    if not raw_filename or "\x00" in raw_filename:
        raise ValidationError("Invalid filename.")
    if ".." in raw_filename:
        raise ValidationError("Invalid filename: path traversal sequence rejected.")

    safe_name = secure_filename(raw_filename)
    if not safe_name:
        raise ValidationError("Invalid filename.")

    ext = os.path.splitext(safe_name)[1].lower()
    if ext not in allowed_extensions:
        raise ValidationError(
            f"File type '{ext or 'unknown'}' is not allowed. "
            f"Allowed types: {', '.join(sorted(allowed_extensions))}."
        )
    return safe_name, ext


def validate_file_content(extension: str, data: bytes) -> None:
    if not data:
        raise ValidationError("Empty files are not allowed.")
    if data.startswith(b"MZ") or data.startswith(b"\x7fELF"):
        raise ValidationError("Executable binaries are strictly prohibited.")

    ext = extension.lower()
    if ext == ".pdf" and not data.lstrip().startswith(b"%PDF-"):
        raise ValidationError("File content does not match PDF signature.")
    if ext == ".png" and not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValidationError("File content does not match PNG signature.")
    if ext in {".jpg", ".jpeg"} and not data.startswith(b"\xff\xd8\xff"):
        raise ValidationError("File content does not match JPEG signature.")
    if ext in {".docx", ".xlsx"} and not data.startswith(b"PK\x03\x04"):
        raise ValidationError("File content does not match Office OpenXML archive signature.")
    if ext in {".txt", ".csv"} and b"\x00" in data[:4096]:
        raise ValidationError("Text file contains invalid binary null bytes.")


def safe_resolve_under(base_dir: str, candidate_path: str) -> str:
    base_real = os.path.realpath(base_dir)
    target_real = os.path.realpath(candidate_path)
    if target_real == base_real or not target_real.startswith(base_real + os.sep):
        raise ValidationError("Unsafe storage path rejected.")
    return target_real
