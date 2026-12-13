"""Attribute canonicalization, SQLite sync, and privilege enforcement."""

import re
import sqlite3
from models.database import get_connection


AITAM_ACADEMIC_BRANCHES = [
    "CSE",
    "CSE-AIML",
    "CSE-DS",
    "IT",
    "ECE",
    "EEE",
    "MECH",
    "CIVIL",
    "MBA",
]
AITAM_DEPARTMENTS = AITAM_ACADEMIC_BRANCHES + ["Administration"]

ORDERED_ROLES = ["student", "faculty", "dean", "principal", "director", "admin"]
ALLOWED_ROLES = set(ORDERED_ROLES)
SELF_REGISTRATION_ROLES = {"student"}
UPLOAD_CAPABLE_ROLES = {"faculty", "dean", "principal", "director", "admin"}
PRIVILEGED_DESIGNATIONS = {
    "HOD",
    "DEAN",
    "PRINCIPAL",
    "DIRECTOR",
    "DEPUTY_DIRECTOR",
    "REGISTRAR",
    "ADMIN",
    "SYSADMIN",
}

STANDARD_DESIGNATIONS_BY_ROLE = {
    "student": ["Student", "Class Representative", "Research Scholar"],
    "faculty": ["Lecturer", "Assistant Professor", "Associate Professor", "Professor", "Faculty"],
}


def normalize_attribute_value(value: str) -> str:
    """Normalize an attribute value to uppercase alphanumeric + underscore format."""
    cleaned = re.sub(r"[^A-Za-z0-9]+", "_", str(value or "").strip()).strip("_")
    return cleaned.upper()


def build_attribute_token(attribute_name: str, attribute_value: str) -> str:
    """Construct canonical CP-ABE token such as ORGANIZATION_A or DESIGNATION_HOD."""
    name_norm = normalize_attribute_value(attribute_name)
    val_norm = normalize_attribute_value(attribute_value)
    if not name_norm or not val_norm:
        raise ValueError("Attribute name and value must be non-empty alphanumeric strings.")
    return f"{name_norm}_{val_norm}"


def is_privileged_designation(designation: str) -> bool:
    """Return True if designation requires administrative authorization."""
    return normalize_attribute_value(designation) in PRIVILEGED_DESIGNATIONS


def sync_user_attributes(
    user_id: int,
    organization: str,
    department: str,
    role: str,
    designation: str = "",
    assigned_by: int | None = None,
    conn: sqlite3.Connection | None = None,
) -> list[str]:
    """Update user_attributes table and return canonical BSW07 attribute tokens."""
    own_conn = conn is None
    if own_conn:
        conn = get_connection()

    try:
        pairs = [
            ("organization", normalize_attribute_value(organization)),
            ("department", normalize_attribute_value(department)),
            ("role", normalize_attribute_value(role)),
        ]
        desig_norm = normalize_attribute_value(designation)
        if desig_norm:
            pairs.append(("designation", desig_norm))

        conn.execute(
            """
            DELETE FROM user_attributes
            WHERE user_id = ? AND attribute_name IN ('organization', 'department', 'role', 'designation')
            """,
            (user_id,),
        )
        for attr_name, attr_val in pairs:
            if attr_val:
                conn.execute(
                    """
                    INSERT INTO user_attributes (user_id, attribute_name, attribute_value, assigned_by)
                    VALUES (?, ?, ?, ?)
                    """,
                    (user_id, attr_name, attr_val, assigned_by),
                )

        if own_conn:
            conn.commit()

        return [f"{name.upper()}_{val}" for name, val in pairs if val]
    finally:
        if own_conn:
            conn.close()


def get_user_attribute_tokens(user: dict, db_path: str | None = None) -> list[str]:
    """Return deduplicated uppercase BSW07 attribute tokens for a user."""
    tokens: list[str] = []
    seen: set[str] = set()

    def _add(token: str) -> None:
        if token and token not in seen:
            seen.add(token)
            tokens.append(token)

    org = normalize_attribute_value(user.get("organization", ""))
    dept = normalize_attribute_value(user.get("department", ""))
    role = normalize_attribute_value(user.get("role", ""))
    desig = normalize_attribute_value(user.get("designation", ""))

    if org:
        _add(f"ORGANIZATION_{org}")
    if dept:
        _add(f"DEPARTMENT_{dept}")
    if role:
        _add(f"ROLE_{role}")
    if desig:
        _add(f"DESIGNATION_{desig}")

    if user.get("id"):
        conn = get_connection(db_path)
        try:
            rows = conn.execute(
                "SELECT attribute_name, attribute_value FROM user_attributes WHERE user_id = ?",
                (user["id"],),
            ).fetchall()
            for row in rows:
                _add(build_attribute_token(row["attribute_name"], row["attribute_value"]))
        finally:
            conn.close()

    return tokens
