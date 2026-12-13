"""CP-ABE access policy validation, builder, and eligibility helper."""

import re
from charm.toolbox.policytree import PolicyParser
from access_control.attributes import build_attribute_token, normalize_attribute_value


class PolicyValidationError(ValueError):
    """Raised when a CP-ABE access policy string is malformed or unsafe."""


_TOKEN_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_POLICY_PARSER = PolicyParser()

POLICY_PRESETS = [
    {
        "id": "aitam_campus_all",
        "label": "Campus-Wide (Student or Faculty)",
        "policy": "organization_aitam and (role_student or role_faculty)",
        "description": "All AITAM Students and Faculty",
    },
    {
        "id": "aitam_cse_faculty",
        "label": "CSE Faculty Only",
        "policy": "organization_aitam and department_cse and role_faculty",
        "description": "AITAM CSE Faculty only",
    },
    {
        "id": "cse_faculty_leadership",
        "label": "CSE Faculty + Leadership",
        "policy": "(organization_aitam and department_cse and role_faculty) or role_dean or role_principal or role_director",
        "description": "CSE Faculty, Dean, Principal, or Director",
    },
    {
        "id": "cse_student_faculty",
        "label": "CSE (Student or Faculty)",
        "policy": "organization_aitam and department_cse and (role_student or role_faculty)",
        "description": "AITAM CSE Students and Faculty",
    },
]


def _extract_leaf_tokens(policy_str: str) -> list[str]:
    stripped = policy_str.replace("(", " ").replace(")", " ")
    return [part for part in stripped.split() if part.lower() not in {"and", "or"}]


def validate_and_normalize_policy(policy_str: str) -> str:
    """Validate boolean CP-ABE policy syntax using Charm PolicyParser."""
    if not policy_str or not isinstance(policy_str, str):
        raise PolicyValidationError("Access policy cannot be empty.")

    cleaned = " ".join(policy_str.strip().split())
    if len(cleaned) > 500:
        raise PolicyValidationError("Access policy cannot exceed 500 characters.")

    if not re.fullmatch(r"[A-Za-z0-9_()\s]+", cleaned):
        raise PolicyValidationError(
            "Policy may only contain attribute names, 'and', 'or', and parentheses."
        )

    leaf_tokens = _extract_leaf_tokens(cleaned)
    if not leaf_tokens:
        raise PolicyValidationError("Access policy must include at least one attribute.")

    for token in leaf_tokens:
        if not _TOKEN_RE.match(token) or "_" not in token:
            raise PolicyValidationError(
                f"Invalid attribute token '{token}'. Use format like 'organization_a', "
                "'department_cse', 'role_faculty', or 'designation_hod'."
            )

    normalized_parts = []
    for part in re.split(r"(\s+|\(|\))", cleaned):
        if not part or part.isspace() or part in {"(", ")"}:
            normalized_parts.append(part)
        else:
            normalized_parts.append(part.lower())
    normalized = "".join(normalized_parts).strip()

    try:
        parsed = _POLICY_PARSER.parse(normalized)
        if parsed is None:
            raise PolicyValidationError("Unable to parse access policy.")
    except PolicyValidationError:
        raise
    except Exception as exc:
        raise PolicyValidationError(f"Invalid CP-ABE policy syntax: {exc}") from exc

    return normalized


def build_policy_from_fields(
    organization: str = "",
    department: str = "",
    departments: list[str] | None = None,
    roles: list[str] | None = None,
    designations: list[str] | None = None,
) -> str:
    """Construct and validate a policy expression from structured UI fields."""
    clauses: list[str] = []

    if organization and organization.strip():
        clauses.append(build_attribute_token("organization", organization).lower())

    dept_inputs = list(departments or [])
    if department and department.strip():
        dept_inputs.append(department)
    dept_tokens = []
    seen_depts = set()
    for d in dept_inputs:
        if normalize_attribute_value(d):
            tok = build_attribute_token("department", d).lower()
            if tok not in seen_depts:
                seen_depts.add(tok)
                dept_tokens.append(tok)

    if len(dept_tokens) == 1:
        clauses.append(dept_tokens[0])
    elif len(dept_tokens) > 1:
        clauses.append("(" + " or ".join(dept_tokens) + ")")

    role_tokens = [
        build_attribute_token("role", r).lower()
        for r in (roles or [])
        if normalize_attribute_value(r)
    ]
    if len(role_tokens) == 1:
        clauses.append(role_tokens[0])
    elif len(role_tokens) > 1:
        clauses.append("(" + " or ".join(role_tokens) + ")")

    desig_tokens = [
        build_attribute_token("designation", d).lower()
        for d in (designations or [])
        if normalize_attribute_value(d)
    ]
    if len(desig_tokens) == 1:
        clauses.append(desig_tokens[0])
    elif len(desig_tokens) > 1:
        clauses.append("(" + " or ".join(desig_tokens) + ")")

    if not clauses:
        raise PolicyValidationError("Select at least one attribute to build an access policy.")

    return validate_and_normalize_policy(" and ".join(clauses))


def evaluate_policy_for_attributes(policy_str: str, user_attributes: list[str]) -> bool:
    """Evaluate policy eligibility for UI display (actual enforcement uses BSW07 decryption)."""
    try:
        tree = _POLICY_PARSER.parse(policy_str)
        norm_attrs = [str(a).strip().upper() for a in user_attributes if str(a).strip()]
        return bool(_POLICY_PARSER.prune(tree, norm_attrs))
    except Exception:
        return False
