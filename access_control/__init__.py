"""Attribute-Based Access Control (ABAC) package."""

from access_control.attributes import (
    AITAM_ACADEMIC_BRANCHES,
    AITAM_DEPARTMENTS,
    ALLOWED_ROLES,
    ORDERED_ROLES,
    PRIVILEGED_DESIGNATIONS,
    SELF_REGISTRATION_ROLES,
    STANDARD_DESIGNATIONS_BY_ROLE,
    UPLOAD_CAPABLE_ROLES,
    build_attribute_token,
    get_user_attribute_tokens,
    is_privileged_designation,
    normalize_attribute_value,
    sync_user_attributes,
)
from access_control.policy import (
    POLICY_PRESETS,
    PolicyValidationError,
    build_policy_from_fields,
    evaluate_policy_for_attributes,
    validate_and_normalize_policy,
)

__all__ = [
    "AITAM_ACADEMIC_BRANCHES",
    "AITAM_DEPARTMENTS",
    "ALLOWED_ROLES",
    "ORDERED_ROLES",
    "POLICY_PRESETS",
    "PRIVILEGED_DESIGNATIONS",
    "PolicyValidationError",
    "SELF_REGISTRATION_ROLES",
    "STANDARD_DESIGNATIONS_BY_ROLE",
    "UPLOAD_CAPABLE_ROLES",
    "build_attribute_token",
    "build_policy_from_fields",
    "evaluate_policy_for_attributes",
    "get_user_attribute_tokens",
    "is_privileged_designation",
    "normalize_attribute_value",
    "sync_user_attributes",
    "validate_and_normalize_policy",
]
