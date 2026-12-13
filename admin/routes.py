"""Admin routes for user management, CP-ABE attribute assignment, requests, and audit logs."""

from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for

from access_control.attributes import (
    AITAM_DEPARTMENTS,
    ALLOWED_ROLES,
    ORDERED_ROLES,
    get_user_attribute_tokens,
    sync_user_attributes,
)
from audit.logger import get_audit_logs, log_event
from encryption.cpabe_service import get_cpabe_service
from models.database import get_connection
from security.decorators import get_current_user, roles_required
from security.validators import ValidationError, sanitize_text, validate_org_or_dept

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


@admin_bp.route("/")
@roles_required("admin")
def dashboard():
    admin_user = get_current_user()
    action_filter = request.args.get("action", "").strip()
    status_filter = request.args.get("status", "").strip()

    conn = get_connection()
    try:
        users_rows = conn.execute(
            """
            SELECT id, username, full_name, email, role, organization, department,
                   designation, is_verified, is_active, created_at
            FROM users
            ORDER BY id ASC
            """
        ).fetchall()
        users = [dict(u) for u in users_rows]
        for u in users:
            u["attributes"] = get_user_attribute_tokens(u)

        stats = {
            "total_users": len(users),
            "verified_users": sum(1 for u in users if u["is_verified"]),
            "active_users": sum(1 for u in users if u["is_active"]),
            "total_documents": conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0],
            "pending_requests": conn.execute(
                "SELECT COUNT(*) FROM access_requests WHERE status = 'pending'"
            ).fetchone()[0],
            "denied_events": conn.execute(
                "SELECT COUNT(*) FROM audit_logs WHERE status = 'DENIED'"
            ).fetchone()[0],
        }

        req_rows = conn.execute(
            """
            SELECT ar.*, d.filename, d.access_policy,
                   u.full_name AS requester_name, u.email AS requester_email,
                   u.organization AS requester_org, u.department AS requester_dept,
                   u.role AS requester_role
            FROM access_requests ar
            JOIN documents d ON ar.document_id = d.id
            JOIN users u ON ar.requester_id = u.id
            ORDER BY CASE WHEN ar.status = 'pending' THEN 0 ELSE 1 END, ar.created_at DESC
            LIMIT 30
            """
        ).fetchall()
        access_requests = [dict(r) for r in req_rows]

        distinct_actions = [
            r[0]
            for r in conn.execute("SELECT DISTINCT action FROM audit_logs ORDER BY action ASC").fetchall()
        ]
    finally:
        conn.close()

    logs = get_audit_logs(
        limit=100,
        action=action_filter or None,
        status=status_filter or None,
    )

    return render_template(
        "admin_dashboard.html",
        user=admin_user,
        users=users,
        stats=stats,
        access_requests=access_requests,
        logs=logs,
        distinct_actions=distinct_actions,
        action_filter=action_filter,
        status_filter=status_filter,
        allowed_roles=ORDERED_ROLES,
        departments=AITAM_DEPARTMENTS,
    )


@admin_bp.route("/users/<int:target_user_id>/attributes", methods=["POST"])
@roles_required("admin")
def update_user_attributes(target_user_id: int):
    admin_user = get_current_user()
    role = request.form.get("role", "").strip().lower()
    organization = request.form.get("organization", "").strip()
    department = request.form.get("department", "").strip()
    designation = sanitize_text(request.form.get("designation", ""), max_length=50)

    if role not in ALLOWED_ROLES:
        flash("Invalid role specified.", "danger")
        return redirect(url_for("admin.dashboard"))

    try:
        org_clean = validate_org_or_dept(organization, "Organization")
        dept_clean = validate_org_or_dept(department, "Department")
    except ValidationError as exc:
        flash(str(exc), "danger")
        return redirect(url_for("admin.dashboard"))

    conn = get_connection()
    try:
        target = conn.execute("SELECT * FROM users WHERE id = ?", (target_user_id,)).fetchone()
        if not target:
            flash("User not found.", "danger")
            return redirect(url_for("admin.dashboard"))

        conn.execute(
            "UPDATE users SET role = ?, organization = ?, department = ?, designation = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
            (role, org_clean, dept_clean, designation, target_user_id),
        )
        tokens = sync_user_attributes(
            target_user_id,
            org_clean,
            dept_clean,
            role,
            designation,
            assigned_by=admin_user["id"],
            conn=conn,
        )
        conn.commit()
    finally:
        conn.close()

    cpabe_service = get_cpabe_service(
        key_folder=current_app.config["KEY_FOLDER"],
        pairing_group=current_app.config["PAIRING_GROUP"],
    )
    cpabe_service.regenerate_user_key(target_user_id, tokens)

    log_event(
        admin_user["id"],
        "ATTRIBUTE_CHANGE",
        details=(
            f"Updated user #{target_user_id} ({target['email']}) -> "
            f"role={role}, org={org_clean}, dept={dept_clean}, designation={designation or 'none'}; "
            "CP-ABE key regenerated"
        ),
        status="SUCCESS",
    )
    flash("User attributes updated and CP-ABE secret key regenerated.", "success")
    return redirect(url_for("admin.dashboard"))


@admin_bp.route("/users/<int:target_user_id>/toggle-status", methods=["POST"])
@roles_required("admin")
def toggle_user_status(target_user_id: int):
    admin_user = get_current_user()
    if target_user_id == admin_user["id"]:
        flash("You cannot deactivate your own active administrator account.", "warning")
        return redirect(url_for("admin.dashboard"))

    conn = get_connection()
    try:
        target = conn.execute("SELECT * FROM users WHERE id = ?", (target_user_id,)).fetchone()
        if not target:
            flash("User not found.", "danger")
            return redirect(url_for("admin.dashboard"))

        new_active = 0 if target["is_active"] else 1
        conn.execute(
            "UPDATE users SET is_active = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
            (new_active, target_user_id),
        )
        conn.commit()
    finally:
        conn.close()

    state_label = "activated" if new_active else "deactivated"
    log_event(
        admin_user["id"],
        "ADMIN_ACTION",
        details=f"Account #{target_user_id} ({target['email']}) {state_label}",
        status="SUCCESS",
    )
    flash(f"User account {state_label}.", "info")
    return redirect(url_for("admin.dashboard"))


@admin_bp.route("/users/<int:target_user_id>/verify", methods=["POST"])
@roles_required("admin")
def verify_user_manual(target_user_id: int):
    admin_user = get_current_user()
    conn = get_connection()
    try:
        target = conn.execute("SELECT * FROM users WHERE id = ?", (target_user_id,)).fetchone()
        if not target:
            flash("User not found.", "danger")
            return redirect(url_for("admin.dashboard"))

        conn.execute(
            "UPDATE users SET is_verified = 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
            (target_user_id,),
        )
        conn.commit()
    finally:
        conn.close()

    log_event(
        admin_user["id"],
        "ADMIN_ACTION",
        details=f"Manually verified user #{target_user_id} ({target['email']})",
        status="SUCCESS",
    )
    flash("User email verification status confirmed.", "success")
    return redirect(url_for("admin.dashboard"))


@admin_bp.route("/access-requests/<int:req_id>/<decision>", methods=["POST"])
@roles_required("admin")
def review_access_request(req_id: int, decision: str):
    admin_user = get_current_user()
    if decision not in {"approved", "rejected"}:
        flash("Invalid decision.", "danger")
        return redirect(url_for("admin.dashboard"))

    note = sanitize_text(request.form.get("review_note", ""), max_length=250)
    conn = get_connection()
    try:
        req_row = conn.execute("SELECT * FROM access_requests WHERE id = ?", (req_id,)).fetchone()
        if not req_row:
            flash("Access request not found.", "danger")
            return redirect(url_for("admin.dashboard"))

        conn.execute(
            "UPDATE access_requests SET status = ?, reviewed_by = ?, review_note = ?, reviewed_at = CURRENT_TIMESTAMP WHERE id = ?",
            (decision, admin_user["id"], note, req_id),
        )
        conn.commit()
    finally:
        conn.close()

    log_event(
        admin_user["id"],
        "ADMIN_ACTION",
        document_id=req_row["document_id"],
        details=f"Access request #{req_id} marked as {decision}",
        status="SUCCESS",
    )
    flash(f"Access request #{req_id} marked as {decision}.", "info")
    return redirect(url_for("admin.dashboard"))
