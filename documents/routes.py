"""Flask routes for dashboard, upload, documents, shared view, details, and decryption."""

from io import BytesIO
from flask import (
    Blueprint,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)

from access_control.attributes import (
    AITAM_DEPARTMENTS,
    ORDERED_ROLES,
    get_user_attribute_tokens,
)
from access_control.policy import (
    POLICY_PRESETS,
    PolicyValidationError,
    build_policy_from_fields,
    evaluate_policy_for_attributes,
    validate_and_normalize_policy,
)
from audit.logger import get_audit_logs, get_document_logs, get_user_logs, log_event
from documents.service import (
    DocumentError,
    decrypt_document_for_user,
    delete_document_for_user,
    get_document_by_id,
    get_key_package_info,
    list_owned_documents,
    list_shared_documents,
    submit_access_request,
    update_document_policy,
    upload_and_encrypt_document,
)
from models.database import get_connection
from security.decorators import get_current_user, login_required, roles_required
from security.validators import ValidationError, sanitize_text, validate_filename_safe

documents_bp = Blueprint("documents", __name__)


@documents_bp.route("/dashboard")
@login_required
def dashboard():
    user = get_current_user()
    owned = list_owned_documents(user["id"])
    shared = list_shared_documents(user)
    accessible_shared = [d for d in shared if d["is_eligible"]]

    recent_activity = (
        get_audit_logs(limit=8)
        if user["role"].lower() == "admin"
        else get_user_logs(user["id"], limit=8)
    )
    user_attrs = get_user_attribute_tokens(user)

    return render_template(
        "dashboard.html",
        user=user,
        user_attributes=user_attrs,
        total_documents=len(owned),
        accessible_documents=len(accessible_shared),
        total_shared=len(shared),
        recent_documents=owned[:5],
        recent_shared=accessible_shared[:5],
        recent_activity=recent_activity,
    )


@documents_bp.route("/upload", methods=["GET", "POST"])
@roles_required("faculty", "dean", "principal", "director", "admin")
def upload_file():
    user = get_current_user()
    default_policy = current_app.config.get("DEFAULT_POLICY", "organization_aitam and department_cse and role_faculty")

    if request.method == "GET":
        return render_template(
            "upload.html",
            user=user,
            policy=default_policy,
            presets=POLICY_PRESETS,
            departments=AITAM_DEPARTMENTS,
            roles=ORDERED_ROLES,
            allowed_extensions=sorted(current_app.config["ALLOWED_EXTENSIONS"]),
            max_upload_mb=int(current_app.config["MAX_UPLOAD_SIZE"]) // (1024 * 1024),
        )

    policy_mode = request.form.get("policy_mode", "preset").strip()
    policy_raw = request.form.get("access_policy", "").strip()

    if policy_mode == "builder":
        try:
            policy_depts = request.form.getlist("policy_depts")
            single_dept = request.form.get("policy_dept", "").strip()
            if single_dept and single_dept not in policy_depts:
                policy_depts.append(single_dept)
            policy_raw = build_policy_from_fields(
                organization=request.form.get("policy_org", ""),
                departments=policy_depts,
                roles=request.form.getlist("policy_roles"),
                designations=request.form.getlist("policy_designations"),
            )
        except PolicyValidationError as exc:
            flash(str(exc), "danger")
            return (
                render_template(
                    "upload.html",
                    user=user,
                    policy=default_policy,
                    presets=POLICY_PRESETS,
                    departments=AITAM_DEPARTMENTS,
                    roles=ORDERED_ROLES,
                    allowed_extensions=sorted(current_app.config["ALLOWED_EXTENSIONS"]),
                    max_upload_mb=int(current_app.config["MAX_UPLOAD_SIZE"]) // (1024 * 1024),
                    error=str(exc),
                ),
                400,
            )
    elif not policy_raw:
        policy_raw = default_policy

    is_private = request.form.get("is_private") == "on"
    file_obj = request.files.get("file")

    try:
        doc = upload_and_encrypt_document(
            user=user,
            file_storage=file_obj,
            policy_raw=policy_raw,
            is_private=is_private,
        )
        flash(
            f"Encrypted & Saved: {doc['filename']}",
            "success",
        )
        return redirect(url_for("documents.document_detail", doc_id=doc["id"]))
    except DocumentError as exc:
        return (
            render_template(
                "upload.html",
                user=user,
                policy=policy_raw or default_policy,
                presets=POLICY_PRESETS,
                departments=AITAM_DEPARTMENTS,
                roles=ORDERED_ROLES,
                allowed_extensions=sorted(current_app.config["ALLOWED_EXTENSIONS"]),
                max_upload_mb=int(current_app.config["MAX_UPLOAD_SIZE"]) // (1024 * 1024),
                error=exc.message,
            ),
            exc.status_code,
        )


@documents_bp.route("/documents")
@login_required
def my_documents():
    user = get_current_user()
    docs = list_owned_documents(user["id"])
    user_attrs = get_user_attribute_tokens(user)
    for d in docs:
        d["is_eligible"] = evaluate_policy_for_attributes(d["access_policy"], user_attrs)

    conn = get_connection()
    try:
        rows = conn.execute(
            """
            SELECT ar.*, d.filename, u.full_name AS requester_name, u.email AS requester_email,
                   u.department AS requester_dept, u.role AS requester_role
            FROM access_requests ar
            JOIN documents d ON ar.document_id = d.id
            JOIN users u ON ar.requester_id = u.id
            WHERE d.owner_id = ?
            ORDER BY ar.created_at DESC
            """,
            (user["id"],),
        ).fetchall()
        owner_requests = [dict(r) for r in rows]
    finally:
        conn.close()

    return render_template(
        "documents.html",
        user=user,
        documents=docs,
        owner_requests=owner_requests,
    )


@documents_bp.route("/shared")
@login_required
def shared_documents():
    user = get_current_user()
    shared = list_shared_documents(user)
    user_attrs = get_user_attribute_tokens(user)
    return render_template(
        "shared.html",
        user=user,
        documents=shared,
        user_attributes=user_attrs,
    )


@documents_bp.route("/documents/<int:doc_id>")
@login_required
def document_detail(doc_id: int):
    user = get_current_user()
    doc = get_document_by_id(doc_id)
    if not doc:
        return (
            render_template(
                "error.html",
                code=404,
                title="Document Not Found",
                message="The requested document does not exist.",
            ),
            404,
        )

    is_owner = doc["owner_id"] == user["id"]
    is_admin = user["role"].lower() == "admin"

    if doc["is_private"] and not (is_owner or is_admin):
        log_event(
            user["id"],
            "UNAUTHORIZED_ACCESS",
            filename=doc["filename"],
            document_id=doc["id"],
            details="Blocked IDOR attempt on private document details",
            status="DENIED",
        )
        return (
            render_template(
                "error.html",
                code=403,
                title="Access Denied",
                message="You do not have permission to view this private document.",
            ),
            403,
        )

    user_attrs = get_user_attribute_tokens(user)
    is_eligible = evaluate_policy_for_attributes(doc["access_policy"], user_attrs)
    key_pkg = get_key_package_info(doc["id"])

    if is_owner or is_admin:
        doc_logs = get_document_logs(doc["id"], limit=30)
    else:
        doc_logs = [
            entry for entry in get_document_logs(doc["id"], limit=30) if entry["user_id"] == user["id"]
        ]

    return render_template(
        "document_detail.html",
        user=user,
        document=doc,
        key_package=key_pkg,
        is_owner=is_owner,
        is_eligible=is_eligible,
        user_attributes=user_attrs,
        doc_logs=doc_logs,
    )


@documents_bp.route("/documents/<int:doc_id>/decrypt", methods=["GET", "POST"])
@login_required
def decrypt_by_id(doc_id: int):
    user = get_current_user()
    try:
        plaintext, doc = decrypt_document_for_user(doc_id, user)
        return send_file(
            BytesIO(plaintext),
            as_attachment=True,
            download_name=doc["filename"],
            mimetype=doc.get("content_type") or "application/octet-stream",
        )
    except DocumentError as exc:
        return (
            render_template(
                "error.html",
                code=exc.status_code,
                title="Decryption Rejected" if exc.status_code == 403 else "Document Error",
                message=exc.message,
            ),
            exc.status_code,
        )


@documents_bp.route("/decrypt/<filename>")
@login_required
def decrypt_file(filename: str):
    user = get_current_user()
    try:
        safe_name, _ = validate_filename_safe(filename, current_app.config["ALLOWED_EXTENSIONS"])
    except ValidationError:
        return (
            render_template(
                "error.html",
                code=400,
                title="Invalid Filename",
                message="The requested filename is invalid.",
            ),
            400,
        )

    conn = get_connection()
    try:
        doc = conn.execute(
            "SELECT id FROM documents WHERE filename = ? AND owner_id = ? ORDER BY uploaded_at DESC, id DESC LIMIT 1",
            (safe_name, user["id"]),
        ).fetchone()
    finally:
        conn.close()

    if not doc:
        log_event(
            user["id"],
            "UNAUTHORIZED_ACCESS",
            filename=safe_name,
            details="Document does not belong to this user",
            status="DENIED",
        )
        return (
            render_template(
                "error.html",
                code=403,
                title="Access Denied",
                message="Access denied: document does not belong to you.",
            ),
            403,
        )

    return decrypt_by_id(doc["id"])


@documents_bp.route("/documents/<int:doc_id>/policy", methods=["POST"])
@login_required
def update_policy(doc_id: int):
    user = get_current_user()
    new_policy = request.form.get("access_policy", "")
    try:
        update_document_policy(doc_id, user, new_policy)
        flash("Policy Updated — File Re-Encrypted", "success")
        return redirect(url_for("documents.document_detail", doc_id=doc_id))
    except DocumentError as exc:
        if exc.status_code == 400:
            flash(exc.message, "danger")
            return redirect(url_for("documents.document_detail", doc_id=doc_id))
        return (
            render_template(
                "error.html",
                code=exc.status_code,
                title="Access Denied" if exc.status_code == 403 else "Policy Update Failed",
                message=exc.message,
            ),
            exc.status_code,
        )


@documents_bp.route("/documents/<int:doc_id>/delete", methods=["POST"])
@login_required
def delete_document(doc_id: int):
    user = get_current_user()
    try:
        deleted_name = delete_document_for_user(doc_id, user)
        flash(f"Document '{deleted_name}' deleted permanently.", "info")
        return redirect(url_for("documents.my_documents"))
    except DocumentError as exc:
        return (
            render_template(
                "error.html",
                code=exc.status_code,
                title="Access Denied" if exc.status_code == 403 else "Delete Failed",
                message=exc.message,
            ),
            exc.status_code,
        )


@documents_bp.route("/documents/<int:doc_id>/request-access", methods=["POST"])
@login_required
def request_access(doc_id: int):
    user = get_current_user()
    reason = request.form.get("reason", "")
    try:
        submit_access_request(doc_id, user, reason)
        flash("Access request submitted for review.", "success")
    except DocumentError as exc:
        flash(exc.message, "danger")
    return redirect(url_for("documents.shared_documents"))


@documents_bp.route("/documents/access-requests/<int:req_id>/<decision>", methods=["POST"])
@roles_required("faculty", "dean", "principal", "director", "admin")
def review_owner_access_request(req_id: int, decision: str):
    user = get_current_user()
    if decision not in {"approved", "rejected"}:
        flash("Invalid decision.", "danger")
        return redirect(url_for("documents.my_documents"))

    note = sanitize_text(request.form.get("review_note", ""), max_length=250)
    conn = get_connection()
    try:
        row = conn.execute(
            """
            SELECT ar.*, d.owner_id, d.filename
            FROM access_requests ar
            JOIN documents d ON ar.document_id = d.id
            WHERE ar.id = ?
            """,
            (req_id,),
        ).fetchone()
        if not row:
            flash("Access request not found.", "danger")
            return redirect(url_for("documents.my_documents"))

        if row["owner_id"] != user["id"] and user["role"].lower() != "admin":
            log_event(
                user["id"],
                "UNAUTHORIZED_ACCESS",
                filename=row["filename"],
                document_id=row["document_id"],
                details="Attempted to review access request for another owner's document",
                status="DENIED",
            )
            return (
                render_template(
                    "error.html",
                    code=403,
                    title="Access Denied",
                    message="You can only review access requests for documents you own.",
                ),
                403,
            )

        conn.execute(
            "UPDATE access_requests SET status = ?, reviewed_by = ?, review_note = ?, reviewed_at = CURRENT_TIMESTAMP WHERE id = ?",
            (decision, user["id"], note, req_id),
        )
        conn.commit()
    finally:
        conn.close()

    log_event(
        user["id"],
        "ACCESS_REQUEST_REVIEWED",
        filename=row["filename"],
        document_id=row["document_id"],
        details=f"Owner marked access request #{req_id} as {decision}",
        status="SUCCESS",
    )
    flash(f"Access request marked as {decision}.", "info")
    return redirect(url_for("documents.my_documents"))


@documents_bp.route("/policy")
@login_required
def access_policy():
    user = get_current_user()
    user_attrs = get_user_attribute_tokens(user)
    return render_template(
        "policy.html",
        user=user,
        policy=current_app.config.get("DEFAULT_POLICY"),
        presets=POLICY_PRESETS,
        user_attributes=user_attrs,
    )


@documents_bp.route("/api/validate-policy", methods=["POST"])
@login_required
def api_validate_policy():
    payload = request.get_json(silent=True) or {}
    raw_policy = payload.get("policy", "")
    try:
        normalized = validate_and_normalize_policy(raw_policy)
        return jsonify({"valid": True, "normalized": normalized})
    except PolicyValidationError as exc:
        return jsonify({"valid": False, "error": str(exc)}), 400
