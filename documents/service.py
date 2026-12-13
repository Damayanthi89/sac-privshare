"""Document management service: encrypt/upload, list, decrypt, delete, and access requests."""

import mimetypes
import os
import uuid
from flask import current_app

from access_control.attributes import get_user_attribute_tokens
from access_control.policy import (
    PolicyValidationError,
    evaluate_policy_for_attributes,
    validate_and_normalize_policy,
)
from audit.logger import log_event
from encryption.aes_gcm_service import DecryptionVerificationError
from encryption.cpabe_service import PolicyMismatchError
from encryption.hybrid_service import get_hybrid_service
from models.database import get_connection
from security.validators import (
    ValidationError,
    safe_resolve_under,
    sanitize_text,
    validate_file_content,
    validate_filename_safe,
)


class DocumentError(Exception):
    """Domain error raised during document operations."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _encrypted_folder() -> str:
    folder = current_app.config["ENCRYPTED_FOLDER"]
    os.makedirs(folder, mode=0o700, exist_ok=True)
    return folder


def _hybrid():
    return get_hybrid_service(
        key_folder=current_app.config["KEY_FOLDER"],
        pairing_group=current_app.config["PAIRING_GROUP"],
    )


def upload_and_encrypt_document(
    user: dict,
    file_storage,
    policy_raw: str,
    is_private: bool = False,
) -> dict:
    if not file_storage or not file_storage.filename:
        raise DocumentError("Please select a file to upload.", 400)

    allowed_exts = current_app.config["ALLOWED_EXTENSIONS"]
    max_size = int(current_app.config["MAX_UPLOAD_SIZE"])

    try:
        safe_name, ext = validate_filename_safe(file_storage.filename, allowed_exts)
        policy = validate_and_normalize_policy(policy_raw)
    except (ValidationError, PolicyValidationError) as exc:
        raise DocumentError(str(exc), 400) from exc

    conn = get_connection()
    try:
        existing = conn.execute(
            "SELECT id FROM documents WHERE filename = ? AND owner_id = ? LIMIT 1",
            (safe_name, user["id"]),
        ).fetchone()
    finally:
        conn.close()

    if existing:
        raise DocumentError(
            f"A document named '{safe_name}' already exists in your files.",
            409,
        )

    file_data = file_storage.stream.read(max_size + 1)
    if len(file_data) > max_size:
        raise DocumentError(
            f"File size exceeds the {max_size // (1024 * 1024)} MB limit.",
            413,
        )

    try:
        validate_file_content(ext, file_data)
    except ValidationError as exc:
        raise DocumentError(str(exc), 400) from exc

    bundle = _hybrid().encrypt_document(file_data, policy)

    storage_filename = f"{uuid.uuid4().hex}.abe"
    enc_folder = _encrypted_folder()
    encrypted_path = safe_resolve_under(enc_folder, os.path.join(enc_folder, storage_filename))

    with open(encrypted_path, "wb") as f:
        f.write(bundle.package_bytes)
    try:
        os.chmod(encrypted_path, 0o600)
    except OSError:
        pass

    stored_path = (
        os.path.join("encrypted", storage_filename)
        if os.path.abspath(enc_folder) == os.path.abspath(os.path.join(current_app.config["BASE_DIR"], "encrypted"))
        else encrypted_path
    )

    content_type = (
        file_storage.mimetype
        or mimetypes.guess_type(safe_name)[0]
        or "application/octet-stream"
    )

    conn = get_connection()
    try:
        cursor = conn.execute(
            """
            INSERT INTO documents
            (filename, original_filename, content_type, file_size, encrypted_path,
             owner_id, access_policy, encryption_algorithm, is_private, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'encrypted')
            """,
            (
                safe_name,
                safe_name,
                content_type,
                len(file_data),
                stored_path,
                user["id"],
                policy,
                "BSW07 CP-ABE + AES-256-GCM",
                1 if is_private else 0,
            ),
        )
        doc_id = cursor.lastrowid
        conn.execute(
            "INSERT INTO document_access_policies (document_id, policy_expression, created_by) VALUES (?, ?, ?)",
            (doc_id, policy, user["id"]),
        )
        conn.execute(
            "INSERT INTO encrypted_key_packages (document_id, package_format, abe_ciphertext, kdf_algorithm, scheme) VALUES (?, 'abe_bundle_v1', ?, ?, ?)",
            (doc_id, bundle.abe_ciphertext_b64, bundle.kdf, bundle.scheme),
        )
        conn.commit()
        doc_row = conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
    except Exception:
        if os.path.isfile(encrypted_path):
            os.remove(encrypted_path)
        raise
    finally:
        conn.close()

    log_event(
        user["id"],
        "UPLOAD",
        filename=safe_name,
        document_id=doc_id,
        details=f"Uploaded document ({len(file_data)} bytes); private={bool(is_private)}",
        status="SUCCESS",
    )
    log_event(
        user["id"],
        "ENCRYPTION_SUCCESS",
        filename=safe_name,
        document_id=doc_id,
        details=f"Encrypted with BSW07 CP-ABE + AES-256-GCM under policy: {policy}",
        status="SUCCESS",
    )
    return dict(doc_row)


def list_owned_documents(user_id: int) -> list[dict]:
    conn = get_connection()
    try:
        rows = conn.execute(
            """
            SELECT d.*, u.username AS owner_username, u.full_name AS owner_name, u.email AS owner_email
            FROM documents d
            JOIN users u ON d.owner_id = u.id
            WHERE d.owner_id = ?
            ORDER BY d.uploaded_at DESC, d.id DESC
            """,
            (user_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def list_shared_documents(user: dict) -> list[dict]:
    user_attrs = get_user_attribute_tokens(user)
    conn = get_connection()
    try:
        rows = conn.execute(
            """
            SELECT d.*, u.username AS owner_username, u.full_name AS owner_name,
                   u.email AS owner_email, u.department AS owner_department
            FROM documents d
            JOIN users u ON d.owner_id = u.id
            WHERE d.owner_id != ? AND d.is_private = 0
            ORDER BY d.uploaded_at DESC, d.id DESC
            """,
            (user["id"],),
        ).fetchall()

        req_rows = conn.execute(
            "SELECT document_id, status FROM access_requests WHERE requester_id = ? ORDER BY id DESC",
            (user["id"],),
        ).fetchall()
        req_map = {}
        for rr in req_rows:
            if rr["document_id"] not in req_map:
                req_map[rr["document_id"]] = rr["status"]

        results = []
        for row in rows:
            item = dict(row)
            item["is_eligible"] = evaluate_policy_for_attributes(item["access_policy"], user_attrs)
            item["request_status"] = req_map.get(item["id"])
            results.append(item)
        return results
    finally:
        conn.close()


def get_document_by_id(doc_id: int) -> dict | None:
    conn = get_connection()
    try:
        row = conn.execute(
            """
            SELECT d.*, u.username AS owner_username, u.full_name AS owner_name,
                   u.email AS owner_email, u.organization AS owner_org,
                   u.department AS owner_dept, u.role AS owner_role
            FROM documents d
            JOIN users u ON d.owner_id = u.id
            WHERE d.id = ?
            """,
            (doc_id,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_key_package_info(doc_id: int) -> dict | None:
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT package_format, kdf_algorithm, scheme, created_at FROM encrypted_key_packages WHERE document_id = ?",
            (doc_id,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def _resolve_document_disk_path(doc: dict) -> str:
    enc_folder = _encrypted_folder()
    raw_path = doc["encrypted_path"]
    candidate = raw_path if os.path.isabs(raw_path) else os.path.join(enc_folder, os.path.basename(raw_path))
    return safe_resolve_under(enc_folder, candidate)


def decrypt_document_for_user(doc_id: int, user: dict) -> tuple[bytes, dict]:
    doc = get_document_by_id(doc_id)
    if not doc:
        log_event(
            user["id"],
            "ACCESS_DENIED",
            filename=f"doc_id:{doc_id}",
            details="Requested document does not exist",
            status="DENIED",
        )
        raise DocumentError("Document not found.", 404)

    if doc["is_private"] and doc["owner_id"] != user["id"]:
        log_event(
            user["id"],
            "UNAUTHORIZED_ACCESS",
            filename=doc["filename"],
            document_id=doc["id"],
            details="Attempted access to another user's private document",
            status="DENIED",
        )
        raise DocumentError("Access denied: this document is private to its owner.", 403)

    try:
        encrypted_path = _resolve_document_disk_path(doc)
    except ValidationError as exc:
        log_event(
            user["id"],
            "UNAUTHORIZED_ACCESS",
            filename=doc["filename"],
            document_id=doc["id"],
            details="Unsafe storage path rejected",
            status="DENIED",
        )
        raise DocumentError("Invalid document storage location.", 403) from exc

    if not os.path.isfile(encrypted_path):
        log_event(
            user["id"],
            "DECRYPTION_FAILURE",
            filename=doc["filename"],
            document_id=doc["id"],
            details="Encrypted file missing from storage",
            status="FAILURE",
        )
        raise DocumentError("Encrypted file could not be found in storage.", 404)

    with open(encrypted_path, "rb") as f:
        package_bytes = f.read()

    user_attrs = get_user_attribute_tokens(user)

    try:
        plaintext = _hybrid().decrypt_document(
            package_bytes,
            user_attributes=user_attrs,
            user_id=user["id"],
        )
    except PolicyMismatchError as exc:
        log_event(
            user["id"],
            "POLICY_MISMATCH_DENIED",
            filename=doc["filename"],
            document_id=doc["id"],
            details="Access Denied — Attributes Do Not Match Policy",
            status="DENIED",
        )
        raise DocumentError(
            "Access Denied — Attributes Do Not Match Policy",
            403,
        ) from exc
    except DecryptionVerificationError as exc:
        log_event(
            user["id"],
            "DECRYPTION_FAILURE",
            filename=doc["filename"],
            document_id=doc["id"],
            details="Decryption Failed — Integrity Check Error",
            status="FAILURE",
        )
        raise DocumentError(
            "Decryption Failed — File Integrity Verification Failed",
            403,
        ) from exc

    log_event(
        user["id"],
        "DECRYPTION_SUCCESS",
        filename=doc["filename"],
        document_id=doc["id"],
        details="Policy Matched — File Decrypted",
        status="SUCCESS",
    )
    return plaintext, doc


def update_document_policy(document_id: int, owner_user: dict, new_policy_str: str) -> dict:
    """Re-encrypt an existing document under a new validated CP-ABE policy (owner-only)."""
    doc = get_document_by_id(document_id)
    if not doc:
        raise DocumentError("Document not found.", 404)

    if doc["owner_id"] != owner_user["id"]:
        log_event(
            owner_user["id"],
            "UNAUTHORIZED_ACCESS",
            filename=doc["filename"],
            document_id=doc["id"],
            details="Non-owner attempted to change document policy",
            status="DENIED",
        )
        raise DocumentError("Access denied: only the document owner can change its policy.", 403)

    try:
        new_policy = validate_and_normalize_policy(new_policy_str)
    except PolicyValidationError as exc:
        raise DocumentError(str(exc), 400) from exc

    try:
        encrypted_path = _resolve_document_disk_path(doc)
    except ValidationError as exc:
        raise DocumentError("Invalid document storage location.", 403) from exc

    if not os.path.isfile(encrypted_path):
        raise DocumentError("Encrypted file could not be found in storage.", 404)

    with open(encrypted_path, "rb") as f:
        existing_package_bytes = f.read()

    owner_attrs = get_user_attribute_tokens(owner_user)
    hybrid = _hybrid()

    try:
        plaintext = hybrid.decrypt_document(
            existing_package_bytes,
            user_attributes=owner_attrs,
            user_id=owner_user["id"],
        )
    except PolicyMismatchError as exc:
        log_event(
            owner_user["id"],
            "POLICY_MISMATCH_DENIED",
            filename=doc["filename"],
            document_id=doc["id"],
            details="Owner attributes could not decrypt existing bundle for re-encryption",
            status="DENIED",
        )
        raise DocumentError("Access Denied — Attributes Do Not Match Policy", 403) from exc
    except DecryptionVerificationError as exc:
        raise DocumentError("Decryption Failed — File Integrity Verification Failed", 403) from exc

    new_bundle = hybrid.encrypt_document(plaintext, new_policy)

    # Atomic replace on disk so an interrupted write never corrupts the existing bundle
    tmp_path = f"{encrypted_path}.{uuid.uuid4().hex}.tmp"
    with open(tmp_path, "wb") as f:
        f.write(new_bundle.package_bytes)
    try:
        os.chmod(tmp_path, 0o600)
    except OSError:
        pass
    os.replace(tmp_path, encrypted_path)

    old_policy = doc["access_policy"]
    conn = get_connection()
    try:
        conn.execute(
            "UPDATE documents SET access_policy = ? WHERE id = ?",
            (new_policy, doc["id"]),
        )
        conn.execute(
            """
            INSERT INTO document_access_policies (document_id, policy_expression, created_by)
            VALUES (?, ?, ?)
            ON CONFLICT(document_id) DO UPDATE SET
                policy_expression = excluded.policy_expression,
                created_by = excluded.created_by,
                created_at = CURRENT_TIMESTAMP
            """,
            (doc["id"], new_policy, owner_user["id"]),
        )
        conn.execute(
            """
            INSERT INTO encrypted_key_packages (document_id, package_format, abe_ciphertext, kdf_algorithm, scheme)
            VALUES (?, 'abe_bundle_v1', ?, ?, ?)
            ON CONFLICT(document_id) DO UPDATE SET
                abe_ciphertext = excluded.abe_ciphertext,
                kdf_algorithm = excluded.kdf_algorithm,
                scheme = excluded.scheme,
                created_at = CURRENT_TIMESTAMP
            """,
            (doc["id"], new_bundle.abe_ciphertext_b64, new_bundle.kdf, new_bundle.scheme),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM documents WHERE id = ?", (doc["id"],)).fetchone()
    finally:
        conn.close()

    log_event(
        owner_user["id"],
        "POLICY_UPDATED",
        filename=doc["filename"],
        document_id=doc["id"],
        details=f"Policy re-encrypted: '{old_policy}' -> '{new_policy}'",
        status="SUCCESS",
    )
    return dict(updated)


def delete_document_for_user(doc_id: int, user: dict) -> str:
    doc = get_document_by_id(doc_id)
    if not doc:
        raise DocumentError("Document not found.", 404)

    if doc["owner_id"] != user["id"] and user["role"].lower() != "admin":
        log_event(
            user["id"],
            "UNAUTHORIZED_ACCESS",
            filename=doc["filename"],
            document_id=doc["id"],
            details="Attempted unauthorized document deletion",
            status="DENIED",
        )
        raise DocumentError("Access denied: you do not own this document.", 403)

    conn = get_connection()
    try:
        refs = conn.execute(
            "SELECT COUNT(*) AS cnt FROM documents WHERE encrypted_path = ? AND id != ?",
            (doc["encrypted_path"], doc["id"]),
        ).fetchone()["cnt"]
        conn.execute("DELETE FROM documents WHERE id = ?", (doc["id"],))
        conn.commit()
    finally:
        conn.close()

    if refs == 0:
        try:
            enc_path = _resolve_document_disk_path(doc)
            if os.path.isfile(enc_path):
                os.remove(enc_path)
        except Exception:
            pass

    log_event(
        user["id"],
        "DOCUMENT_DELETE",
        filename=doc["filename"],
        details=f"Deleted document ID {doc['id']} ({doc['filename']})",
        status="SUCCESS",
    )
    return doc["filename"]


def submit_access_request(doc_id: int, user: dict, reason: str) -> None:
    doc = get_document_by_id(doc_id)
    if not doc or doc["is_private"]:
        raise DocumentError("Document not available for access requests.", 404)
    if doc["owner_id"] == user["id"]:
        raise DocumentError("You are already the owner of this document.", 400)

    clean_reason = sanitize_text(reason, max_length=300)
    if len(clean_reason) < 5:
        raise DocumentError("Please provide a brief reason (at least 5 characters).", 400)

    conn = get_connection()
    try:
        existing = conn.execute(
            "SELECT id FROM access_requests WHERE document_id = ? AND requester_id = ? AND status = 'pending'",
            (doc_id, user["id"]),
        ).fetchone()
        if existing:
            raise DocumentError("You already have a pending access request for this document.", 409)

        conn.execute(
            "INSERT INTO access_requests (document_id, requester_id, reason, status) VALUES (?, ?, ?, 'pending')",
            (doc_id, user["id"], clean_reason),
        )
        conn.commit()
    finally:
        conn.close()

    log_event(
        user["id"],
        "ACCESS_REQUEST_SUBMITTED",
        filename=doc["filename"],
        document_id=doc_id,
        details="User requested access to shared document",
        status="SUCCESS",
    )
