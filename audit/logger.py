"""Immutable SQLite audit logger for PrivShare security events."""

from flask import has_request_context, request
from models.database import get_connection


def _safe_details(details: str | None) -> str | None:
    if details is None:
        return None
    text = str(details).strip()
    return (text[:497] + "...") if len(text) > 500 else text


def _get_client_ip(explicit_ip: str | None = None) -> str | None:
    if explicit_ip is not None:
        return explicit_ip
    if has_request_context():
        forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        return forwarded or request.remote_addr
    return None


def log_event(
    user_id: int | None,
    action: str,
    filename: str | None = None,
    details: str | None = None,
    *,
    document_id: int | None = None,
    status: str = "SUCCESS",
    ip_address: str | None = None,
    db_path: str | None = None,
) -> None:
    """Record an append-only audit entry without logging passwords, keys, or document contents."""
    action_clean = str(action).strip().upper()
    status_clean = str(status).strip().upper()
    client_ip = _get_client_ip(ip_address)
    safe_detail = _safe_details(details)

    conn = get_connection(db_path)
    try:
        conn.execute(
            """
            INSERT INTO audit_logs
            (user_id, action, event_type, document_id, filename, status, details, ip_address)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                action_clean,
                action_clean,
                document_id,
                filename,
                status_clean,
                safe_detail,
                client_ip,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def get_audit_logs(
    limit: int = 100,
    action: str | None = None,
    status: str | None = None,
    user_id: int | None = None,
    document_id: int | None = None,
    db_path: str | None = None,
) -> list[dict]:
    """Query audit logs with optional filtering."""
    clauses = []
    params: list = []

    if action:
        clauses.append("a.action = ?")
        params.append(action.strip().upper())
    if status:
        clauses.append("a.status = ?")
        params.append(status.strip().upper())
    if user_id is not None:
        clauses.append("a.user_id = ?")
        params.append(int(user_id))
    if document_id is not None:
        clauses.append("a.document_id = ?")
        params.append(int(document_id))

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(int(limit))

    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            f"""
            SELECT a.*, u.username, u.email, u.full_name, u.role
            FROM audit_logs a
            LEFT JOIN users u ON a.user_id = u.id
            {where_sql}
            ORDER BY a.id DESC
            LIMIT ?
            """,
            params,
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def get_document_logs(document_id: int, limit: int = 50, db_path: str | None = None) -> list[dict]:
    return get_audit_logs(limit=limit, document_id=document_id, db_path=db_path)


def get_user_logs(user_id: int, limit: int = 30, db_path: str | None = None) -> list[dict]:
    return get_audit_logs(limit=limit, user_id=user_id, db_path=db_path)
