"""Controlled demo seeding script for faculty review inside sac.

Creates sample Admin, Faculty, HOD Faculty, and Student accounts plus sample
non-confidential demo documents encrypted with genuine BSW07 CP-ABE + AES-256-GCM.
"""

import os
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from werkzeug.security import generate_password_hash
from access_control.attributes import sync_user_attributes
from audit.logger import log_event
from encryption.cpabe_service import get_cpabe_service
from encryption.hybrid_service import get_hybrid_service
from models.database import get_connection, init_db


DEMO_PASSWORD = os.environ.get("PRIVSHARE_DEMO_PASSWORD", "DemoPass@123")

DEMO_USERS = [
    {
        "username": "admin_demo",
        "full_name": "System Administrator",
        "email": "admin.demo@college.edu",
        "role": "admin",
        "organization": "A",
        "department": "CSE",
        "designation": "Admin",
    },
    {
        "username": "faculty_demo",
        "full_name": "Dr. Priya Nair",
        "email": "priya.faculty@college.edu",
        "role": "faculty",
        "organization": "A",
        "department": "CSE",
        "designation": "Associate Professor",
    },
    {
        "username": "hod_demo",
        "full_name": "Dr. Rajesh Kulkarni",
        "email": "hod.cse@college.edu",
        "role": "faculty",
        "organization": "A",
        "department": "CSE",
        "designation": "HOD",
    },
    {
        "username": "student_demo",
        "full_name": "Aarav Sharma",
        "email": "aarav.student@college.edu",
        "role": "student",
        "organization": "A",
        "department": "CSE",
        "designation": "Student",
    },
]

DEMO_DOCS = [
    {
        "filename": "demo_faculty_grading_rubric.txt",
        "owner_email": "priya.faculty@college.edu",
        "policy": "organization_a and department_cse and role_faculty",
        "is_private": 0,
        "content": (
            b"DEMO DOCUMENT (Non-Confidential)\n"
            b"Course: CS401 Applied Cryptography\n"
            b"Grading Rubric: Theory 60%, Lab 40%.\n"
            b"Policy: organization_a and department_cse and role_faculty\n"
        ),
    },
    {
        "filename": "demo_cse_lab_schedule.txt",
        "owner_email": "priya.faculty@college.edu",
        "policy": "organization_a and department_cse and (role_faculty or role_student)",
        "is_private": 0,
        "content": (
            b"DEMO DOCUMENT (Non-Confidential)\n"
            b"CSE Cryptography Lab Schedule - Semester 8\n"
            b"Lab Hours: Tuesday & Thursday 14:00 - 16:00.\n"
            b"Policy: organization_a and department_cse and (role_faculty or role_student)\n"
        ),
    },
    {
        "filename": "demo_hod_accreditation_summary.txt",
        "owner_email": "hod.cse@college.edu",
        "policy": "organization_a and department_cse and designation_hod",
        "is_private": 0,
        "content": (
            b"DEMO DOCUMENT (Non-Confidential)\n"
            b"NBA/NAAC CSE Department Summary (HOD Eyes Only).\n"
            b"Policy: organization_a and department_cse and designation_hod\n"
        ),
    },
]


def seed() -> None:
    db_path = os.environ.get("PRIVSHARE_DATABASE", "privshare.db")
    enc_folder = os.environ.get("PRIVSHARE_ENCRYPTED_FOLDER", "encrypted")
    key_folder = os.environ.get("PRIVSHARE_KEY_FOLDER", "keys")
    group_name = os.environ.get("PRIVSHARE_PAIRING_GROUP", "BN254")

    os.makedirs(enc_folder, mode=0o700, exist_ok=True)
    init_db(db_path)

    cpabe = get_cpabe_service(key_folder=key_folder, pairing_group=group_name)
    hybrid = get_hybrid_service(key_folder=key_folder, pairing_group=group_name)

    conn = get_connection(db_path)
    user_ids = {}
    try:
        for u in DEMO_USERS:
            existing = conn.execute(
                "SELECT id FROM users WHERE LOWER(email) = ?",
                (u["email"],),
            ).fetchone()
            if existing:
                uid = existing["id"]
            else:
                cur = conn.execute(
                    """
                    INSERT INTO users
                    (username, full_name, email, password_hash, role, organization, department, designation, is_verified, is_active)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 1)
                    """,
                    (
                        u["username"],
                        u["full_name"],
                        u["email"],
                        generate_password_hash(DEMO_PASSWORD),
                        u["role"],
                        u["organization"],
                        u["department"],
                        u["designation"],
                    ),
                )
                uid = cur.lastrowid

            attrs = sync_user_attributes(
                uid,
                u["organization"],
                u["department"],
                u["role"],
                u["designation"],
                conn=conn,
            )
            cpabe.regenerate_user_key(uid, attrs)
            user_ids[u["email"]] = uid

        for doc in DEMO_DOCS:
            owner_id = user_ids[doc["owner_email"]]
            exists = conn.execute(
                "SELECT id FROM documents WHERE filename = ? AND owner_id = ?",
                (doc["filename"], owner_id),
            ).fetchone()
            if exists:
                continue

            bundle = hybrid.encrypt_document(doc["content"], doc["policy"])
            storage_name = f"{uuid.uuid4().hex}.abe"
            disk_path = os.path.join(enc_folder, storage_name)
            with open(disk_path, "wb") as f:
                f.write(bundle.package_bytes)
            try:
                os.chmod(disk_path, 0o600)
            except OSError:
                pass

            cur = conn.execute(
                """
                INSERT INTO documents
                (filename, original_filename, content_type, file_size, encrypted_path,
                 owner_id, access_policy, encryption_algorithm, is_private, status)
                VALUES (?, ?, 'text/plain', ?, ?, ?, ?, 'BSW07 CP-ABE + AES-256-GCM', ?, 'encrypted')
                """,
                (
                    doc["filename"],
                    doc["filename"],
                    len(doc["content"]),
                    os.path.join("encrypted", storage_name),
                    owner_id,
                    doc["policy"],
                    doc["is_private"],
                ),
            )
            doc_id = cur.lastrowid
            conn.execute(
                "INSERT INTO document_access_policies (document_id, policy_expression, created_by) VALUES (?, ?, ?)",
                (doc_id, doc["policy"], owner_id),
            )
            conn.execute(
                "INSERT INTO encrypted_key_packages (document_id, package_format, abe_ciphertext, kdf_algorithm, scheme) VALUES (?, 'abe_bundle_v1', ?, ?, ?)",
                (doc_id, bundle.abe_ciphertext_b64, bundle.kdf, bundle.scheme),
            )
            conn.commit()
            log_event(
                owner_id,
                "DEMO_SEED_UPLOAD",
                filename=doc["filename"],
                document_id=doc_id,
                details=f"Seeded demo document under policy: {doc['policy']}",
                status="SUCCESS",
                db_path=db_path,
            )

        conn.commit()
    finally:
        conn.close()

    print("Demo accounts and encrypted demo documents seeded successfully.")
    print(f"Demo password for all demo accounts: {DEMO_PASSWORD}")
    for u in DEMO_USERS:
        print(f"  - {u['role'].upper():7s} | {u['email']} | {u['organization']}/{u['department']}/{u['designation']}")


if __name__ == "__main__":
    seed()
