"""Controlled demo seeding script for AITAM CSE project review.

Creates 3 accounts (Admin, CSE Faculty, and Student 23A51A0547 / Damayanthi)
and 4 realistic CSE academic files encrypted with BSW07 CP-ABE + AES-256-GCM.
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
        "username": "system_admin",
        "full_name": "System Admin",
        "email": "admin@aitam.edu",
        "role": "admin",
        "organization": "AITAM",
        "department": "Administration",
        "designation": "",
    },
    {
        "username": "faculty_cse",
        "full_name": "CSE Faculty",
        "email": "faculty.cse@aitam.edu",
        "role": "faculty",
        "organization": "AITAM",
        "department": "CSE",
        "designation": "",
    },
    {
        "username": "23A51A0547",
        "full_name": "Damayanthi",
        "email": "23a51a0547@aitam.edu",
        "role": "student",
        "organization": "AITAM",
        "department": "CSE",
        "designation": "",
    },
]

DEMO_DOCS = [
    {
        "filename": "CNS_CPABE_Lecture_Notes.txt",
        "owner_email": "faculty.cse@aitam.edu",
        "policy": "(department_cse and role_student) or role_faculty",
        "is_private": 0,
        "content": (
            b"AITAM - Department of Computer Science & Engineering\n"
            b"Course: Cryptography & Network Security (CNS)\n"
            b"Topic: Ciphertext-Policy Attribute-Based Encryption (BSW07 CP-ABE)\n\n"
            b"1. Setup(lambda) -> (PK, MK) over BN254 bilinear pairing group.\n"
            b"2. KeyGen(PK, MK, S) -> SK bound to user attribute set S.\n"
            b"3. Encrypt(PK, M, T) -> CT embedding access tree T.\n"
            b"4. Hybrid Mode: AES-256-GCM encrypts payload; CP-ABE protects GT secret.\n"
        ),
    },
    {
        "filename": "CSE_Mid2_Question_Bank.txt",
        "owner_email": "faculty.cse@aitam.edu",
        "policy": "(department_cse and role_student) or role_faculty",
        "is_private": 0,
        "content": (
            b"AITAM - CSE Mid-II Practice Question Bank\n"
            b"Unit 3: Symmetric Ciphers & AES-GCM Authenticated Encryption\n"
            b"Unit 4: Pairing-Based Cryptography & CP-ABE Access Trees\n"
            b"Unit 5: Web Authentication, CSRF, and Audit Logging\n"
        ),
    },
    {
        "filename": "CSE_Faculty_Evaluation_Rubric.txt",
        "owner_email": "faculty.cse@aitam.edu",
        "policy": "department_cse and role_faculty",
        "is_private": 0,
        "content": (
            b"CONFIDENTIAL - AITAM CSE Faculty Evaluation Rubric\n"
            b"Project Review Scoring: Architecture (25%), Cryptography (30%),\n"
            b"Security Testing (25%), Live Demonstration (20%).\n"
            b"Restricted to Department=CSE AND Role=Faculty.\n"
        ),
    },
    {
        "filename": "Semester_Exam_Setter_Guidelines.txt",
        "owner_email": "faculty.cse@aitam.edu",
        "policy": "department_cse and role_faculty",
        "is_private": 0,
        "content": (
            b"CONFIDENTIAL - AITAM CSE Semester Exam Paper Setter Guidelines\n"
            b"Ensure Bloom's Taxonomy balance across Sets A and B.\n"
            b"Submit sealed question papers through CSE Examination Cell.\n"
            b"Restricted to Department=CSE AND Role=Faculty.\n"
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
                details=f"Seeded under policy: {doc['policy']}",
                status="SUCCESS",
                db_path=db_path,
            )

        conn.commit()
    finally:
        conn.close()

    print("Demo accounts and encrypted demo documents seeded successfully.")
    print(f"Demo password: {DEMO_PASSWORD}")
    for u in DEMO_USERS:
        print(f"  - {u['role'].upper():7s} | {u['full_name']} ({u['username']}) | {u['email']} | {u['organization']}/{u['department']}")


if __name__ == "__main__":
    seed()
