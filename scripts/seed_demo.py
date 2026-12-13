"""Controlled demo seeding script for AITAM (Aditya Institute of Technology and Management).

Seeds strictly 2 accounts (Dr. Ramesh - CSE HOD, and System Admin), 7 campus files from
seed_files/ under `organization_aitam and (role_student or role_faculty)`, and 3
confidential CSE faculty-only documents under `organization_aitam and department_cse and role_faculty`.
"""

import mimetypes
import os
import sys
import uuid

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from werkzeug.security import generate_password_hash
from access_control.attributes import sync_user_attributes
from audit.logger import log_event
from encryption.cpabe_service import get_cpabe_service
from encryption.hybrid_service import get_hybrid_service
from models.database import get_connection, init_db


DEMO_PASSWORD = os.environ.get("PRIVSHARE_DEMO_PASSWORD", "DemoPass@123")
SEED_FILES_DIR = os.path.join(BASE_DIR, "seed_files")

DEMO_USERS = [
    {
        "username": "ramesh_hod",
        "full_name": "Dr. Ramesh (CSE HOD)",
        "email": "ramesh@adityatekkali.edu.in",
        "role": "faculty",
        "organization": "AITAM",
        "department": "CSE",
        "designation": "",
    },
    {
        "username": "system_admin",
        "full_name": "System Admin",
        "email": "admin@adityatekkali.edu.in",
        "role": "admin",
        "organization": "AITAM",
        "department": "Administration",
        "designation": "",
    },
]

OPEN_CAMPUS_POLICY = "organization_aitam and (role_student or role_faculty)"
FACULTY_ONLY_POLICY = "organization_aitam and department_cse and role_faculty"

CAMPUS_SEED_FILES = [
    "2027 PONGAL HOLIDAYS.pdf",
    "SECOND SATURDAY HOLIDAY.pdf",
    "CSE_Result_ 4-1 Reg Only Grades Oct-2026.pdf",
    "IV-I B.Tech Honors Results.pdf",
    "05.12.2026 Instructions circular.pdf",
    "4-2 B.Tech Fee Fine CIRCULAR.pdf",
    "Project to Patent.jpeg",
]

CONFIDENTIAL_FACULTY_DOCS = [
    {
        "filename": "AITAM_CSE_Confidential_Exam_Paper_Allotment.txt",
        "content": (
            b"CONFIDENTIAL - INTERNAL EXAMINATION CELL MEMO\n"
            b"ADITYA INSTITUTE OF TECHNOLOGY AND MANAGEMENT (AITAM)\n"
            b"(Autonomous | Affiliated to JNTUGV-Vizianagaram | NBA Accredited | NAAC A+ Grade)\n"
            b"K. Kotturu, Tekkali - 532 201, Srikakulam Dist., A.P. | Counseling Code: ADIT\n"
            b"================================================================================\n"
            b"Ref: AITAM/AUT/EXAM-CELL/CSE/2026-27/CONF-014\n"
            b"Issued Jointly By: HOD-CSE & Controller of Examinations\n"
            b"Subject: IV B.Tech Semester End Question Paper Setting & Scrutiny Panel Allotment\n\n"
            b"1. Cryptography & Network Security (20CST401)\n"
            b"   - External Setter Panel: Code EX-JNTUGV-118 (Sealed Envelope A)\n"
            b"   - Internal Scrutiny Lead: Dr. Ramesh, Professor & HOD, Dept. of CSE\n"
            b"2. Cloud Computing & Security (20CST402)\n"
            b"   - Question Bank Moderation: Dr. M. Kavitha & Sri K. Srinivas Rao\n"
            b"   - Submission Deadline: Sealed sets to COE Strong Room by 18.12.2026\n"
            b"3. Strict Confidentiality Notice:\n"
            b"   This allotment schedule is encrypted under BSW07 CP-ABE policy:\n"
            b"   Organization = AITAM AND Department = CSE AND Role = Faculty.\n"
            b"   Unauthorized disclosure or student access is strictly prohibited.\n"
        ),
    },
    {
        "filename": "AITAM_CSE_NBA_SAR_Internal_Audit_Report.txt",
        "content": (
            b"CONFIDENTIAL - NBA TIER-1 ACCREDITATION INTERNAL AUDIT REPORT\n"
            b"ADITYA INSTITUTE OF TECHNOLOGY AND MANAGEMENT (AITAM), TEKKALI - 532 201\n"
            b"(Autonomous | Affiliated to JNTUGV-Vizianagaram | NBA Accredited | NAAC A+ Grade | Code: ADIT)\n"
            b"================================================================================\n"
            b"Department: Computer Science and Engineering (CSE)\n"
            b"Document: NBA Self-Assessment Report (SAR) Criteria 3 & 5 Faculty Compliance Audit\n\n"
            b"1. Course Outcome (CO) - Program Outcome (PO) Attainment Gaps (2025-26):\n"
            b"   - CS3204 Operating Systems: PO3 attainment 2.38 (Target 2.50) - Action plan assigned.\n"
            b"   - CS4102 Network Security: CO4 lab rubric alignment updated per IQAC review.\n"
            b"2. Criterion 5 Faculty Cadre Ratio & PhD Compliance:\n"
            b"   - Sanctioned Intake: 240 | Required Faculty: 16 | Available PhD Faculty: 11.\n"
            b"   - Confidential Faculty Appraisal & Research Publication Targets enclosed.\n"
            b"3. Audit Sign-off:\n"
            b"   Reviewed by CSE Department IQAC Coordinator & Dr. Ramesh (HOD-CSE).\n"
            b"   Policy: Organization = AITAM AND Department = CSE AND Role = Faculty.\n"
        ),
    },
    {
        "filename": "AITAM_CSE_Faculty_Workload_DPC_Minutes.txt",
        "content": (
            b"CONFIDENTIAL - DEPARTMENT PROMOTION COMMITTEE (DPC) & WORKLOAD MINUTES\n"
            b"ADITYA INSTITUTE OF TECHNOLOGY AND MANAGEMENT (AITAM), TEKKALI - 532 201\n"
            b"(Autonomous | Affiliated to JNTUGV-Vizianagaram | NBA Accredited | NAAC A+ Grade | Code: ADIT)\n"
            b"================================================================================\n"
            b"Meeting Ref: AITAM/CSE/DPC-WL/2026-II/009\n"
            b"Chair: Dr. Ramesh, Professor & HOD, Department of CSE\n\n"
            b"Agenda Item 1: Even Semester Subject Allocation & Lab Mentorship\n"
            b"   - IV-II Cryptographic Engineering & Patents Seminar: Dr. Ramesh\n"
            b"   - III-II Compiler Design & Formal Languages: Assoc. Prof. Panel B\n"
            b"   - II-II Data Structures & Algorithms Lab: Asst. Prof. Panel C\n"
            b"Agenda Item 2: Confidential DPC Appraisal Recommendations (CAS Promotion)\n"
            b"   - Evaluated API scores, SCI/Scopus indexing, and NBA mentorship metrics\n"
            b"     for shortlisted CSE faculty members for forwarding to Principal & Management.\n\n"
            b"Signed: Dr. Ramesh, Professor & Head, Dept. of CSE, AITAM Tekkali.\n"
            b"Policy: Organization = AITAM AND Department = CSE AND Role = Faculty.\n"
        ),
    },
]


def _store_encrypted_document(
    conn,
    hybrid,
    *,
    owner_id: int,
    filename: str,
    file_bytes: bytes,
    policy: str,
    enc_folder: str,
    db_path: str,
) -> None:
    existing = conn.execute(
        "SELECT id FROM documents WHERE filename = ? AND owner_id = ?",
        (filename, owner_id),
    ).fetchone()
    if existing:
        return

    bundle = hybrid.encrypt_document(file_bytes, policy)
    storage_name = f"{uuid.uuid4().hex}.abe"
    disk_path = os.path.join(enc_folder, storage_name)
    with open(disk_path, "wb") as f:
        f.write(bundle.package_bytes)
    try:
        os.chmod(disk_path, 0o600)
    except OSError:
        pass

    content_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
    cur = conn.execute(
        """
        INSERT INTO documents
        (filename, original_filename, content_type, file_size, encrypted_path,
         owner_id, access_policy, encryption_algorithm, is_private, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'BSW07 CP-ABE + AES-256-GCM', 0, 'encrypted')
        """,
        (
            filename,
            filename,
            content_type,
            len(file_bytes),
            os.path.join("encrypted", storage_name),
            owner_id,
            policy,
        ),
    )
    doc_id = cur.lastrowid
    conn.execute(
        "INSERT INTO document_access_policies (document_id, policy_expression, created_by) VALUES (?, ?, ?)",
        (doc_id, policy, owner_id),
    )
    conn.execute(
        "INSERT INTO encrypted_key_packages (document_id, package_format, abe_ciphertext, kdf_algorithm, scheme) VALUES (?, 'abe_bundle_v1', ?, ?, ?)",
        (doc_id, bundle.abe_ciphertext_b64, bundle.kdf, bundle.scheme),
    )
    conn.commit()
    log_event(
        owner_id,
        "DEMO_SEED_UPLOAD",
        filename=filename,
        document_id=doc_id,
        details=f"Seeded under policy: {policy}",
        status="SUCCESS",
        db_path=db_path,
    )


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

        ramesh_id = user_ids["ramesh@adityatekkali.edu.in"]

        # 1. Seed 7 binary campus files from seed_files/ (Student OR Faculty in AITAM)
        for fname in CAMPUS_SEED_FILES:
            src_path = os.path.join(SEED_FILES_DIR, fname)
            if not os.path.isfile(src_path):
                raise FileNotFoundError(f"Required seed file missing: {src_path}")
            with open(src_path, "rb") as f:
                data = f.read()
            _store_encrypted_document(
                conn,
                hybrid,
                owner_id=ramesh_id,
                filename=fname,
                file_bytes=data,
                policy=OPEN_CAMPUS_POLICY,
                enc_folder=enc_folder,
                db_path=db_path,
            )

        # 2. Seed 3 confidential CSE Faculty-only documents
        for doc in CONFIDENTIAL_FACULTY_DOCS:
            _store_encrypted_document(
                conn,
                hybrid,
                owner_id=ramesh_id,
                filename=doc["filename"],
                file_bytes=doc["content"],
                policy=FACULTY_ONLY_POLICY,
                enc_folder=enc_folder,
                db_path=db_path,
            )

        conn.commit()
    finally:
        conn.close()

    print("AITAM demo accounts and 10 encrypted documents seeded successfully.")
    print(f"Demo password: {DEMO_PASSWORD}")
    for u in DEMO_USERS:
        print(f"  - {u['role'].upper():7s} | {u['full_name']} | {u['email']} | {u['organization']}/{u['department']}")


if __name__ == "__main__":
    seed()
