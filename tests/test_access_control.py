"""Role-based and CP-ABE attribute-based access-control tests."""

from io import BytesIO
from models.database import get_connection
from tests.conftest import create_user_record, extract_csrf, login_client


def _upload_doc(
    client,
    filename="grades.txt",
    content=b"Confidential Grades",
    policy="organization_a and department_cse and role_faculty",
    is_private=False,
):
    page = client.get("/upload")
    csrf = extract_csrf(page.data)
    data = {
        "csrf_token": csrf,
        "policy_mode": "custom",
        "access_policy": policy,
        "file": (BytesIO(content), filename),
    }
    if is_private:
        data["is_private"] = "on"
    return client.post("/upload", data=data, content_type="multipart/form-data", follow_redirects=False)


def test_01_and_02_faculty_uploads_and_decrypts_own_document(app, client):
    create_user_record(app, email="prof@college.edu", role="faculty", organization="A", department="CSE")
    login_client(client, "prof@college.edu")

    payload = b"CSE Mid-Term Question Paper 2026"
    up = _upload_doc(client, filename="midterm.txt", content=payload)
    assert up.status_code == 302

    with app.app_context():
        conn = get_connection()
        doc = conn.execute("SELECT * FROM documents WHERE filename = 'midterm.txt'").fetchone()
        conn.close()
        assert doc is not None
        doc_id = doc["id"]

    dec = client.get(f"/documents/{doc_id}/decrypt")
    assert dec.status_code == 200
    assert dec.data == payload


def test_03_student_without_required_attributes_cannot_decrypt(app, client):
    create_user_record(app, email="fac1@college.edu", role="faculty", organization="A", department="CSE")
    create_user_record(app, email="stu1@college.edu", role="student", organization="A", department="CSE")

    login_client(client, "fac1@college.edu")
    _upload_doc(client, filename="faculty_only.txt", content=b"Faculty Secret", policy="organization_a and department_cse and role_faculty")

    with app.app_context():
        conn = get_connection()
        doc_id = conn.execute("SELECT id FROM documents WHERE filename = 'faculty_only.txt'").fetchone()["id"]
        conn.close()

    login_client(client, "stu1@college.edu")
    dec = client.get(f"/documents/{doc_id}/decrypt")
    assert dec.status_code == 403
    assert b"Faculty Secret" not in dec.data

    with app.app_context():
        conn = get_connection()
        audit = conn.execute(
            "SELECT * FROM audit_logs WHERE action = 'POLICY_MISMATCH_DENIED' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        conn.close()
        assert audit is not None


def test_04_unauthorized_user_cannot_access_private_document(app, client):
    create_user_record(app, email="fac_owner@college.edu", role="faculty", organization="A", department="CSE")
    create_user_record(app, email="fac_other@college.edu", role="faculty", organization="A", department="CSE")

    login_client(client, "fac_owner@college.edu")
    _upload_doc(client, filename="private_notes.txt", content=b"Owner Only", is_private=True)

    with app.app_context():
        conn = get_connection()
        doc_id = conn.execute("SELECT id FROM documents WHERE filename = 'private_notes.txt'").fetchone()["id"]
        conn.close()

    login_client(client, "fac_other@college.edu")
    assert client.get(f"/documents/{doc_id}").status_code == 403
    assert client.get(f"/documents/{doc_id}/decrypt").status_code == 403


def test_05_logged_out_user_cannot_access_protected_routes(client):
    for route in ["/dashboard", "/upload", "/documents", "/shared", "/profile", "/policy", "/admin/"]:
        resp = client.get(route, follow_redirects=False)
        assert resp.status_code == 302
        assert "/login" in resp.location


def test_06_direct_url_manipulation_cannot_bypass_authorization(app, client):
    create_user_record(app, email="owner@college.edu", role="faculty", organization="A", department="CSE")
    create_user_record(app, email="intruder@college.edu", role="student", organization="A", department="CSE")

    login_client(client, "owner@college.edu")
    _upload_doc(client, filename="protected.txt", content=b"Top Secret")

    with app.app_context():
        conn = get_connection()
        doc_id = conn.execute("SELECT id FROM documents WHERE filename = 'protected.txt'").fetchone()["id"]
        conn.close()

    login_client(client, "intruder@college.edu")
    assert client.get("/upload").status_code == 403
    assert client.get(f"/documents/{doc_id}/decrypt").status_code == 403
    assert client.get("/decrypt/protected.txt").status_code == 403

    dash = client.get("/dashboard")
    csrf = extract_csrf(dash.data)
    del_resp = client.post(f"/documents/{doc_id}/delete", data={"csrf_token": csrf})
    assert del_resp.status_code == 403


def test_07_admin_only_pages_reject_ordinary_users_and_admin_attribute_flow(app, client):
    create_user_record(app, email="admin@college.edu", role="admin", organization="A", department="CSE", designation="Admin")
    fac = create_user_record(app, email="hod_candidate@college.edu", role="faculty", organization="A", department="CSE", designation="Professor")

    login_client(client, "hod_candidate@college.edu")
    assert client.get("/admin/").status_code == 403

    _upload_doc(client, filename="hod_memo.txt", content=b"HOD Only Data", policy="organization_a and department_cse and designation_hod")
    with app.app_context():
        conn = get_connection()
        doc_id = conn.execute("SELECT id FROM documents WHERE filename = 'hod_memo.txt'").fetchone()["id"]
        conn.close()

    assert client.get(f"/documents/{doc_id}/decrypt").status_code == 403

    login_client(client, "admin@college.edu")
    admin_page = client.get("/admin/")
    assert admin_page.status_code == 200
    csrf = extract_csrf(admin_page.data)
    upd = client.post(
        f"/admin/users/{fac['id']}/attributes",
        data={
            "csrf_token": csrf,
            "role": "faculty",
            "organization": "A",
            "department": "CSE",
            "designation": "HOD",
        },
        follow_redirects=False,
    )
    assert upd.status_code == 302

    login_client(client, "hod_candidate@college.edu")
    dec = client.get(f"/documents/{doc_id}/decrypt")
    assert dec.status_code == 200
    assert dec.data == b"HOD Only Data"


def test_08_public_registration_locked_to_student_and_aitam(app, client):
    from access_control.attributes import get_user_attribute_tokens

    reg_page = client.get("/register")
    assert reg_page.status_code == 200
    assert b'value="faculty"' not in reg_page.data.lower()
    assert b'value="hod"' not in reg_page.data.lower()
    csrf = extract_csrf(reg_page.data)

    # Attempt to self-assign admin role and foreign org
    r1 = client.post(
        "/register",
        data={
            "csrf_token": csrf,
            "full_name": "Student One",
            "email": "stu_esc1@adityatekkali.edu.in",
            "password": "Password123",
            "confirm_password": "Password123",
            "organization": "FOREIGN_ORG",
            "department": "CSE",
            "role": "admin",
            "designation": "HOD",
        },
        follow_redirects=False,
    )
    assert r1.status_code == 302

    # Attempt to self-assign faculty role and HOD designation
    r2 = client.post(
        "/register",
        data={
            "csrf_token": csrf,
            "full_name": "Student Two",
            "email": "stu_esc2@adityatekkali.edu.in",
            "password": "Password123",
            "confirm_password": "Password123",
            "organization": "OTHER",
            "department": "CSE",
            "role": "faculty",
            "designation": "HOD",
        },
        follow_redirects=False,
    )
    assert r2.status_code == 302

    with app.app_context():
        conn = get_connection()
        users = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM users WHERE email IN ('stu_esc1@adityatekkali.edu.in', 'stu_esc2@adityatekkali.edu.in')"
            ).fetchall()
        ]
        conn.close()
        assert len(users) == 2
        for u in users:
            assert u["role"] == "student"
            assert u["organization"] == "AITAM"
            assert u["designation"] == "Student"
            tokens = set(get_user_attribute_tokens(u))
            assert "ORGANIZATION_AITAM" in tokens
            assert "ROLE_STUDENT" in tokens
            assert "ROLE_FACULTY" not in tokens
            assert "ROLE_ADMIN" not in tokens
            assert "DESIGNATION_HOD" not in tokens


def test_09_shared_listing_access_request_and_owner_delete(app, client):
    create_user_record(app, email="fac_share@college.edu", role="faculty", organization="A", department="CSE")
    create_user_record(app, email="stu_share@college.edu", role="student", organization="A", department="CSE")

    login_client(client, "fac_share@college.edu")
    _upload_doc(client, filename="shared_doc.txt", content=b"Shared Content", policy="organization_a and department_cse and (role_faculty or role_student)")
    _upload_doc(client, filename="restricted_doc.txt", content=b"Faculty Only", policy="organization_a and department_cse and role_faculty")

    with app.app_context():
        conn = get_connection()
        shared_id = conn.execute("SELECT id FROM documents WHERE filename = 'shared_doc.txt'").fetchone()["id"]
        restricted_id = conn.execute("SELECT id FROM documents WHERE filename = 'restricted_doc.txt'").fetchone()["id"]
        conn.close()

    login_client(client, "stu_share@college.edu")
    shared_page = client.get("/shared")
    assert shared_page.status_code == 200
    assert b"shared_doc.txt" in shared_page.data
    assert b"restricted_doc.txt" in shared_page.data

    dec_ok = client.get(f"/documents/{shared_id}/decrypt")
    assert dec_ok.status_code == 200
    assert dec_ok.data == b"Shared Content"

    csrf = extract_csrf(shared_page.data)
    req_resp = client.post(
        f"/documents/{restricted_id}/request-access",
        data={"csrf_token": csrf, "reason": "Need reference for project review"},
        follow_redirects=False,
    )
    assert req_resp.status_code == 302

    login_client(client, "fac_share@college.edu")
    docs_page = client.get("/documents")
    csrf = extract_csrf(docs_page.data)
    del_resp = client.post(f"/documents/{shared_id}/delete", data={"csrf_token": csrf}, follow_redirects=False)
    assert del_resp.status_code == 302

    with app.app_context():
        conn = get_connection()
        gone = conn.execute("SELECT id FROM documents WHERE id = ?", (shared_id,)).fetchone()
        conn.close()
        assert gone is None


def test_10_non_owner_cannot_change_document_policy(app, client):
    create_user_record(app, email="ramesh_own@adityatekkali.edu.in", role="faculty", organization="AITAM", department="CSE")
    create_user_record(app, email="other_fac@adityatekkali.edu.in", role="faculty", organization="AITAM", department="CSE")
    create_user_record(app, email="stu_nonown@adityatekkali.edu.in", role="student", organization="AITAM", department="CSE")

    login_client(client, "ramesh_own@adityatekkali.edu.in")
    _upload_doc(
        client,
        filename="faculty_policy_doc.txt",
        content=b"Faculty Document Payload",
        policy="organization_aitam and department_cse and role_faculty",
    )

    with app.app_context():
        conn = get_connection()
        doc_id = conn.execute("SELECT id FROM documents WHERE filename = 'faculty_policy_doc.txt'").fetchone()["id"]
        conn.close()

    # Non-owner faculty (even though attributes match) cannot see Change Policy or change policy
    login_client(client, "other_fac@adityatekkali.edu.in")
    detail_other = client.get(f"/documents/{doc_id}")
    assert detail_other.status_code == 200
    assert b"Change Policy" not in detail_other.data
    csrf = extract_csrf(detail_other.data)
    resp_fac = client.post(
        f"/documents/{doc_id}/policy",
        data={"csrf_token": csrf, "access_policy": "organization_aitam and (role_student or role_faculty)"},
    )
    assert resp_fac.status_code == 403

    # Student non-owner also gets 403
    login_client(client, "stu_nonown@adityatekkali.edu.in")
    csrf_stu = extract_csrf(client.get(f"/documents/{doc_id}").data)
    resp_stu = client.post(
        f"/documents/{doc_id}/policy",
        data={"csrf_token": csrf_stu, "access_policy": "organization_aitam and (role_student or role_faculty)"},
    )
    assert resp_stu.status_code == 403

    with app.app_context():
        conn = get_connection()
        doc = conn.execute("SELECT access_policy FROM documents WHERE id = ?", (doc_id,)).fetchone()
        audit = conn.execute(
            "SELECT * FROM audit_logs WHERE action = 'UNAUTHORIZED_ACCESS' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        conn.close()
        assert doc["access_policy"] == "organization_aitam and department_cse and role_faculty"
        assert audit is not None


def test_11_owner_policy_reencryption_allows_newly_permitted_student(app, client):
    import os

    create_user_record(
        app,
        email="ramesh@adityatekkali.edu.in",
        full_name="Dr. Ramesh (CSE HOD)",
        role="faculty",
        organization="AITAM",
        department="CSE",
    )
    create_user_record(
        app,
        email="new.student@adityatekkali.edu.in",
        role="student",
        organization="AITAM",
        department="CSE",
    )

    payload = b"AITAM CSE Confidential Exam Notice -> Now Shared"
    login_client(client, "ramesh@adityatekkali.edu.in")
    _upload_doc(
        client,
        filename="reencrypt_test.txt",
        content=payload,
        policy="organization_aitam and department_cse and role_faculty",
    )

    with app.app_context():
        conn = get_connection()
        doc = dict(conn.execute("SELECT * FROM documents WHERE filename = 'reencrypt_test.txt'").fetchone())
        conn.close()
        doc_id = doc["id"]
        enc_file = os.path.join(app.config["ENCRYPTED_FOLDER"], os.path.basename(doc["encrypted_path"]))
        with open(enc_file, "rb") as f:
            old_bundle_bytes = f.read()

    # Before policy update, student is denied
    login_client(client, "new.student@adityatekkali.edu.in")
    assert client.get(f"/documents/{doc_id}/decrypt").status_code == 403

    # Owner Dr. Ramesh updates policy via Change Policy form to include students
    login_client(client, "ramesh@adityatekkali.edu.in")
    detail_owner = client.get(f"/documents/{doc_id}")
    assert detail_owner.status_code == 200
    assert b"Change Policy" in detail_owner.data
    csrf = extract_csrf(detail_owner.data)

    new_policy = "organization_aitam and (role_student or role_faculty)"
    upd_resp = client.post(
        f"/documents/{doc_id}/policy",
        data={"csrf_token": csrf, "access_policy": new_policy},
        follow_redirects=True,
    )
    assert upd_resp.status_code == 200
    assert "Policy Updated — File Re-Encrypted".encode("utf-8") in upd_resp.data

    with app.app_context():
        conn = get_connection()
        updated_doc = dict(conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone())
        audit = dict(
            conn.execute(
                "SELECT * FROM audit_logs WHERE action = 'POLICY_UPDATED' AND document_id = ?",
                (doc_id,),
            ).fetchone()
        )
        conn.close()
        assert updated_doc["access_policy"] == new_policy
        assert "organization_aitam and department_cse and role_faculty" in audit["details"]
        assert new_policy in audit["details"]
        with open(enc_file, "rb") as f:
            new_bundle_bytes = f.read()
        assert new_bundle_bytes != old_bundle_bytes

    # Student can now decrypt the re-encrypted file
    login_client(client, "new.student@adityatekkali.edu.in")
    dec_stu = client.get(f"/documents/{doc_id}/decrypt")
    assert dec_stu.status_code == 200
    assert dec_stu.data == payload


def test_12_multibranch_ece_student_campus_vs_cse_policy(app, client):
    from io import BytesIO
    from access_control.attributes import get_user_attribute_tokens

    create_user_record(app, email="ramesh_mb@adityatekkali.edu.in", role="faculty", organization="AITAM", department="CSE")

    # Register an ECE student via public /register
    reg_page = client.get("/register")
    assert b"CSE-AIML" in reg_page.data
    assert b"ECE" in reg_page.data
    csrf = extract_csrf(reg_page.data)
    r_reg = client.post(
        "/register",
        data={
            "csrf_token": csrf,
            "full_name": "ECE Student",
            "email": "ece.stu@adityatekkali.edu.in",
            "password": "Password123",
            "confirm_password": "Password123",
            "organization": "AITAM",
            "department": "ECE",
            "role": "student",
        },
        follow_redirects=False,
    )
    assert r_reg.status_code == 302
    verify_url = app.extensions["last_verify_url"]
    import re
    verify_path = re.search(r"(/verify-email/[A-Za-z0-9_-]+)", verify_url).group(1)
    assert client.get(verify_path, follow_redirects=False).status_code == 302

    with app.app_context():
        conn = get_connection()
        ece_user = dict(conn.execute("SELECT * FROM users WHERE email = 'ece.stu@adityatekkali.edu.in'").fetchone())
        conn.close()
        tokens = set(get_user_attribute_tokens(ece_user))
        assert "DEPARTMENT_ECE" in tokens
        assert "ORGANIZATION_AITAM" in tokens
        assert "ROLE_STUDENT" in tokens

    # Faculty uploads campus-wide doc, CSE-only doc, and multi-branch (CSE or ECE) doc via builder
    login_client(client, "ramesh_mb@adityatekkali.edu.in")
    _upload_doc(client, filename="campus_notice.txt", content=b"Campus Notice", policy="organization_aitam and (role_student or role_faculty)")
    _upload_doc(client, filename="cse_only_notes.txt", content=b"CSE Only", policy="organization_aitam and department_cse and (role_student or role_faculty)")

    up_csrf = extract_csrf(client.get("/upload").data)
    r_builder = client.post(
        "/upload",
        data={
            "csrf_token": up_csrf,
            "policy_mode": "builder",
            "policy_org": "AITAM",
            "policy_depts": ["CSE", "ECE"],
            "policy_roles": ["student"],
            "file": (BytesIO(b"CSE+ECE Placement Circular"), "cse_ece_placement.txt"),
        },
        content_type="multipart/form-data",
        follow_redirects=False,
    )
    assert r_builder.status_code == 302

    with app.app_context():
        conn = get_connection()
        campus_id = conn.execute("SELECT id FROM documents WHERE filename = 'campus_notice.txt'").fetchone()["id"]
        cse_id = conn.execute("SELECT id FROM documents WHERE filename = 'cse_only_notes.txt'").fetchone()["id"]
        mb_doc = dict(conn.execute("SELECT * FROM documents WHERE filename = 'cse_ece_placement.txt'").fetchone())
        conn.close()
        assert mb_doc["access_policy"] == "organization_aitam and (department_cse or department_ece) and role_student"

    # ECE student decrypts campus-wide & CSE+ECE files, but is denied CSE-only file
    login_client(client, "ece.stu@adityatekkali.edu.in", "Password123")
    dec_campus = client.get(f"/documents/{campus_id}/decrypt")
    assert dec_campus.status_code == 200
    assert dec_campus.data == b"Campus Notice"

    dec_mb = client.get(f"/documents/{mb_doc['id']}/decrypt")
    assert dec_mb.status_code == 200
    assert dec_mb.data == b"CSE+ECE Placement Circular"

    assert client.get(f"/documents/{cse_id}/decrypt").status_code == 403


def test_13_admin_promotes_to_dean_and_leadership_policy_decryption(app, client):
    from access_control.attributes import get_user_attribute_tokens

    create_user_record(app, email="admin_lead@adityatekkali.edu.in", role="admin", organization="AITAM", department="Administration")
    create_user_record(app, email="hod_lead@adityatekkali.edu.in", role="faculty", organization="AITAM", department="CSE")
    target = create_user_record(app, email="dean_candidate@adityatekkali.edu.in", role="student", organization="AITAM", department="ECE")
    create_user_record(app, email="stu_lead@adityatekkali.edu.in", role="student", organization="AITAM", department="CSE")

    # Faculty uploads document with leadership policy
    login_client(client, "hod_lead@adityatekkali.edu.in")
    leadership_policy = "(organization_aitam and department_cse and role_faculty) or role_dean or role_principal or role_director"
    _upload_doc(client, filename="leadership_audit.txt", content=b"AITAM Leadership & CSE Faculty Report", policy=leadership_policy)

    with app.app_context():
        conn = get_connection()
        doc_id = conn.execute("SELECT id FROM documents WHERE filename = 'leadership_audit.txt'").fetchone()["id"]
        conn.close()

    # Admin promotes candidate to Role=Dean, Department=Administration
    login_client(client, "admin_lead@adityatekkali.edu.in")
    admin_html = client.get("/admin/")
    assert admin_html.status_code == 200
    assert b"CSE-AIML" in admin_html.data
    assert b"Dean" in admin_html.data
    csrf = extract_csrf(admin_html.data)

    upd = client.post(
        f"/admin/users/{target['id']}/attributes",
        data={
            "csrf_token": csrf,
            "role": "dean",
            "organization": "AITAM",
            "department": "Administration",
            "designation": "Dean",
        },
        follow_redirects=False,
    )
    assert upd.status_code == 302

    with app.app_context():
        conn = get_connection()
        promoted = dict(conn.execute("SELECT * FROM users WHERE id = ?", (target["id"],)).fetchone())
        conn.close()
        assert promoted["role"] == "dean"
        assert promoted["department"] == "Administration"
        tokens = set(get_user_attribute_tokens(promoted))
        assert "ROLE_DEAN" in tokens
        assert "DEPARTMENT_ADMINISTRATION" in tokens

    # Promoted Dean decrypts leadership-policy document cleanly
    login_client(client, "dean_candidate@adityatekkali.edu.in")
    dec_dean = client.get(f"/documents/{doc_id}/decrypt")
    assert dec_dean.status_code == 200
    assert dec_dean.data == b"AITAM Leadership & CSE Faculty Report"

    # Student is still denied
    login_client(client, "stu_lead@adityatekkali.edu.in")
    assert client.get(f"/documents/{doc_id}/decrypt").status_code == 403
