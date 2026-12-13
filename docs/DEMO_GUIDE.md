# PrivShare Live Faculty Review Demo Guide

## 1. Controlled Demo Setup
```bash
source ~/sac-env/bin/activate
export PRIVSHARE_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export MAIL_DEV_MODE=true
python scripts/seed_demo.py
python app.py
```

### Demo Accounts (Password: `DemoPass@123`)
| Role | Name / ID | Email | Attributes |
|------|-----------|-------|------------|
| **Admin** | System Admin | `admin@aitam.edu` | `ORGANIZATION_AITAM`, `DEPARTMENT_ADMINISTRATION`, `ROLE_ADMIN` |
| **Faculty** | CSE Faculty | `faculty.cse@aitam.edu` | `ORGANIZATION_AITAM`, `DEPARTMENT_CSE`, `ROLE_FACULTY` |
| **Student** | Damayanthi (`23A51A0547`) | `23a51a0547@aitam.edu` | `ORGANIZATION_AITAM`, `DEPARTMENT_CSE`, `ROLE_STUDENT` |

### Seeded CSE Academic Files
| File | Policy | Student (`23A51A0547`) | CSE Faculty |
|------|--------|------------------------|-------------|
| `CNS_CPABE_Lecture_Notes.txt` | `(department_cse and role_student) or role_faculty` | Allowed | Allowed |
| `CSE_Mid2_Question_Bank.txt` | `(department_cse and role_student) or role_faculty` | Allowed | Allowed |
| `CSE_Faculty_Evaluation_Rubric.txt` | `department_cse and role_faculty` | Denied (403) | Allowed |
| `Semester_Exam_Setter_Guidelines.txt` | `department_cse and role_faculty` | Denied (403) | Allowed |

---

## 2. Live Demonstration Flow
1. **Landing Page (`/`)**: Present *Attribute-Based Encrypted File Sharing* (`BSW07 CP-ABE + AES-256-GCM`).
2. **Faculty Upload & Encryption (`/login` -> `/upload`)**: Sign in as `faculty.cse@aitam.edu`, upload a document with a policy, and inspect encrypted `.abe` storage on disk.
3. **Authorized Student Access (`/shared`)**: Sign in as `23a51a0547@aitam.edu` (Damayanthi); decrypt `CNS_CPABE_Lecture_Notes.txt` and `CSE_Mid2_Question_Bank.txt` successfully.
4. **Unauthorized Rejection (`/shared`)**: Attempt to decrypt `CSE_Faculty_Evaluation_Rubric.txt` or `Semester_Exam_Setter_Guidelines.txt` as `23a51a0547@aitam.edu` -> `403 Access Denied — Attributes Do Not Match Policy` + `POLICY_MISMATCH_DENIED` audit log.
5. **Admin Panel (`/admin/`)**: Sign in as `admin@aitam.edu` to inspect users, attributes, access requests, and filterable audit logs.
