# PrivShare Live Faculty Review Demo Guide

## 1. Controlled Demo Setup
```bash
source ~/sac-env/bin/activate
export PRIVSHARE_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export MAIL_DEV_MODE=true
python scripts/seed_demo.py
python app.py
```

### Seeded Accounts (Password: `DemoPass@123`)
| Role | Name | Email | Attributes |
|------|------|-------|------------|
| **Faculty (CSE HOD)** | Dr. Ramesh (CSE HOD) | `ramesh@adityatekkali.edu.in` | `ORGANIZATION_AITAM`, `DEPARTMENT_CSE`, `ROLE_FACULTY` |
| **Admin** | System Admin | `admin@adityatekkali.edu.in` | `ORGANIZATION_AITAM`, `DEPARTMENT_ADMINISTRATION`, `ROLE_ADMIN` |

### Seeded Files (Owned by `ramesh@adityatekkali.edu.in`)
- **7 Campus Files (`organization_aitam and (role_student or role_faculty)`)**:
  - `2027 PONGAL HOLIDAYS.pdf`
  - `SECOND SATURDAY HOLIDAY.pdf`
  - `CSE_Result_ 4-1 Reg Only Grades Oct-2026.pdf`
  - `IV-I B.Tech Honors Results.pdf`
  - `05.12.2026 Instructions circular.pdf`
  - `4-2 B.Tech Fee Fine CIRCULAR.pdf`
  - `Project to Patent.jpeg`
- **3 Confidential CSE Faculty Files (`organization_aitam and department_cse and role_faculty`)**:
  - `AITAM_CSE_Confidential_Exam_Paper_Allotment.txt`
  - `AITAM_CSE_NBA_SAR_Internal_Audit_Report.txt`
  - `AITAM_CSE_Faculty_Workload_DPC_Minutes.txt`

---

## 2. Live Demonstration Flow
1. **Student Self-Registration (`/register`)**: Register a new student account (`Organization = AITAM`, `Role = Student` enforced automatically); verify email via `/verify-notice`.
2. **Student Access (`/shared`)**: Log in as the newly registered student; decrypt any of the 7 AITAM campus PDFs/JPEG (`200 OK`). Attempt to decrypt any of the 3 confidential CSE Faculty files -> blocked with `403 Access Denied — Attributes Do Not Match Policy` + `POLICY_MISMATCH_DENIED` audit log.
3. **HOD / Faculty Access (`/login`)**: Log in as `ramesh@adityatekkali.edu.in`; decrypt all 10 files (`200 OK`) and upload new policy-protected files.
4. **Admin Governance (`/admin/`)**: Log in as `admin@adityatekkali.edu.in` to promote a student to `Faculty`/`HOD` (regenerating their `.sk` key) and inspect audit logs.
