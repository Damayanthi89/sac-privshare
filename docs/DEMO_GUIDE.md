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
| Role | Email | Attributes |
|------|-------|------------|
| **Admin** | `admin.demo@college.edu` | `ORGANIZATION_A`, `DEPARTMENT_CSE`, `ROLE_ADMIN`, `DESIGNATION_ADMIN` |
| **Faculty** | `priya.faculty@college.edu` | `ORGANIZATION_A`, `DEPARTMENT_CSE`, `ROLE_FACULTY`, `DESIGNATION_ASSOCIATE_PROFESSOR` |
| **HOD Faculty** | `hod.cse@college.edu` | `ORGANIZATION_A`, `DEPARTMENT_CSE`, `ROLE_FACULTY`, `DESIGNATION_HOD` |
| **Student** | `aarav.student@college.edu` | `ORGANIZATION_A`, `DEPARTMENT_CSE`, `ROLE_STUDENT`, `DESIGNATION_STUDENT` |

---

## 2. Live Demonstration Flow
1. **Landing Page (`/`)**: Present PrivShare architecture overview (`BSW07 CP-ABE + AES-256-GCM`).
2. **Registration & Email Verification (`/register`)**: Register a new student; confirm `Admin`/`HOD` cannot be self-assigned; verify via `/verify-notice` (`MAIL_DEV_MODE=true`); show single-use token enforcement.
3. **Faculty Upload & Encryption (`/upload`)**: Log in as `priya.faculty@college.edu`, upload a document under `organization_a and department_cse and role_faculty`, and inspect Document Details.
4. **Encrypted Storage Inspection**: Show `encrypted/*.abe` on disk to verify only ciphertext is persisted.
5. **Authorized Decryption (`/documents`)**: Faculty decrypts and downloads the file intact.
6. **Unauthorized Student Rejection (`/shared`)**: Log in as `aarav.student@college.edu`; decrypt `demo_cse_lab_schedule.txt` (`role_faculty or role_student`) successfully; attempt `demo_faculty_grading_rubric.txt` (`role_faculty`) and verify `403` rejection + `POLICY_MISMATCH_DENIED` audit log; submit an access request.
7. **Admin Console (`/admin/`)**: Log in as `admin.demo@college.edu` to review system statistics, attribute assignment + CP-ABE key regeneration, access requests, and filterable audit logs.
8. **Restart Persistence**: Stop and restart `app.py`, then decrypt an earlier document to confirm persistent keys and database state.
