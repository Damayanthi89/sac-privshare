# PrivShare: Secure Personal Data Sharing Using Attribute-Based Encryption (CP-ABE)

**Final-Year Engineering Project Technical Documentation**

---

## 1. Abstract

PrivShare is a secure web-based document sharing platform that enforces fine-grained, cryptographically verifiable access control over confidential institutional and personal data. Unlike conventional storage portals that rely solely on server-side Access Control Lists (ACLs) and single shared encryption keys, PrivShare implements **Hybrid Encryption** combining **Bethencourt-Sahai-Waters Ciphertext-Policy Attribute-Based Encryption (BSW07 CP-ABE)** over BN254 bilinear pairings with **AES-256-GCM** authenticated symmetric encryption. Access policies—expressed as boolean combinations of verified organizational attributes (`Organization`, `Department`, `Role`, and `Designation`)—are embedded directly inside the ciphertext. Only authenticated users whose attribute keys satisfy the embedded policy can recover the symmetric key material, verify the 128-bit GCM authentication tag, and decrypt the document. The application further incorporates college email verification, role-based administration, an append-only SQLite audit trail, and comprehensive web security hardening.

---

## 2. Problem Statement

Educational institutions, research laboratories, and enterprises regularly exchange sensitive documents such as examination materials, accreditation records, student evaluations, and administrative memos. Traditional sharing systems suffer from three limitations:

1. **Coarse-Grained Access Control**: Database ACL flags alone create high administrative overhead and expose files to privilege-escalation or IDOR flaws if an application route check is bypassed.
2. **Lack of Cryptographic Policy Enforcement**: Files encrypted under a single server key remain decryptable by any application code path unless access policies are mathematically bound to the key material itself.
3. **Insufficient Auditability & Tamper Detection**: Lightweight file portals often lack authenticated encryption (allowing silent ciphertext modification) and fail to log policy rejections, failed decryptions, and administrative attribute updates.

---

## 3. Objectives

- Implement genuine **BSW07 CP-ABE** (`Charm-Crypto` + Stanford `PBC`) combined with **AES-256-GCM** hybrid file encryption.
- Enforce attribute-based policies over `Organization`, `Department`, `Role`, and `Designation` (`AND`, `OR`, parentheses).
- Provide complete user lifecycle security: registration, college email verification, password hashing, CSRF protection, rate limiting, and session expiration.
- Separate privileges strictly across **Admin**, **Faculty**, and **Student** roles with backend enforcement.
- Maintain an immutable SQLite audit log of authentication, encryption, decryption, policy rejections, and administrative actions.
- Deliver a responsive, production-ready Flask + Gunicorn application deployable natively on Ubuntu/Linux and optionally via Docker.

---

## 4. Existing System vs. Proposed System

| Aspect | Baseline / Legacy System | Proposed PrivShare System |
|--------|--------------------------|---------------------------|
| **Access Enforcement** | Owner-only filename lookup with hardcoded policy | Dynamic CP-ABE boolean policies (`Organization`, `Department`, `Role`, `Designation`) + owner/private isolation + RBAC |
| **User Roles** | Student & Faculty only; no Admin console | Full **Admin**, **Faculty**, and **Student** roles with backend privilege checks |
| **Identity & Verification** | Username-only login, unverified accounts | College email authentication, single-use expiring verification tokens (SMTP + `MAIL_DEV_MODE`) |
| **Key Management** | Per-request key generation | Persistent `abe_parameters.bin` + per-user `user_<id>.sk` keys regenerated on Admin attribute updates |
| **Audit Logging** | Partial logging | Complete append-only audit trail (`REGISTER`, `LOGIN_SUCCESS`, `LOGIN_FAILURE`, `LOGOUT`, `UPLOAD`, `ENCRYPTION_SUCCESS`, `DECRYPTION_SUCCESS`, `POLICY_MISMATCH_DENIED`, `UNAUTHORIZED_ACCESS`, `DOCUMENT_DELETE`, `ATTRIBUTE_CHANGE`, `ADMIN_ACTION`) |
| **Security Hardening** | Basic CSRF & headers | Rate limiting, session idle timeout, file signature checks, path-traversal guard, CSP, XSS escaping, IDOR protection |

---

## 5. System Architecture

```text
+-------------------+       HTTPS / CSRF       +----------------------------+
|  Browser Client   | <----------------------> |   Nginx + Gunicorn + Flask |
|  (HTML5/CSS3/JS)  |                          +----------------------------+
+-------------------+                                    |       |       |
                                    +--------------------+       |       +-------------------+
                                    v                            v                           v
                         +--------------------+       +---------------------+     +----------------------+
                         | Security & Auth    |       | Access Control      |     | Hybrid Crypto Engine |
                         | - RBAC Decorators  |       | - Attribute Sync    |     | - BSW07 CP-ABE       |
                         | - Rate Limiter     |       | - PolicyParser      |     | - SHA-256 KDF        |
                         | - Email Tokens     |       | - Privilege Rules   |     | - AES-256-GCM        |
                         +--------------------+       +---------------------+     +----------------------+
                                    |                            |                           |
                                    +----------------------------+---------------------------+
                                                                 |
                                    +----------------------------+---------------------------+
                                    v                                                        v
                         +--------------------+                                   +----------------------+
                         | SQLite Database    |                                   | Private Disk Storage |
                         | (privshare.db)     |                                   | - keys/ (0700)       |
                         | - users, attributes|                                   | - encrypted/ (0700)  |
                         | - docs, policies   |                                   +----------------------+
                         | - audit_logs       |
                         +--------------------+
```

---

## 6. Module Descriptions

- `config.py`: Environment-driven configuration (`DevelopmentConfig`, `TestingConfig`, `ProductionConfig`) covering secret keys, upload limits, session timeouts, rate limits, and SMTP settings.
- `models/database.py` & `migrations/migrate.py`: SQLite schema initialization with `PRAGMA foreign_keys = ON`.
- `encryption/`:
  - `cpabe_service.py`: Manages `BN254` pairing group, persistent `keys/abe_parameters.bin`, per-user `.sk` secret keys, and BSW07 `encrypt`/`decrypt` with explicit `PolicyMismatchError` detection.
  - `aes_gcm_service.py`: Implements SHA-256 KDF from `GT` pairing elements and AES-256-GCM authenticated encryption/decryption.
  - `hybrid_service.py`: Coordinates hybrid encryption bundles serialized cleanly with Charm `objectToBytes`/`bytesToObject`.
- `access_control/`: Attribute normalization (`ORGANIZATION_*`, `DEPARTMENT_*`, `ROLE_*`, `DESIGNATION_*`), privilege restrictions preventing self-assignment of `Admin`/`HOD`, and `PolicyParser`-backed syntax validation.
- `auth/`: Registration, college email verification (hashed single-use tokens with expiry and rate-limited resend), login, logout, and password change.
- `documents/`: Document upload, My Documents, Shared With Me, Document Details, authorized decryption/download, safe deletion, and access request submission/review.
- `audit/`: Append-only SQLite audit logger capturing actor, action, document ID, status, IP address, details, and timestamp without recording secrets.
- `admin/`: Admin console for user management, CP-ABE attribute assignment, key regeneration, access request review, and filterable audit log inspection.
- `security/`: HTTP security headers (CSP, HSTS in HTTPS mode, `X-Frame-Options`, `X-Content-Type-Options`, `Cache-Control: no-store`), sliding-window rate limiter, file magic-byte and path-traversal validators, and RBAC decorators.

---

## 7. Database Design (SQLite)

- `users`: `id`, `username` (UNIQUE), `full_name`, `email` (UNIQUE), `password_hash`, `role` (`admin`/`faculty`/`student`), `organization`, `department`, `designation`, `is_verified`, `is_active`, `created_at`, `updated_at`.
- `user_attributes`: `id`, `user_id` (FK -> `users`), `attribute_name`, `attribute_value`, `assigned_by` (FK -> `users`), `created_at`.
- `documents`: `id`, `filename`, `original_filename`, `content_type`, `file_size`, `encrypted_path`, `owner_id` (FK -> `users`), `access_policy`, `encryption_algorithm`, `is_private`, `status`, `uploaded_at`.
- `document_access_policies`: `id`, `document_id` (UNIQUE FK -> `documents`), `policy_expression`, `created_by` (FK -> `users`), `created_at`.
- `encrypted_key_packages`: `id`, `document_id` (UNIQUE FK -> `documents`), `package_format`, `abe_ciphertext`, `kdf_algorithm`, `scheme`, `created_at`.
- `audit_logs`: `id`, `user_id` (FK -> `users`), `action`, `event_type`, `document_id` (FK -> `documents`), `filename`, `status`, `details`, `ip_address`, `timestamp`.
- `email_verification_tokens`: `id`, `user_id` (FK -> `users`), `token_hash` (UNIQUE SHA-256), `expires_at`, `used_at`, `created_at`.
- `access_requests`: `id`, `document_id` (FK -> `documents`), `requester_id` (FK -> `users`), `reason`, `status`, `reviewed_by` (FK -> `users`), `review_note`, `reviewed_at`, `created_at`.

---

## 8. Encryption & Decryption Algorithms

### Encryption Workflow
1. Validate file extension, size (`<= 16 MB`), and file signature; validate and normalize the CP-ABE access policy $P$.
2. Sample a cryptographically random target-group element $M \in \mathbb{G}_T$ via `group.random(GT)`.
3. Encapsulate $M$ under $P$ using BSW07 CP-ABE: $C_{\text{ABE}} = \text{CPABE.Encrypt}(PK, M, P)$.
4. Derive the 256-bit symmetric key: $K_{\text{AES}} = \text{SHA-256}(\text{objectToBytes}(M, \text{group}))$.
5. Generate a fresh 96-bit random nonce $N \leftarrow \{0,1\}^{96}$ (`os.urandom(12)`).
6. Encrypt plaintext bytes $D$ with AES-256-GCM: $(C_{\text{AES}}, T) = \text{AES-GCM}_{K_{\text{AES}}}(N, D)$.
7. Store serialized $\{C_{\text{ABE}}, \text{base64}(N), \text{base64}(C_{\text{AES}} \parallel T)\}$ in `encrypted/<uuid>.abe` and record metadata in SQLite.

### Decryption Workflow
1. Verify authenticated user session, active/verified status, and private-document ownership rules.
2. Load the user's BSW07 secret key $SK_S$ bound to their verified attributes $S$.
3. Execute $M' = \text{CPABE.Decrypt}(PK, SK_S, C_{\text{ABE}})$. If $S$ does not satisfy $P$, BSW07 returns `False`, raising `PolicyMismatchError` (HTTP `403`, logged as `POLICY_MISMATCH_DENIED`).
4. Re-derive $K'_{\text{AES}} = \text{SHA-256}(\text{objectToBytes}(M', \text{group}))$.
5. Verify GCM authentication tag $T$ and decrypt via `AESGCM(K'_AES).decrypt(nonce, ciphertext, None)`. Any modification raises `InvalidTag` (HTTP `403`, logged as `DECRYPTION_FAILURE`).
6. Stream verified plaintext bytes to the client as an attachment and log `DECRYPTION_SUCCESS`.

---

## 9. Access-Control Mechanism

- **Attribute Canonicalization**: User attributes are normalized to uppercase tokens (`ORGANIZATION_A`, `DEPARTMENT_CSE`, `ROLE_FACULTY`, `DESIGNATION_HOD`).
- **Privilege Separation**: Self-registration accepts only `student` or `faculty` and blocks privileged designations (`HOD`, `DEAN`, `PRINCIPAL`, `DIRECTOR`, `ADMIN`). Only an authenticated `admin` can assign privileged attributes and regenerate the user's CP-ABE `.sk` key.
- **Role Permissions**:
  - `Admin`: User/attribute management, key regeneration, access request review, audit log inspection.
  - `Faculty`: Upload & policy definition, owned document management, decrypt authorized documents, review access requests on owned documents.
  - `Student`: Browse shared documents, decrypt policy-eligible documents, submit access requests, view personal activity.

---

## 10. Security Features & Limitations

### Verified Security Controls
- Scrypt password hashing (`Werkzeug`) + constant-time verification.
- `Flask-WTF` CSRF protection on all state-changing forms and JSON policy validation endpoint.
- `HttpOnly`, `SameSite=Lax`, and configurable HTTPS `Secure` session cookies with idle timeout (`1800s`).
- Sliding-window rate limiting on `/login` and `/resend-verification`.
- Parameterized SQL queries preventing SQL injection; Jinja2 auto-escaping + CSP preventing XSS.
- Path traversal protection (`secure_filename` + `os.path.realpath` containment check) and file magic-byte verification.
- Private `encrypted/` and `keys/` directories outside Flask's static directory (`chmod 0700` / `0600`).

### Known Limitations
- **Single-Authority Key Escrow**: As a centralized BSW07 CP-ABE deployment, the server holds the master secret key (`mk`) in `keys/abe_parameters.bin` to issue and regenerate user keys.
- **Attribute Revocation**: Removing an attribute updates newly issued keys (`user_<id>.sk`), whereas previously distributed offline ciphertexts require re-encryption to revoke past offline copies.
- **In-Memory Rate Limiter**: The sliding-window rate limiter stores counters in process memory (suited for the single-worker Gunicorn deployment; multi-node deployments should use Redis).

---

## 11. Automated Testing Results (`pytest`)

Executed in WSL Ubuntu inside `C:\Users\damay\OneDrive\Desktop\sac` (`/home/tanu/sac-env/bin/pytest -v`):

| Test Suite | Tests | Result | Scope Verified |
|------------|-------|--------|----------------|
| `tests/test_crypto.py` | 10 | **10 PASSED** | BSW07 setup, keygen, AES-256-GCM, CP-ABE protection, authorized decrypt, unauthorized rejection, tampered ciphertext failure, wrong AES key failure, serialization, restart persistence |
| `tests/test_auth.py` | 8 | **8 PASSED** | Registration, duplicate email rejection, login, invalid password rejection, email verification (single-use + expiry), logout, session timeout, password change & resend rate limiting |
| `tests/test_access_control.py` | 8 | **8 PASSED** | Faculty upload/decrypt, student denial, private document isolation, unauthenticated redirects, direct URL/IDOR blocking, Admin console & HOD elevation, privilege checks, shared listing & owner delete |
| `tests/test_security.py` | 9 | **9 PASSED** | Invalid/spoofed file rejection, oversized upload (`413`), path traversal blocking, CSRF (`400`), cookie & HTTP headers, rate limiting (`429`), SQLi rejection, XSS escaping, private directory isolation |
| **Total** | **35** | **35 PASSED** | **All 35 automated tests passed in 33.01s** |

---

## 12. Future Enhancements

1. Multi-authority CP-ABE or proxy re-encryption to eliminate single-authority master key escrow and support instant attribute revocation.
2. External key management / Hardware Security Module (HSM) integration for protecting `abe_parameters.bin`.
3. Client-side WebAssembly decryption for zero-knowledge server storage.
4. Redis-backed rate limiting and PostgreSQL backend for horizontal multi-worker scaling.

---

## 13. Conclusion

PrivShare demonstrates how real-world pairing-based Ciphertext-Policy Attribute-Based Encryption (BSW07 CP-ABE) can be combined with AES-256-GCM authenticated encryption inside a hardened, auditable Flask web application. Every security boundary—authentication, role-based authorization, cryptographic policy evaluation, file integrity verification, and audit logging—is enforced server-side and verified by automated tests.

---

## 14. References

1. Bethencourt, J., Sahai, A., & Waters, B. (2007). *Ciphertext-Policy Attribute-Based Encryption*. IEEE Symposium on Security and Privacy (SP '07).
2. Akinyele, J. A., Garman, C., Miers, I., Pagano, M. W., Rushanan, M., Green, M., & Rubin, A. D. (2013). *Charm: A Framework for Rapidly Prototyping Cryptosystems*. Journal of Cryptographic Engineering.
3. Lynn, B. *The Pairing-Based Cryptography (PBC) Library*, Stanford University. https://crypto.stanford.edu/pbc/
4. NIST Special Publication 800-38D. *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*.
5. OWASP Application Security Verification Standard (ASVS) & Flask Security Best Practices.
