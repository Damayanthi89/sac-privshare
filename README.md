# PrivShare: Secure Personal Data Sharing Using Attribute-Based Encryption (CP-ABE)

PrivShare is a self-contained, production-ready web application built with **Python Flask**, **SQLite**, **Charm-Crypto (BSW07 CP-ABE over BN254 pairings)**, and **AES-256-GCM** authenticated encryption. It enforces cryptographic, policy-driven access control over confidential documents using verified organizational attributes (`Organization`, `Department`, `Role`, and `Designation`).

---

## Key Features

- **Genuine Hybrid Cryptography**:
  - Each uploaded file is encrypted with a fresh random 256-bit AES key derived via SHA-256 from a random `GT` pairing element (`group.random(GT)`) using **AES-256-GCM** (96-bit random nonce + 128-bit authentication tag).
  - The `GT` secret is encapsulated under a boolean access policy using **Bethencourt-Sahai-Waters (BSW07) CP-ABE** (`Charm-Crypto` + Stanford `PBC`).
  - Plaintext AES keys and unencrypted uploaded documents are never stored on disk or in SQLite.
- **Role & Attribute-Based Access Control**:
  - Roles: `Admin`, `Faculty`, and `Student` with backend-enforced authorization.
  - Attributes: `Organization`, `Department`, `Role`, and `Designation` (privileged designations such as `HOD` or `Admin` cannot be self-assigned during registration).
  - Supports policy presets, a visual attribute policy builder, and validated custom boolean CP-ABE expressions (`AND`, `OR`, parentheses).
- **Authentication & College Email Verification**:
  - Werkzeug scrypt password hashing, `Flask-WTF` CSRF protection, idle session timeout, and login rate limiting.
  - Single-use, expiring SHA-256-hashed verification tokens with rate-limited resend and both SMTP production mode and `MAIL_DEV_MODE` for local testing.
- **Immutable Security Audit Logging**:
  - Append-only SQLite audit log recording registrations, logins, logouts, uploads, encryption, decryption (success/failure), policy mismatch rejections, unauthorized/IDOR attempts, deletions, attribute changes, and administrative actions.

---

## Project Structure

```text
sac/
  app.py                  # Flask application factory, /health, error handlers
  config.py               # Environment-based Dev/Testing/Production configs
  gunicorn.conf.py        # Production Gunicorn WSGI configuration (1 worker, 4 threads)
  init_db.py              # Root DB init entrypoint
  requirements.txt        # Pinned Python dependencies
  .env.example            # Environment variable template

  auth/                   # Registration, login, email verification, profile, password change
  security/               # HTTP security headers, rate limiter, validators, RBAC decorators
  encryption/             # BSW07 CP-ABE service, AES-256-GCM + SHA-256 KDF, hybrid orchestrator
  access_control/         # Attribute normalization, privilege rules, Charm PolicyParser validation
  documents/              # Upload, My Documents, Shared With Me, Details, Decrypt, Delete, Requests
  audit/                  # Append-only SQLite security audit logger
  admin/                  # Admin dashboard, user/attribute management, key regeneration, audit viewer
  models/                 # SQLite schema & idempotent migrations
  migrations/             # Standalone migration runner
  scripts/                # Ubuntu setup, DB init, crypto setup, controlled demo seeding
  templates/              # Responsive Jinja2 HTML5 templates
  static/                 # CSS3 stylesheet & CSP-compliant JavaScript
  encrypted/              # Private encrypted .abe bundles (never served statically)
  keys/                   # Persistent BSW07 master parameters & protected user .sk keys
  tests/                  # Automated pytest suite (crypto, auth, access control, security)
  docs/                   # Project report, deployment guide, and live demo walkthrough
```

---

## Quick Start (Ubuntu / WSL)

### 1. Native System & Virtual Environment Setup
```bash
chmod +x scripts/setup_ubuntu.sh
./scripts/setup_ubuntu.sh
```

### 2. Configure Environment Variables
```bash
cp .env.example .env
export PRIVSHARE_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export MAIL_DEV_MODE=true
```

### 3. Initialize Database, Crypto Parameters, and Demo Data
```bash
source ~/sac-env/bin/activate
python scripts/init_db.py
python scripts/init_crypto.py
python scripts/seed_demo.py
```

### 4. Run the Application
Development mode:
```bash
python app.py
```
Production-style WSGI mode:
```bash
gunicorn -c gunicorn.conf.py app:app
```
Health check endpoint: `GET /health`.

---

## Running Automated Tests

```bash
source ~/sac-env/bin/activate
pytest -v
```

---

## Documentation

- [Project Report](docs/PROJECT_REPORT.md)
- [Deployment Guide](docs/DEPLOYMENT.md)
- [Live Review Demo Guide](docs/DEMO_GUIDE.md)
