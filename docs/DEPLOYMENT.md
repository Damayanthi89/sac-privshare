# PrivShare Deployment Guide (Native Ubuntu Primary & Optional Docker)

## 1. Server Requirements
- **OS**: Ubuntu 22.04 LTS or 24.04 LTS
- **CPU**: 1–2 vCPUs
- **RAM**: 1 GB minimum (2 GB recommended when compiling PBC & Charm-Crypto)
- **Disk**: 10 GB+ persistent storage for `privshare.db`, `keys/`, and `encrypted/`

---

## 2. Native Ubuntu Production Deployment (Primary Method)

### Step 1: Install System Packages & Native Crypto Libraries
```bash
cd /opt/privshare
chmod +x scripts/setup_ubuntu.sh
./scripts/setup_ubuntu.sh
```

### Step 2: Configure `.env` (`chmod 600 /opt/privshare/.env`)
```env
FLASK_ENV=production
PRIVSHARE_SECRET_KEY=<64-char-random-hex-from-secrets.token_hex(32)>
SESSION_COOKIE_SECURE=true
SESSION_COOKIE_SAMESITE=Lax
PRIVSHARE_SESSION_TIMEOUT=1800

PRIVSHARE_DATABASE=/opt/privshare/data/privshare.db
PRIVSHARE_ENCRYPTED_FOLDER=/opt/privshare/encrypted
PRIVSHARE_KEY_FOLDER=/opt/privshare/keys
PRIVSHARE_PAIRING_GROUP=BN254
PRIVSHARE_MAX_UPLOAD_SIZE=16777216

MAIL_DEV_MODE=false
MAIL_SERVER=smtp.your-institution.edu
MAIL_PORT=587
MAIL_USE_TLS=true
MAIL_USE_SSL=false
MAIL_USERNAME=noreply@your-institution.edu
MAIL_PASSWORD=<smtp-app-password>
MAIL_DEFAULT_SENDER=PrivShare Security <noreply@your-institution.edu>
ALLOWED_EMAIL_DOMAINS=college.edu
```

Initialize persistent storage:
```bash
mkdir -p /opt/privshare/data /opt/privshare/encrypted /opt/privshare/keys
chmod 700 /opt/privshare/data /opt/privshare/encrypted /opt/privshare/keys
set -a && source /opt/privshare/.env && set +a
~/sac-env/bin/python scripts/init_db.py
~/sac-env/bin/python scripts/init_crypto.py
```

### Step 3: `systemd` Service (`/etc/systemd/system/privshare.service`)
```ini
[Unit]
Description=PrivShare CP-ABE Secure Document Sharing Service
After=network.target

[Service]
User=www-data
Group=www-data
WorkingDirectory=/opt/privshare
EnvironmentFile=/opt/privshare/.env
Environment="LD_LIBRARY_PATH=/usr/local/lib"
ExecStart=/home/ubuntu/sac-env/bin/gunicorn -c /opt/privshare/gunicorn.conf.py --bind 127.0.0.1:8000 app:app
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

> `gunicorn.conf.py` uses `workers = 1` and `threads = 4` so SQLite writes, in-memory rate limits, and PBC/Charm pairing calls (guarded by `threading.RLock`) stay consistent and deadlock-free.

### Step 4: Nginx HTTPS Reverse Proxy
```nginx
server {
    listen 80;
    server_name privshare.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name privshare.example.com;

    ssl_certificate /etc/letsencrypt/live/privshare.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/privshare.example.com/privkey.pem;

    client_max_body_size 18M;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

---

## 3. Backup and Recovery
1. Back up `privshare.db`, `keys/` (`abe_parameters.bin` + `users/*.sk`), and `encrypted/` together.
2. Never lose `keys/abe_parameters.bin`: without `pk` and `mk`, existing ciphertexts cannot be decrypted and user keys cannot be regenerated.
3. Restore by stopping `privshare`, restoring files with `0700`/`0600` permissions, restarting `privshare`, and verifying `/health` returns `200 OK`.

---

## 4. Optional Docker Deployment
```bash
cp .env.example .env
# Edit .env with a real PRIVSHARE_SECRET_KEY
docker compose up --build -d
curl -s http://127.0.0.1:8000/health
```
