# SecureVault

A self-hosted, encrypted document vault built with Flask. Every file is encrypted at rest with AES-256-GCM before it touches disk. Share documents via time-limited links with optional OTP, watermarking, view caps, and DRM controls.

---

## Features

- **AES-256-GCM encryption** — files are encrypted with a per-document key derived via PBKDF2-SHA256 before storage; plaintext never hits disk
- **Secure sharing** — generate time-limited share links with configurable OTP, watermark, download toggle, view limit, and DRM
- **KYC verification** — validate Aadhar, PAN, or Passport numbers with format checks
- **Access audit log** — every view, download, and upload is logged with IP, device, and timestamp
- **Cloud sync** — optional rclone integration to push encrypted blobs to any cloud remote
- **Notifications** — in-app notification feed for uploads, shares, KYC events
- **Consent manager** — revoke active share links at any time
- **Dark/light theme** — per-user preference persisted in the database

---

## Tech Stack

| Layer | Library |
|---|---|
| Web framework | Flask |
| Encryption | `cryptography` (AES-256-GCM, PBKDF2HMAC) |
| Password hashing | Werkzeug `generate_password_hash` |
| Database | SQLite (WAL mode) |
| Cloud sync | rclone (optional, external binary) |
| Timezone | IST (UTC+5:30) |

---

## Getting Started

### Prerequisites

- Python 3.10+
- pip

### Install

```bash
git clone https://github.com/yourname/SecureVault.git
cd SecureVault
pip install -r requirements.txt
```

### Run

```bash
python run.py
```

Open `http://localhost:5000`.

A demo account is seeded automatically:

| Field | Value |
|---|---|
| Email | `demo@vaultid.io` |
| Password | `demo123` |

Set a stable `SECRET_KEY` in production:

```bash
export SECRET_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
python run.py
```

---

## Cloud Sync (optional)

SecureVault can push encrypted vault files to any rclone-supported remote (S3, GDrive, Dropbox, etc.).

1. Install rclone: `curl https://rclone.org/install.sh | sudo bash`
2. Configure a remote: `rclone config`
3. In **Settings → Cloud Storage**, enter the remote name and destination path

Sync can be triggered per-document or set to run automatically on every upload.

---

## Project Structure

```
SecureVault/
├── app.py                  # All routes, DB schema, encryption logic
├── run.py                  # Entry point with startup banner
├── requirements.txt
├── instance/
│   └── vaultid.db          # SQLite database (auto-created)
├── encrypted_storage/      # AES-256-GCM encrypted blobs (auto-created)
└── templates/              # Jinja2 HTML templates
    ├── base.html
    ├── dashboard.html
    ├── documents.html
    ├── document_detail.html
    ├── upload_page.html
    ├── shared_view.html
    ├── shared_links.html
    ├── consent_manager.html
    ├── kyc.html
    ├── kyc_bundles.html
    ├── recipients.html
    ├── access_logs.html
    ├── notifications.html
    ├── settings.html
    ├── login.html
    ├── register.html
    ├── otp_verify.html
    └── share_error.html
```

---

## Registration

Only Gmail and Outlook email domains are accepted at registration (`gmail.com`, `outlook.com`, `outlook.in`, `hotmail.com`, `live.com`). Change `ALLOWED_DOMAINS` in `app.py` to open this up.

---

## Security Notes

- Encryption keys are stored in the database alongside the encrypted blobs. For production use, consider moving keys to a secrets manager or HSM.
- The `SECRET_KEY` defaults to a random value per process; set it as an environment variable so sessions survive restarts.
- `encrypted_storage/` and `instance/` should not be web-accessible. If deploying behind nginx, add `deny` rules for those paths.
- File upload limit is 100 MB per file (`MAX_CONTENT_LENGTH`).
