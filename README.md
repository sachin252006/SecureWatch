# SecureWatch

A secure file-integrity monitoring and change-approval system built with Python/Flask and vanilla JS.

## Features

- **Role-based authentication** — Admin and User roles, TOTP-based MFA, session management, CSRF protection, brute-force rate limiting
- **File Integrity Monitoring (FIM)** — SHA-256 baseline tracking; detects modifications, deletions, replacements, and unauthorized additions
- **Change Approval Workflow** — Users propose file edits; admins manually approve or reject; approved changes atomically update the file and baseline hash
- **Time-bound Edit Permissions** — Admins grant time-limited edit access per user per file; users can request extensions
- **User Management** — Admins activate/deactivate accounts; full user list with roles and status
- **Audit Log** — Immutable record of logins, changes, approvals, grants, FIM events
- **Security Alerts** — Severity-classified alerts for FIM violations, brute-force, MFA failures, session anomalies
- **Admin Setup Token** — New admin accounts require a one-time token (15-minute expiry); no public admin registration

---

## Quick Start

### Requirements

- Python 3.11+
- Packages: `flask`, `cryptography`

```bash
pip install flask cryptography
```

### Run (development)

```bash
cd securewatch
python launch.py
```

Server starts at **http://127.0.0.1:5000**

Demo credentials are written to `.demo_credentials.json` on first boot.

### Run with custom settings

```bash
SW_SECRET=your-secret-key-here \
SW_HOST=127.0.0.1 \
SW_PORT=5000 \
SW_DEMO=1 \
python run.py
```

---

## First-Time Admin Setup

If no admin account exists (fresh install):

**Option A — Use the seeded demo admin:**
Credentials are in `.demo_credentials.json` after first boot. Use the TOTP secret with Google Authenticator or Authy.

**Option B — Create a custom admin account:**

1. Generate a setup token (from terminal, server must be running):
   ```bash
   python -c "import sys; sys.path.insert(0,'src'); import securewatch.core as c; c.init(); print(c.generate_admin_setup_token())"
   ```
2. Click **"Administrator? Create admin account"** on the login page
3. Paste the token and fill in the form
4. Add the TOTP secret to your authenticator app
5. Sign in

**Alternatively**, logged-in admins can generate setup tokens from the **Settings** tab.

---

## MFA Setup

SecureWatch uses TOTP (RFC 6238) — compatible with:
- Google Authenticator
- Authy
- Microsoft Authenticator
- Any TOTP-compatible app

**Enrolment:**
1. Register or use the admin setup form
2. Copy the displayed TOTP secret
3. In your authenticator app: add account → manual entry → paste the secret
4. Use the 6-digit code from the app to log in

---

## Mutual TLS (mTLS)

mTLS enforces client-certificate authentication on every request.

**Setup:**

```bash
python scripts/gen_certs.py          # generates CA, server and client certs in certs/
SW_MTLS=1 python run.py              # starts server requiring client certs
```

The server rejects requests without a valid CA-signed client certificate.
The certificate CN must match the account username.

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `SW_SECRET` | random | Flask session signing key (set a stable secret in production) |
| `SW_HOST` | `127.0.0.1` | Bind address |
| `SW_PORT` | `5000` | Port |
| `SW_DEMO` | `0` | Enable demo tamper/reset controls (`1` = on) |
| `SW_MTLS` | `0` | Enforce mutual TLS (`1` = on) |
| `SW_DB` | `data/securewatch.db` | SQLite database path |
| `SW_VAULT` | `data/vault/` | Protected files directory |
| `SW_CERTS` | `certs/` | TLS certificate directory |

---

## Database

SQLite database at `data/securewatch.db`. Tables:

| Table | Purpose |
|---|---|
| `users` | Accounts, hashed passwords, TOTP secrets, roles, active status |
| `files` | Protected files, approved SHA-256 baselines, inodes |
| `changes` | Change requests with old/new content and hashes |
| `grants` | Time-bound edit permissions |
| `extensions` | Grant extension requests |
| `alerts` | Security alerts with severity |
| `audit` | Immutable audit log |
| `attempts` | Login attempts for rate-limiting |
| `admin_setup` | One-time admin setup tokens |

---

## Core Workflow

```
USER LOGIN
  → USER DASHBOARD (view files, grants, requests)
  → MY FILES (file with active grant shows inline editor)
  → EDIT & SUBMIT CHANGE REQUEST (reason required)
  
ADMIN LOGIN
  → ADMIN DASHBOARD (pending approvals, stats)
  → PENDING APPROVALS (view diff, old/new hash)
  → APPROVE → file atomically written, baseline hash updated
  → REJECT  → original file untouched
  
AUDIT LOG records every step.
FIM SCAN detects any out-of-band file modification.
```

---

## Project Structure

```
securewatch/
├── src/securewatch/
│   ├── app.py        — Flask routes and middleware
│   └── core.py       — Business logic, DB, FIM, auth
├── web/
│   ├── index.html    — Single-page app shell
│   ├── app.js        — All frontend views and API calls
│   └── style.css     — Dark theme stylesheet
├── data/
│   ├── securewatch.db — SQLite database
│   ├── vault/         — Protected files
│   └── samples/       — Seed files (payroll.csv, etc.)
├── launch.py          — Development launcher (clears cache, starts server)
├── run.py             — Production entry point
└── start.bat          — Windows batch launcher
```
