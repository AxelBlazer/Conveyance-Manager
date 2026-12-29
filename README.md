[README.md](https://github.com/user-attachments/files/36954483/README.md)
# Conveyance Manager

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Node.js >= 24.15.0](https://img.shields.io/badge/node.js-24.15%2B-brightgreen)](https://nodejs.org/)
[![GitHub repo](https://img.shields.io/badge/GitHub-Repository-blue)](https://github.com/AxelBlazer/git-conveyance-manager)

Monthly expense tracker (travel, advance, other expense, overtime, food payment) —
Node.js 24.15+ with built-in SQLite, no npm dependencies, no cloud services.

**Repository:** [https://github.com/AxelBlazer/conveyance-manager](https://github.com/AxelBlazer/conveyance-manager)

---

## Table of Contents

1. [Quick Start](#quick-start)
2. [Prerequisites](#prerequisites)
3. [Installation](#installation)
4. [First Run](#first-run)
5. [How It Works](#how-it-works)
6. [Project Structure](#project-structure-required-files)
7. [Configuration](#configuration)
8. [Deployment](#deployment)
9. [Security](#security)
10. [License](#license)

---

## Quick Start

### Prerequisites

- **Node.js 24.15 or newer** (`node -v`)
- PowerShell (for Windows service setup)
- NSSM (Windows Service Manager, optional, for background operation)

### Installation

```bash
# 1. Clone the repository
git clone https://github.com/AxelBlazer/conveyance-manager.git
cd conveyance-manager

# 2. Install dependencies (none required - built-in SQLite)
#    If needed: npm install

# 3. Start the application
npm start
# Or: powershell -ExecutionPolicy Bypass -File .\scripts\service.ps1 -Action Start
```

The server will print:

```
Conveyance Manager running at https://localhost:8765
```

Open your browser to `https://localhost:8765`.

### First Run

- On first run, a master account is created automatically
- A self-signed certificate is generated (or use existing)
- **Change the master password immediately** after logging in
- Default master email is empty (` `); set `CONVEYANCE_MASTER_EMAIL` in `.env`
- Password is printed to console if not set in `.env`

---

## How It Works

### Application Structure

This is a plain Node.js application with **built-in SQLite** storage — no external database server required, no npm dependencies. The frontend consists of static HTML/CSS/JS files that run directly in the browser.

### Key Features

- **Monthly expense tracking**: Travel, Advance Payment, Other Expense, Overtime (hours × rate), Food Payment
- **Excel export**: Per-month export with formulas and formatting
- **Two-factor authentication**: TOTP (RFC 6238) for all accounts including master
- **Self-signed HTTPS**: Built-in certificate management for LAN security
- **Activity logging**: Every action timestamped and stored in database
- **User roles**: Master (full control) and standard users (own entries only)
- **2FA QR code generation**: Local QR code using vendored `qrcode.js` — no external service
- **Backup and restore**: AES-256-GCM encrypted backups with passphrase protection
- **Database migration**: Automatic schema updates on startup

### Default Login

- First run creates master account automatically
- Master email: set via `CONVEYANCE_MASTER_EMAIL` in `.env` or leave as ` `
- Password: set via `CONVEYANCE_MASTER_PASSWORD` or generated on first boot
- Login at `https://localhost:8765`
- **Change password immediately** after first login

---

## Project Structure (Required Files)

| File/Folder | Description |
|---|---|
| `server.cjs` | Node.js entry point (HTTPS server with SQLite) |
| `package.json` | Dependencies (bcrypt for password hashing), engines (node >= 24.15.0) |
| `.gitignore` | Excludes certs, database, backups, env, logs, node_modules |
| `README.md` | Usage documentation (this file) |
| `index.html` | Login page / app shell |
| `app.css` | Styling |
| `app.js` | Main application logic (API routes, 2FA, export) |
| `qrcode.js` | QR code generation for 2FA setup (MIT licensed) |
| `.env.example` | Environment variable template |

### Excluded (via `.gitignore`):
- `node_modules/` (install with `npm install` if needed)
- `conveyance.sqlite3` (database - created at runtime)
- `backups/` (encrypted backups - created at runtime)
- `certs/` (TLS certificates - generated/managed via PowerShell)
- `.env` (configuration with secrets - create from `.env.example`)
- `logs/` (server logs - created at runtime)
- `*.pfx`, `*.key`, `*.pem` (certificate files)

---

## Configuration

### Environment Variables

This project uses a `.env` file for configuration. **The `.env` file is gitignored and should not be committed to the repository.**

A template file `.env.example` is provided in the repository. Copy it to create your `.env`:

```bash
cp .env.example .env
```

Then edit `.env` with your configuration values before running the app.

| Variable | Description | Default |
|---|---|---|
| `HOST` | Bind address (`0.0.0.0` = all interfaces, `127.0.0.1` = local only) | `127.0.0.1` |
| `PORT` | HTTPS/HTTP port | `8765` |
| `DB_PATH` | SQLite database file path | `conveyance.sqlite3` |
| `TLS_ENABLED` | Enable built-in HTTPS (`1` = enable, `0` = disable) | auto (when cert supplied) |
| `TLS_PFX` | Path to PFX certificate file | — |
| `TLS_PASSPHRASE` | PFX certificate password | — |
| `TLS_CERT` | Path to PEM certificate file | — |
| `TLS_KEY` | Path to PEM key file | — |
| `HTTP_REDIRECT_PORT` | Port that redirects HTTP to HTTPS | — |
| `COOKIE_SECURE` | Force `Secure` cookies | `1` on HTTPS |
| `TRUST_PROXY` | Trust `X-Forwarded-Proto` from reverse proxy | `0` |
| `ALLOWED_HOSTS` | Comma-separated Host allow-list (DNS-rebinding defence) | — |
| `CONVEYANCE_MASTER_EMAIL` | Master account email for bootstrap/recovery | ` ` |
| `CONVEYANCE_MASTER_PASSWORD` | First-boot master password (bootstrap only) | generated/printed |
| `CONVEYANCE_BACKUP_PASSPHRASE` | 12+ char passphrase for backup/restore | — |

### `.env` Template

The `.env.example` file includes all variables with descriptions. Copy and configure:

```bash
cp .env.example .env
```

Edit `.env` with your values. **Do not commit `.env` to the repository.**

---

## Deployment

### Simple (Development)

```bash
npm start
# Or:
powershell -ExecutionPolicy Bypass -File .\scripts\service.ps1 -Action Start
```

Keep terminal open, or use a process manager.

### Production with NSSM (Windows Service - Recommended)

```powershell
# 1. Install NSSM (download from nssm.cc)
# 2. Install the service:
powershell -ExecutionPolicy Bypass -File .\scripts\service.ps1 -Action Install
# 3. Start the service:
powershell -ExecutionPolicy Bypass -File .\scripts\service.ps1 -Action Start
# 4. Check status:
pm2 status   # or: nssm status ConveyanceManager
```

The service will:
- Start on Windows boot
- Run on HTTPS port 8765
- Log to `logs\service-*.log`
- Rotate logs at 1 MB
- Restart on failure

### Behind Nginx/Apache (LAN only)

- Run app on internal port 8765
- Reverse-proxy to it with TLS termination
- **Do not forward ports from router to internet** — LAN only
- Import the `.cer` certificate to client Trusted Root CAs

### HTTPS Certificate Management

#### Generate self-signed certificate (once):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\service.ps1 -Action Cert
```

#### Renew certificate:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\service.ps1 -Action Cert -Force
```

#### Distribute certificate to clients:

- Copy `certs\conveyance-selfsigned.cer` to each client PC
- Import via Group Policy: `Computer Configuration → Windows Settings → Security Settings → Public Key Policies → Trusted Root Certification Authorities`
- Or individually: double-click `.cer` and "Install Certificate" → Local Machine Root

---

## Security

### Essential Security Notes

- **HTTPS only for LAN** (TLS 1.2+, HSTS, `Secure`/`__Host-`/`HttpOnly`/`SameSite=Strict` cookies)
- **Passwords**: 12–128 characters, PBKDF2-HMAC-SHA256 with 600,000 iterations
- **Sign-in**: 429 lockout after 5 failed sign-ins (15 min duration)
- **CSRF tokens**, strict CSP, `no-store` on all responses
- **Current certificate expires 2029-03-13** — renew in good time with `service.ps1 -Action Cert -Force`
- **The live database is not disk-encrypted** (owner decision): ACLs (`HardenDb`), encrypted backups, and host/physical access control are the protection
- **Anyone who can read `conveyance.sqlite3` can read all entries/emails and enrolled TOTP secrets** (password hashes stay protected)
- **Keep the backup passphrase separately from the backups**, with a paper copy
- **DPAPI files in `certs\` only decrypt for the same Windows user on this PC** — never email/commit `certs\`
- **Keep Node current** and re-run `tools.cjs test` after upgrades

### 2FA (Two-Factor Authentication)

- TOTP (RFC 6238, HMAC-SHA1, 6 digits, 30 s) for all accounts including master
- Setup: scan QR code or manual setup key in **Profile settings → Two-factor authentication**
- Sign-in is two-step when 2FA is enabled: password first, then 6-digit code
- Codes are single-use, accept ±1 time step (30 s)
- **If authenticator is lost**: master can use **Reset 2FA** in People & activity, or run `tools.cjs reset-2fa --email <email>` with service stopped
- **Master 2FA management**: People & activity shows each user's 2FA status, offers **Reset 2FA**
- **Never email/commit TOTP secrets** — stored in same SQLite file as backups

### Backup & Restore Security

- Creates AES-256-GCM encrypted SQLite snapshots using `VACUUM INTO`
- Encrypts with key derived from `CONVEYANCE_BACKUP_PASSPHRASE` via PBKDF2-HMAC-SHA256 (600,000 iterations)
- **Keep the backup passphrase separately from the backups**, with a paper copy
- **DPAPI files in `certs\` only decrypt for the same Windows user on this PC**
- **Never email/commit `certs\`** (PFX = server identity) or the backup passphrase
- **Restore**: stop the service, replace `conveyance.sqlite3`, delete `-wal`/`-shm` files

---

## License

MIT

---

*Generated for GitHub repository: [AxelBlazer/conveyance-manager](https://github.com/AxelBlazer/conveyance-manager)*
