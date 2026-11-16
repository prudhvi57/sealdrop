# SealDrop

**Self hosted secure file exchange. Share files with any email address over HTTPS, collect files from
partners, and use PGP encryption right in the browser.**

Many companies still trade files with partners over email attachments or ad hoc links from consumer
tools. Enterprise MFT products solve this with ad hoc transfer features, but they are expensive and
heavy to run. SealDrop gives a small team the same everyday workflow in one container: a partner gets
a secure link, proves it is them with a one time code, downloads or uploads files, and everything is
encrypted, time limited and audited.

![Dashboard](docs/img/dashboard.png)

## Features

**Accounts**
- Sign up with any email and password (verified with a 6 digit code), or **Continue with Google**.
- First account becomes administrator. Limit sign up to your company's email domains.
- Password reset by email, rate limited logins, CSRF protection, secure cookies, strict security headers.

**Ad hoc sharing to any email** (recipients don't need an account)
- Send one or many files to one or many email addresses with a message.
- Each recipient gets a **unique link**, plus an optional **one time email code** before they can open it.
- **Expiry** (1 to 30 days, configurable), **download limits** per recipient, **revoke** or **extend** anytime.
- **Download receipts**: email to the sender on first download, and a per recipient "first opened /
  last seen / downloads" table.
- **Download all as ZIP**, and a **SHA-256** shown for every file so recipients can verify integrity.
- **Reply uploads**: let recipients send files back on the same share.
- **File requests**: send a partner an upload link; their files land in your portal and you get an email.
- Recipients who do have an account see shares sent to them on their dashboard, no code needed.

**PGP built in**
- **Generate key pairs** (Ed25519/Curve25519 or RSA 4096) with expiry and passphrase.
- **Import partners' public keys** (paste or upload), with fingerprint display and private key rejection.
- **Send PGP encrypted shares**: files are encrypted to every recipient's public key, optionally to
  your own key too, and optionally **signed**.
- **PGP encrypted file requests**: partner uploads are encrypted to your key the moment they arrive.
- **Decrypt in the portal** with your key and passphrase, with signature verification.
- **PGP tools** page: encrypt or decrypt any file without installing GnuPG locally.
- Export public keys, back up your private key (passphrase protected), delete keys.

**Security and operations**
- **Encrypted at rest**: every file gets its own AES-256-GCM key, streamed in 1 MiB authenticated
  chunks (tampering, reordering and truncation are detected). File keys and private PGP keys are
  wrapped with a server master key.
- Private keys are stored as GnuPG exports them (passphrase protected) **and** encrypted with the
  master key. Passphrases are never stored. Every PGP operation runs in a throwaway GnuPG home.
- **Audit log** of every action (who, what, when, from which IP), per share and system wide.
- **Admin console**: users (enable, disable, promote), storage, outgoing email status, purge.
- **Retention**: daily purge of expired and revoked shares.
- One `docker compose up` with **automatic HTTPS** (Caddy + Let's Encrypt). Also runs on plain
  Linux with systemd and nginx.

| Send | Share detail and audit trail | PGP keys |
|---|---|---|
| ![Send](docs/img/send.png) | ![Share](docs/img/share.png) | ![Keys](docs/img/keys.png) |

## Install

Full step by step guide (cloud server, plain Linux, laptop, email, Google sign-in, backups,
upgrades, troubleshooting): **[docs/INSTALL_GUIDE.md](docs/INSTALL_GUIDE.md)**.

Quick version on any Ubuntu server with Docker and a DNS name pointing at it:

```bash
git clone https://github.com/prudhvi57/sealdrop.git
cd sealdrop/deploy && cp .env.example .env && nano .env   # domain + SMTP settings
docker compose up -d --build
```

Open `https://<your domain>` and create the first account (it becomes the administrator).

Try it locally in two minutes (Python 3.10+ and GnuPG installed):

```bash
pip install -e . && SEALDROP_SECURE_COOKIES=false flask --app sealdrop run --port 8000
```

Without SMTP settings, codes and links are printed to the terminal.

## Configuration

All settings are environment variables. See [deploy/.env.example](deploy/.env.example).

| Variable | Default | Meaning |
|---|---|---|
| `SEALDROP_BASE_URL` | `http://localhost:8000` | Public URL used in emails |
| `SEALDROP_DATA_DIR` | `./sealdrop-data` | Database, encrypted files, keys |
| `SEALDROP_SMTP_HOST` / `_PORT` / `_USER` / `_PASSWORD` / `_SSL` | | Outgoing mail |
| `SEALDROP_MAIL_FROM` | | From address |
| `SEALDROP_GOOGLE_CLIENT_ID` / `_SECRET` | | Enables Google sign-in |
| `SEALDROP_ALLOW_SIGNUP` | `true` | Allow self sign up |
| `SEALDROP_SIGNUP_DOMAINS` | | Comma separated email domains allowed to sign up |
| `SEALDROP_MAX_UPLOAD_MB` | `2048` | Per file upload limit |
| `SEALDROP_DEFAULT_EXPIRY_DAYS` / `SEALDROP_MAX_EXPIRY_DAYS` | `7` / `30` | Link lifetime |
| `SEALDROP_MASTER_KEY` | generated | Base64 32 byte key; otherwise `master.key` in the data dir |
| `SEALDROP_SECRET_KEY` | generated | Session signing key |
| `SEALDROP_SECURE_COOKIES` | `true` | Set `false` only for plain http testing |

## How it works

```
Sender ──HTTPS──► SealDrop ──► upload streamed ──► (optional) GnuPG encrypt to recipients' keys
                     │                                  │
                     │                                  ▼
                     │                     AES-256-GCM chunks, per file key ──► disk
                     │                     per file key wrapped by master key ──► SQLite
                     ▼
           email: unique link per recipient ──► recipient opens link ──► one time code
                                                                       ──► download / ZIP / upload back
           every step ──► audit log;  first download ──► receipt email to sender
```

## Development

```bash
pip install -e ".[dev]" && pytest
```

The tests cover sign up and verification, code lockout, domain restriction, CSRF, sharing with
access codes, download limits, receipts, ZIP download, revocation, file requests, at rest
encryption, tamper and truncation detection, the full PGP flow (generate, import, encrypt, sign,
decrypt with right and wrong passphrase), PGP tools, private key protection, admin purge and
security headers.

## Scope

SealDrop is a single server application for teams and small businesses. It is not a replacement
for a clustered enterprise MFT platform (no AS2, SFTP server, scheduling or HA clustering). For a
partner who just needs to send or receive a few files securely, it is meant to be the simplest safe
option you can run yourself.

## License

Apache 2.0. See [LICENSE](LICENSE). Security issues: see [SECURITY.md](SECURITY.md).
