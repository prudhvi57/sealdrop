# SealDrop installation guide

This guide takes you from nothing to a working SealDrop portal at `https://files.yourcompany.com`,
where people sign up with their email (or Google), share files with any email address, and use PGP
keys inside the portal.

Pick one path:

| Path | Best for | Time |
|---|---|---|
| **A. Cloud server with Docker** (recommended) | A real portal on the internet with automatic HTTPS | 30 to 45 minutes |
| **B. Linux server without Docker** | Companies that do not allow Docker | 45 to 60 minutes |
| **C. Try it on your laptop** | Seeing it work before you commit | 5 minutes |

---

## What you need

1. **A Linux server.** Ubuntu 24.04 LTS with 2 vCPU, 2 to 4 GB RAM and enough disk for the files
   you plan to keep (start with 50 GB). Any cloud works. Good low cost choices:
   - **DigitalOcean Droplet** or **Hetzner Cloud**: simplest, about 6 to 15 USD a month.
   - **AWS Lightsail** or **AWS EC2**: if your company already uses AWS.
   - **Azure Virtual Machine** or **Google Compute Engine**: if your company uses those.
   - Your own data center VM works the same way.
2. **A domain name** you control, for example `files.yourcompany.com`.
3. **An email account that can send mail** (SMTP). A Gmail account with an App password works for
   small teams. For larger use, a mail service such as Amazon SES, SendGrid, Mailgun or your
   company's SMTP relay is better.
4. Optional: a **Google Cloud project** if you want the "Continue with Google" button.

Open these ports on the server firewall or cloud security group: **22** (SSH, ideally only from your
IP), **80** and **443** (web). Nothing else.

---

## A. Cloud server with Docker (recommended)

### A1. Create the server
1. In your cloud console, create an Ubuntu 24.04 server. Add your SSH key while creating it.
2. Note its public IP address.

### A2. Point your domain at it
In your DNS provider, create an **A record**: `files` → `<server IP>`. Wait until
`ping files.yourcompany.com` shows the server IP (usually a few minutes).

### A3. Install Docker
```bash
ssh ubuntu@files.yourcompany.com          # or root@..., depending on your cloud
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER && newgrp docker
docker --version
```

### A4. Download SealDrop
```bash
git clone https://github.com/prudhvi57/sealdrop.git
cd sealdrop/deploy
cp .env.example .env
nano .env
```

### A5. Fill in `.env`
At minimum set:
```
SEALDROP_DOMAIN=files.yourcompany.com
SEALDROP_SMTP_HOST=smtp.gmail.com
SEALDROP_SMTP_PORT=587
SEALDROP_SMTP_USER=you@gmail.com
SEALDROP_SMTP_PASSWORD=<Gmail App password, see section D>
SEALDROP_MAIL_FROM=SealDrop <you@gmail.com>
```
Other mail services use the same five lines. Common values: Google Workspace `smtp.gmail.com` 587,
Microsoft 365 `smtp.office365.com` 587, Zoho Mail `smtp.zoho.com` 587 (`smtp.zoho.in` for India
accounts), Amazon SES `email-smtp.<region>.amazonaws.com` 587. If your provider only offers port
465, also set `SEALDROP_SMTP_SSL=true`.

To limit sign up to your company, set `SEALDROP_SIGNUP_DOMAINS=yourcompany.com`.
Recipients from any domain can still receive files; only account creation is limited.

### A6. Start it
```bash
docker compose up -d --build
docker compose logs -f caddy      # wait for "certificate obtained successfully", then Ctrl+C
```
Caddy gets a free HTTPS certificate from Let's Encrypt and renews it automatically.

### A7. Create the first account
Open `https://files.yourcompany.com`, click **Create account**, and verify your email with the
6 digit code. **The first account becomes the administrator.**

To create an admin from the command line instead:
```bash
docker compose exec sealdrop flask --app sealdrop create-admin --email you@yourcompany.com
```

### A8. Turn on daily cleanup
Files of expired shares should be deleted every day:
```bash
crontab -e
# add this line:
15 2 * * * cd ~/sealdrop/deploy && docker compose exec -T sealdrop flask --app sealdrop purge
```

### A9. Check it
```bash
docker compose ps                 # both containers "Up"
curl -sI http://files.yourcompany.com | head -1    # 308 redirect to https
```
Then send yourself a test file to an outside address and open it from your phone.

You are done. Continue with section E, then F (backups: set up the daily backup script now).

---

## B. Linux server without Docker

> **Use Ubuntu 24.04 LTS for this path, not 26.04.** Ubuntu 26.04 ships libgcrypt 1.12.0, which
> cannot use some Curve25519 (Ed25519) secret keys, so decrypting in the portal fails with "Bad
> passphrase" for those keys even when the passphrase is right ([GnuPG T8094](https://dev.gnupg.org/T8094)).
> The Docker image (path A) uses Debian's libgcrypt and is not affected.

```bash
sudo apt update
sudo apt install -y python3-venv python3-pip gnupg nginx certbot python3-certbot-nginx git
sudo useradd --system --home /var/lib/sealdrop --create-home sealdrop
sudo git clone https://github.com/prudhvi57/sealdrop.git /opt/sealdrop/src
sudo python3 -m venv /opt/sealdrop/venv
sudo /opt/sealdrop/venv/bin/pip install /opt/sealdrop/src
```

Create `/etc/sealdrop/sealdrop.env` (readable only by root and the sealdrop user):
```bash
sudo mkdir -p /etc/sealdrop
sudo cp /opt/sealdrop/src/deploy/.env.example /etc/sealdrop/sealdrop.env
sudo nano /etc/sealdrop/sealdrop.env
```
Add these lines to it as well:
```
SEALDROP_BASE_URL=https://files.yourcompany.com
SEALDROP_DATA_DIR=/var/lib/sealdrop
```
```bash
sudo chown root:sealdrop /etc/sealdrop/sealdrop.env && sudo chmod 640 /etc/sealdrop/sealdrop.env
```

Install the service, the daily cleanup timer and the web server config:
```bash
sudo cp /opt/sealdrop/src/deploy/sealdrop.service /opt/sealdrop/src/deploy/sealdrop-purge.* /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sealdrop sealdrop-purge.timer
sudo cp /opt/sealdrop/src/deploy/nginx.conf /etc/nginx/sites-available/sealdrop
sudo sed -i 's/files.example.com/files.yourcompany.com/' /etc/nginx/sites-available/sealdrop
sudo ln -s /etc/nginx/sites-available/sealdrop /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
sudo certbot --nginx -d files.yourcompany.com
```
Open `https://files.yourcompany.com` and create the first (admin) account.

---

## C. Try it on your laptop (5 minutes)

You need Python 3.10+ and GnuPG (`brew install gnupg` on Mac, `sudo apt install gnupg` on Linux,
Gpg4win on Windows).
```bash
git clone https://github.com/prudhvi57/sealdrop.git && cd sealdrop
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
SEALDROP_SECURE_COOKIES=false flask --app sealdrop run --port 8000
```
Open http://localhost:8000. Without SMTP settings, emails (codes and links) are printed in the
terminal, so you can copy them from there.

---

## D. Email and Google setup

### Gmail as the sender (small teams)
1. Turn on 2 Step Verification on the Gmail account.
2. Go to Google Account → Security → **App passwords**, create one named "SealDrop".
3. Use the 16 character password as `SEALDROP_SMTP_PASSWORD`. Never use your normal Gmail password.
Gmail limits how many messages you can send a day. For regular business use, switch to a mail
service such as Amazon SES or SendGrid and put its SMTP host, port, user and password in `.env`.

### "Continue with Google" (optional)
1. In Google Cloud Console → APIs & Services → **OAuth consent screen**, set it up (External or Internal).
2. Credentials → **Create credentials → OAuth client ID** → Web application.
3. Authorized redirect URI: `https://files.yourcompany.com/login/google/callback`
4. Put the client ID and secret into `SEALDROP_GOOGLE_CLIENT_ID` and `SEALDROP_GOOGLE_CLIENT_SECRET`,
   then restart (`docker compose up -d`).
People can still sign up with any email and a password; Google is an extra option.

---

## E. First steps in the portal

1. **PGP keys → Create a key pair.** Choose Ed25519 (modern) or RSA 4096 (for older partner systems).
   Pick a strong passphrase. Nobody can recover it.
2. **Share your public key** with partners (the "Public key" link) and **import theirs** under
   "Add a partner's public key". Confirm fingerprints by phone or another channel.
3. **Send files**: enter partner emails, attach files, choose expiry and download limit. Tick
   "Encrypt the files to each recipient's PGP public key" for PGP protected delivery.
4. **Request files**: send a partner an upload link. Tick the PGP option to have their uploads
   encrypted to your key as they arrive.
5. **PGP tools**: encrypt or decrypt any file in the browser without installing GnuPG.
6. **Admin**: users, audit log, outgoing email status, and "Delete files of expired shares now".

---

## F. Backups (important)

Everything lives in the data folder (`/data` in Docker, `/var/lib/sealdrop` without Docker):

| File | What it is | If you lose it |
|---|---|---|
| `master.key` | Encrypts every stored file and every private PGP key | **All files and private keys are unreadable.** |
| `secret.key` | Signs login sessions | Everyone is signed out. Nothing else is lost. |
| `sealdrop.db` | Users, shares, keys, audit log | Accounts and history are gone. |
| `files/` | Encrypted file contents | Shared files are gone. |

Back up the whole folder daily. Keep a copy of `master.key` **separately** (for example in your
password manager or cloud secret manager), never next to the file backups.

### Docker: daily backup script
`deploy/backup.sh` stops the app for a few seconds (so the database is copied cleanly), writes
`deploy/backups/sealdrop-YYYY-MM-DD.tgz` and keeps the last 14. Run it once by hand, then schedule it:
```bash
~/sealdrop/deploy/backup.sh
crontab -e
# add this line (runs at 02:30 server time):
30 2 * * * ~/sealdrop/deploy/backup.sh >> ~/sealdrop/deploy/backups/backup.log 2>&1
```
The backups are still on the same server. Copy them somewhere else as well, for example to your
cloud's object storage (`aws s3 sync`, `az storage blob upload-batch`, `gsutil rsync`) or take
scheduled disk snapshots in your cloud console.

Save `master.key` once, right after install, into your password manager:
```bash
docker compose exec sealdrop cat /data/master.key
```

### Docker: restore from a backup
Test this once during setup so you know it works.
```bash
cd ~/sealdrop/deploy
docker compose down
docker volume rm deploy_sealdrop-data
docker volume create deploy_sealdrop-data
docker run --rm -v deploy_sealdrop-data:/data -v $PWD/backups:/backup alpine \
  sh -c "tar xzf /backup/sealdrop-2026-12-03.tgz -C /data && chown -R 10001:10001 /data"
docker compose up -d
```
Sign in and download one old file to confirm the restore. If your folder is not called `deploy`,
the volume name starts with that folder name instead (see `docker volume ls`).

For stronger setups, store the master key only in a secret manager and pass it in as
`SEALDROP_MASTER_KEY` (generate one with `flask --app sealdrop new-master-key`).

---

## G. Upgrading
Take a backup first, then pull and rebuild:
```bash
~/sealdrop/deploy/backup.sh
cd ~/sealdrop && git pull && cd deploy && docker compose up -d --build
docker image prune -f      # removes the old image layers
```
Keep the server itself patched too: `sudo apt update && sudo apt upgrade -y`, and reboot when it
asks for one (`docker compose` restarts SealDrop on its own after a reboot).
Without Docker: `sudo /opt/sealdrop/venv/bin/pip install --upgrade /opt/sealdrop/src` after
`git pull`, then `sudo systemctl restart sealdrop`.

---

## H. Security checklist

- [ ] HTTPS works and `http://` redirects to `https://`.
- [ ] Only ports 22, 80 and 443 are open; SSH allows keys only.
- [ ] `SEALDROP_SIGNUP_DOMAINS` set, or sign up turned off after creating accounts (`SEALDROP_ALLOW_SIGNUP=false`).
- [ ] Mail sending works (Admin → Outgoing email shows "sent").
- [ ] Daily purge is scheduled.
- [ ] `master.key` is backed up separately from the data.
- [ ] Daily backup runs, backups are copied off the server, and one restore was tested.
- [ ] Server gets security updates (`sudo apt install unattended-upgrades`).

---

## I. Troubleshooting

| Problem | Fix |
|---|---|
| No verification email | Admin → Outgoing email shows the error. Check SMTP settings and the App password. Look in spam. |
| HTTPS certificate not issued | DNS must point at the server and ports 80/443 must be open. Check `docker compose logs caddy`. |
| "Form expired" message | Refresh the page and submit again. Make sure you open the site with the same address as `SEALDROP_BASE_URL`. |
| Sign in works on http but not on your laptop test | Set `SEALDROP_SECURE_COOKIES=false` for plain http testing only. |
| Large uploads fail | Raise `SEALDROP_MAX_UPLOAD_MB` and the `max_size` in `deploy/Caddyfile` (or `client_max_body_size` in nginx). |
| PGP decrypt says wrong passphrase | The file may be encrypted to a different key. Check the fingerprint your partner used. On a non-Docker Ubuntu 26.04 server, see the note at the top of section B. |
