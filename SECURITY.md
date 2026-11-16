# Security policy

Please report security problems privately through GitHub's "Report a vulnerability" button on this
repository (Security tab), not in public issues. Include steps to reproduce and the version or commit.

## Design summary

- Files: AES-256-GCM, a fresh 256-bit key per file, 1 MiB chunks with per chunk nonces and the chunk
  index plus a final flag as associated data. File keys are wrapped with the master key.
- PGP: GnuPG through python-gnupg. Each operation uses a temporary GnuPG home that is deleted
  afterwards. Private keys are stored passphrase protected and additionally encrypted with the master key.
- Links: 256-bit random tokens; only SHA-256 hashes are stored. Optional one time email codes
  (6 digits, 15 minutes, 5 attempts).
- Web: CSRF tokens on every POST, HttpOnly + Secure + SameSite cookies, CSP, X-Frame-Options DENY,
  HSTS, no-referrer, basic rate limiting on login, sign up, codes and links.

## Known limits

- The rate limiter is in memory, per process. Put the portal behind a proxy or WAF with its own
  limits for internet exposure at scale.
- Anyone with the server's master key and database can read stored files. Protect the server and keep
  the master key in a secret manager.
