CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY,
    email           TEXT NOT NULL UNIQUE,
    name            TEXT NOT NULL DEFAULT '',
    password_hash   TEXT,
    google_sub      TEXT UNIQUE,
    verified        INTEGER NOT NULL DEFAULT 0,
    is_admin        INTEGER NOT NULL DEFAULT 0,
    disabled        INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL
);

-- One time codes for email verification, password reset and recipient access.
CREATE TABLE IF NOT EXISTS codes (
    id          INTEGER PRIMARY KEY,
    email       TEXT NOT NULL,
    purpose     TEXT NOT NULL,
    code_hash   TEXT NOT NULL,
    ref         TEXT,
    attempts    INTEGER NOT NULL DEFAULT 0,
    expires_at  TEXT NOT NULL
);

-- A share is either a 'send' (files to recipients) or a 'request' (recipients upload to you).
CREATE TABLE IF NOT EXISTS shares (
    id              INTEGER PRIMARY KEY,
    kind            TEXT NOT NULL DEFAULT 'send',
    sender_id       INTEGER NOT NULL REFERENCES users (id),
    subject         TEXT NOT NULL DEFAULT '',
    message         TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL,
    expires_at      TEXT NOT NULL,
    max_downloads   INTEGER,
    require_code    INTEGER NOT NULL DEFAULT 1,
    allow_reply     INTEGER NOT NULL DEFAULT 0,
    notify_download INTEGER NOT NULL DEFAULT 1,
    pgp_encrypted   INTEGER NOT NULL DEFAULT 0,
    request_key_id  INTEGER,
    revoked         INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS recipients (
    id          INTEGER PRIMARY KEY,
    share_id    INTEGER NOT NULL REFERENCES shares (id) ON DELETE CASCADE,
    email       TEXT NOT NULL,
    token_hash  TEXT NOT NULL UNIQUE,
    downloads   INTEGER NOT NULL DEFAULT 0,
    first_seen  TEXT,
    last_seen   TEXT
);

CREATE TABLE IF NOT EXISTS files (
    id              INTEGER PRIMARY KEY,
    share_id        INTEGER NOT NULL REFERENCES shares (id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    size            INTEGER NOT NULL,
    sha256          TEXT NOT NULL,
    stored_name     TEXT NOT NULL,
    wrapped_key     TEXT NOT NULL,
    nonce           TEXT NOT NULL,
    pgp_encrypted   INTEGER NOT NULL DEFAULT 0,
    uploaded_by     TEXT NOT NULL,
    uploaded_at     TEXT NOT NULL
);

-- 'own' keys have a private part (encrypted at rest); 'contact' keys are partners' public keys.
CREATE TABLE IF NOT EXISTS pgp_keys (
    id              INTEGER PRIMARY KEY,
    user_id         INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind            TEXT NOT NULL,
    label           TEXT NOT NULL DEFAULT '',
    email           TEXT,
    fingerprint     TEXT NOT NULL,
    algorithm       TEXT,
    expires         TEXT,
    public_armored  TEXT NOT NULL,
    private_blob    TEXT,
    created_at      TEXT NOT NULL,
    UNIQUE (user_id, kind, fingerprint)
);

CREATE TABLE IF NOT EXISTS audit (
    id          INTEGER PRIMARY KEY,
    ts          TEXT NOT NULL,
    actor       TEXT NOT NULL,
    action      TEXT NOT NULL,
    share_id    INTEGER,
    detail      TEXT NOT NULL DEFAULT '',
    ip          TEXT
);

CREATE TABLE IF NOT EXISTS outbox (
    id          INTEGER PRIMARY KEY,
    ts          TEXT NOT NULL,
    to_addr     TEXT NOT NULL,
    subject     TEXT NOT NULL,
    body        TEXT NOT NULL,
    sent        INTEGER NOT NULL DEFAULT 0,
    error       TEXT
);

CREATE INDEX IF NOT EXISTS ix_recipients_email ON recipients (email);
CREATE INDEX IF NOT EXISTS ix_files_share ON files (share_id);
CREATE INDEX IF NOT EXISTS ix_audit_share ON audit (share_id);
CREATE INDEX IF NOT EXISTS ix_shares_sender ON shares (sender_id, created_at);
