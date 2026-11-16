"""Database, mail, audit and security helpers shared by all views."""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import secrets
import smtplib
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from functools import wraps
from importlib import resources
from typing import Optional

from flask import abort, current_app, g, redirect, request, session, url_for

log = logging.getLogger("sealdrop")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


# ------------------------------------------------------------------ time
def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_iso() -> str:
    return iso(utcnow())


def in_days(days: float) -> str:
    return iso(utcnow() + timedelta(days=days))


# ------------------------------------------------------------------ database
def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(path: str) -> None:
    conn = connect(path)
    conn.execute("PRAGMA journal_mode = WAL")
    conn.executescript(resources.files("sealdrop").joinpath("schema.sql").read_text())
    conn.commit()
    conn.close()


def db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = connect(current_app.config["DB_PATH"])
    return g.db


def close_db(_exc=None) -> None:
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def one(sql: str, *args) -> Optional[sqlite3.Row]:
    return db().execute(sql, args).fetchone()


def many(sql: str, *args) -> list[sqlite3.Row]:
    return db().execute(sql, args).fetchall()


def run(sql: str, *args) -> int:
    cur = db().execute(sql, args)
    db().commit()
    return cur.lastrowid


# ------------------------------------------------------------------ tokens and codes
def new_token() -> str:
    return secrets.token_urlsafe(32)


def sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def issue_code(email: str, purpose: str, ref: str = "", minutes: int = 15) -> str:
    code = f"{secrets.randbelow(1_000_000):06d}"
    run("DELETE FROM codes WHERE email = ? AND purpose = ? AND ref = ?", email, purpose, ref)
    run("INSERT INTO codes (email, purpose, code_hash, ref, expires_at) VALUES (?,?,?,?,?)",
        email, purpose, sha(f"{purpose}:{ref}:{code}"), ref, iso(utcnow() + timedelta(minutes=minutes)))
    return code


def check_code(email: str, purpose: str, code: str, ref: str = "") -> bool:
    row = one("SELECT * FROM codes WHERE email = ? AND purpose = ? AND ref = ?", email, purpose, ref)
    if row is None or row["expires_at"] < now_iso() or row["attempts"] >= 5:
        return False
    ok = hmac.compare_digest(row["code_hash"], sha(f"{purpose}:{ref}:{code.strip()}"))
    if ok:
        run("DELETE FROM codes WHERE id = ?", row["id"])
    else:
        run("UPDATE codes SET attempts = attempts + 1 WHERE id = ?", row["id"])
    return ok


# ------------------------------------------------------------------ rate limiting
class RateLimiter:
    """Small in-memory sliding window limiter. Good enough for one process."""

    def __init__(self):
        self.hits: dict[str, list[float]] = {}
        self.lock = threading.Lock()

    def allow(self, key: str, limit: int, window: float) -> bool:
        now = time.monotonic()
        with self.lock:
            hits = [t for t in self.hits.get(key, []) if now - t < window]
            if len(hits) >= limit:
                self.hits[key] = hits
                return False
            hits.append(now)
            self.hits[key] = hits
            return True


limiter = RateLimiter()


def rate_limit(name: str, limit: int, window: float = 300) -> None:
    if current_app.config.get("TESTING_NO_LIMITS"):
        return
    if not limiter.allow(f"{name}:{request.remote_addr}", limit, window):
        abort(429)


# ------------------------------------------------------------------ CSRF
def csrf_token() -> str:
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(24)
    return session["_csrf"]


def check_csrf() -> None:
    if request.method in ("POST", "PUT", "DELETE"):
        sent = request.form.get("_csrf") or request.headers.get("X-CSRF-Token", "")
        if not sent or not hmac.compare_digest(sent, session.get("_csrf", "")):
            abort(400, "Form expired. Go back, refresh the page and try again.")


# ------------------------------------------------------------------ users
def current_user() -> Optional[sqlite3.Row]:
    if "user" not in g:
        uid = session.get("uid")
        g.user = one("SELECT * FROM users WHERE id = ? AND disabled = 0", uid) if uid else None
    return g.user


def login_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if current_user() is None:
            return redirect(url_for("auth.login", next=request.path))
        return view(*a, **kw)
    return wrapper


def admin_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        u = current_user()
        if u is None:
            return redirect(url_for("auth.login", next=request.path))
        if not u["is_admin"]:
            abort(403)
        return view(*a, **kw)
    return wrapper


def normalize_email(value: str) -> str:
    return (value or "").strip().lower()


def valid_email(value: str) -> bool:
    return bool(EMAIL_RE.match(value or ""))


# ------------------------------------------------------------------ audit
def audit(action: str, detail: str = "", share_id: Optional[int] = None, actor: Optional[str] = None) -> None:
    u = current_user()
    who = actor or (u["email"] if u else "anonymous")
    run("INSERT INTO audit (ts, actor, action, share_id, detail, ip) VALUES (?,?,?,?,?,?)",
        now_iso(), who, action, share_id, detail[:1000], request.remote_addr if request else None)


# ------------------------------------------------------------------ mail
def send_mail(to: str, subject: str, body: str) -> None:
    """Send via SMTP when configured. Every message is also kept in the outbox table.

    Without SMTP settings (development), messages are logged so you can copy codes and links.
    """
    cfg = current_app.config
    oid = run("INSERT INTO outbox (ts, to_addr, subject, body) VALUES (?,?,?,?)", now_iso(), to, subject, body)
    if not cfg.get("SMTP_HOST"):
        log.warning("SMTP not configured. Mail to %s: %s\n%s", to, subject, body)
        return
    msg = EmailMessage()
    msg["From"] = cfg["MAIL_FROM"]
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)
    try:
        if cfg.get("SMTP_SSL"):
            server = smtplib.SMTP_SSL(cfg["SMTP_HOST"], cfg["SMTP_PORT"], timeout=20)
        else:
            server = smtplib.SMTP(cfg["SMTP_HOST"], cfg["SMTP_PORT"], timeout=20)
            server.starttls()
        with server:
            if cfg.get("SMTP_USER"):
                server.login(cfg["SMTP_USER"], cfg["SMTP_PASSWORD"])
            server.send_message(msg)
        run("UPDATE outbox SET sent = 1 WHERE id = ?", oid)
    except Exception as exc:  # keep the app working if mail is down; admins see errors in the outbox
        log.error("mail to %s failed: %s", to, exc)
        run("UPDATE outbox SET error = ? WHERE id = ?", str(exc)[:500], oid)


def human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)
