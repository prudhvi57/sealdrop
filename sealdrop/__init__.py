"""SealDrop: self hosted secure file exchange with built in PGP."""

from __future__ import annotations

import os
import secrets

from flask import Flask, render_template

__version__ = "0.1.0"


def _env_bool(name: str, default: bool = False) -> bool:
    v = os.environ.get(name)
    return default if v is None else v.strip().lower() in ("1", "true", "yes", "on")


def create_app(overrides: dict | None = None) -> Flask:
    app = Flask(__name__)
    data_dir = os.environ.get("SEALDROP_DATA_DIR", os.path.abspath("sealdrop-data"))
    app.config.update(
        APP_NAME=os.environ.get("SEALDROP_APP_NAME", "SealDrop"),
        DATA_DIR=data_dir,
        BASE_URL=os.environ.get("SEALDROP_BASE_URL", "http://localhost:8000").rstrip("/"),
        SECRET_KEY=os.environ.get("SEALDROP_SECRET_KEY"),
        MASTER_KEY=os.environ.get("SEALDROP_MASTER_KEY"),
        MAX_UPLOAD_MB=int(os.environ.get("SEALDROP_MAX_UPLOAD_MB", "2048")),
        DEFAULT_EXPIRY_DAYS=int(os.environ.get("SEALDROP_DEFAULT_EXPIRY_DAYS", "7")),
        MAX_EXPIRY_DAYS=int(os.environ.get("SEALDROP_MAX_EXPIRY_DAYS", "30")),
        ALLOW_SIGNUP=_env_bool("SEALDROP_ALLOW_SIGNUP", True),
        SIGNUP_DOMAINS=[d.strip().lower() for d in os.environ.get("SEALDROP_SIGNUP_DOMAINS", "").split(",") if d.strip()],
        SMTP_HOST=os.environ.get("SEALDROP_SMTP_HOST", ""),
        SMTP_PORT=int(os.environ.get("SEALDROP_SMTP_PORT", "587")),
        SMTP_USER=os.environ.get("SEALDROP_SMTP_USER", ""),
        SMTP_PASSWORD=os.environ.get("SEALDROP_SMTP_PASSWORD", ""),
        SMTP_SSL=_env_bool("SEALDROP_SMTP_SSL", False),
        MAIL_FROM=os.environ.get("SEALDROP_MAIL_FROM", "SealDrop <no-reply@localhost>"),
        GOOGLE_CLIENT_ID=os.environ.get("SEALDROP_GOOGLE_CLIENT_ID", ""),
        GOOGLE_CLIENT_SECRET=os.environ.get("SEALDROP_GOOGLE_CLIENT_SECRET", ""),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=_env_bool("SEALDROP_SECURE_COOKIES", True),
        PERMANENT_SESSION_LIFETIME=60 * 60 * 8,
    )
    if overrides:
        app.config.update(overrides)
    cfg = app.config
    os.makedirs(cfg["DATA_DIR"], exist_ok=True)
    cfg["DB_PATH"] = cfg.get("DB_PATH") or os.path.join(cfg["DATA_DIR"], "sealdrop.db")
    cfg["MAX_CONTENT_LENGTH"] = cfg["MAX_UPLOAD_MB"] * 1024 * 1024 + 1024 * 1024

    if not cfg["SECRET_KEY"]:
        path = os.path.join(cfg["DATA_DIR"], "secret.key")
        if not os.path.exists(path):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(secrets.token_urlsafe(48))
        with open(path) as fh:
            cfg["SECRET_KEY"] = fh.read().strip()

    from . import core
    from .storage import Vault, load_or_create_master_key

    core.init_db(cfg["DB_PATH"])
    app.extensions["vault"] = Vault(os.path.join(cfg["DATA_DIR"], "files"),
                                    load_or_create_master_key(cfg["DATA_DIR"], cfg["MASTER_KEY"]))
    app.teardown_appcontext(core.close_db)

    from .auth import bp as auth_bp, init_oauth
    from .views import bp as views_bp
    from .admin import bp as admin_bp

    init_oauth(app)
    app.register_blueprint(auth_bp)
    app.register_blueprint(views_bp)
    app.register_blueprint(admin_bp)

    @app.before_request
    def _csrf():
        core.check_csrf()

    @app.after_request
    def _headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("Content-Security-Policy",
                                "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                                "form-action 'self' https://accounts.google.com; frame-ancestors 'none'")
        if cfg["SESSION_COOKIE_SECURE"]:
            resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        return resp

    @app.context_processor
    def _ctx():
        return {"csrf_token": core.csrf_token, "me": core.current_user(), "app_name": cfg["APP_NAME"],
                "human_size": core.human_size, "google_enabled": bool(cfg["GOOGLE_CLIENT_ID"])}

    for code, title in ((400, "Bad request"), (403, "Not allowed"), (404, "Not found"),
                        (413, "File too large"), (429, "Too many attempts")):
        def handler(e, code=code, title=title):
            msg = getattr(e, "description", "") if code in (400, 403) else ""
            return render_template("error.html", code=code, title=title, message=msg), code
        app.register_error_handler(code, handler)

    from .cli import register
    register(app)
    return app
