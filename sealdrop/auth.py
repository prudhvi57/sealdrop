"""Sign up, email verification, login, Google sign-in, password reset."""

from __future__ import annotations

from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .core import (audit, check_code, current_user, issue_code, normalize_email, now_iso, one, rate_limit,
                   run, send_mail, valid_email)

bp = Blueprint("auth", __name__)
oauth = None


def init_oauth(app) -> None:
    global oauth
    if not app.config.get("GOOGLE_CLIENT_ID"):
        return
    from authlib.integrations.flask_client import OAuth

    oauth = OAuth(app)
    oauth.register(
        "google",
        client_id=app.config["GOOGLE_CLIENT_ID"],
        client_secret=app.config["GOOGLE_CLIENT_SECRET"],
        server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
        client_kwargs={"scope": "openid email profile"},
    )


def _signup_allowed(email: str) -> bool:
    cfg = current_app.config
    if not cfg["ALLOW_SIGNUP"]:
        return False
    domains = cfg["SIGNUP_DOMAINS"]
    return not domains or email.split("@")[-1] in domains


def _first_user() -> bool:
    return one("SELECT COUNT(*) AS n FROM users")["n"] == 0


def _login(user) -> None:
    session.clear()
    session.permanent = True
    session["uid"] = user["id"]


def _safe_next(target: str | None) -> str:
    if target and target.startswith("/") and not target.startswith("//"):
        return target
    return url_for("views.dashboard")


@bp.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        rate_limit("signup", 10)
        email = normalize_email(request.form.get("email"))
        name = (request.form.get("name") or "").strip()[:100]
        password = request.form.get("password") or ""
        if not valid_email(email):
            flash("Enter a valid email address.", "error")
        elif not _signup_allowed(email):
            flash("Sign up is not open for this email address. Ask your administrator.", "error")
        elif len(password) < 10:
            flash("Use a password with at least 10 characters.", "error")
        else:
            existing = one("SELECT * FROM users WHERE email = ?", email)
            if existing and existing["verified"]:
                flash("That email already has an account. Sign in instead.", "error")
                return redirect(url_for("auth.login"))
            first = _first_user()
            if existing:
                run("UPDATE users SET name = ?, password_hash = ? WHERE id = ?", name,
                    generate_password_hash(password), existing["id"])
            else:
                run("INSERT INTO users (email, name, password_hash, is_admin, created_at) VALUES (?,?,?,?,?)",
                    email, name, generate_password_hash(password), 1 if first else 0, now_iso())
            code = issue_code(email, "verify")
            send_mail(email, f"Your {current_app.config['APP_NAME']} verification code",
                      f"Your verification code is {code}. It expires in 15 minutes.")
            session["pending_email"] = email
            return redirect(url_for("auth.verify"))
    return render_template("auth/signup.html")


@bp.route("/verify", methods=["GET", "POST"])
def verify():
    email = session.get("pending_email")
    if not email:
        return redirect(url_for("auth.signup"))
    if request.method == "POST":
        rate_limit("verify", 20)
        if check_code(email, "verify", request.form.get("code", "")):
            run("UPDATE users SET verified = 1 WHERE email = ?", email)
            user = one("SELECT * FROM users WHERE email = ?", email)
            _login(user)
            audit("account.created", actor=email)
            flash("Your account is ready.", "ok")
            return redirect(url_for("views.dashboard"))
        flash("That code is not right or has expired.", "error")
    return render_template("auth/verify.html", email=email)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("views.dashboard"))
    if request.method == "POST":
        rate_limit("login", 10)
        email = normalize_email(request.form.get("email"))
        user = one("SELECT * FROM users WHERE email = ?", email)
        if user and user["password_hash"] and not user["disabled"] and \
                check_password_hash(user["password_hash"], request.form.get("password") or ""):
            if not user["verified"]:
                session["pending_email"] = email
                code = issue_code(email, "verify")
                send_mail(email, "Your verification code", f"Your verification code is {code}.")
                return redirect(url_for("auth.verify"))
            nxt = request.args.get("next")
            _login(user)
            audit("login")
            return redirect(_safe_next(nxt))
        flash("Email or password is not right.", "error")
    return render_template("auth/login.html")


@bp.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("auth.login"))


@bp.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        rate_limit("forgot", 5)
        email = normalize_email(request.form.get("email"))
        if one("SELECT id FROM users WHERE email = ? AND disabled = 0", email):
            code = issue_code(email, "reset")
            send_mail(email, "Password reset code", f"Your password reset code is {code}. It expires in 15 minutes.")
        session["reset_email"] = email
        flash("If that email has an account, a reset code is on its way.", "ok")
        return redirect(url_for("auth.reset"))
    return render_template("auth/forgot.html")


@bp.route("/reset", methods=["GET", "POST"])
def reset():
    email = session.get("reset_email")
    if not email:
        return redirect(url_for("auth.forgot"))
    if request.method == "POST":
        rate_limit("reset", 10)
        pw = request.form.get("password") or ""
        if len(pw) < 10:
            flash("Use a password with at least 10 characters.", "error")
        elif check_code(email, "reset", request.form.get("code", "")):
            run("UPDATE users SET password_hash = ?, verified = 1 WHERE email = ?", generate_password_hash(pw), email)
            audit("password.reset", actor=email)
            session.pop("reset_email", None)
            flash("Password changed. Sign in with your new password.", "ok")
            return redirect(url_for("auth.login"))
        else:
            flash("That code is not right or has expired.", "error")
    return render_template("auth/reset.html", email=email)


@bp.route("/login/google")
def google_login():
    if oauth is None:
        flash("Google sign-in is not configured on this server.", "error")
        return redirect(url_for("auth.login"))
    return oauth.google.authorize_redirect(current_app.config["BASE_URL"] + url_for("auth.google_callback"))


@bp.route("/login/google/callback")
def google_callback():  # pragma: no cover - needs Google
    if oauth is None:
        return redirect(url_for("auth.login"))
    token = oauth.google.authorize_access_token()
    info = token.get("userinfo") or {}
    email = normalize_email(info.get("email"))
    if not email or not info.get("email_verified"):
        flash("Google did not confirm that email address.", "error")
        return redirect(url_for("auth.login"))
    user = one("SELECT * FROM users WHERE google_sub = ? OR email = ?", info["sub"], email)
    if user is None:
        if not _signup_allowed(email):
            flash("Sign up is not open for this email address.", "error")
            return redirect(url_for("auth.login"))
        first = _first_user()
        run("INSERT INTO users (email, name, google_sub, verified, is_admin, created_at) VALUES (?,?,?,?,?,?)",
            email, info.get("name", ""), info["sub"], 1, 1 if first else 0, now_iso())
        audit("account.created", "google", actor=email)
    else:
        run("UPDATE users SET google_sub = ?, verified = 1 WHERE id = ?", info["sub"], user["id"])
    user = one("SELECT * FROM users WHERE email = ?", email)
    if user["disabled"]:
        flash("This account is disabled.", "error")
        return redirect(url_for("auth.login"))
    _login(user)
    audit("login", "google")
    return redirect(url_for("views.dashboard"))
