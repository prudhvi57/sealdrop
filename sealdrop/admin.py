"""Administration: users, audit log, storage, outbox, retention."""

from __future__ import annotations

from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for

from .core import admin_required, audit, current_user, many, now_iso, one, run

bp = Blueprint("admin", __name__, url_prefix="/admin")


def purge_expired(grace_days: int = 0) -> dict:
    """Delete files of shares that expired (or were revoked) more than grace_days ago."""
    from datetime import timedelta
    from .core import iso, utcnow

    cutoff = iso(utcnow() - timedelta(days=grace_days))
    vault = current_app.extensions["vault"]
    shares = many("SELECT id FROM shares WHERE expires_at < ? OR revoked = 1", cutoff)
    nfiles = 0
    for s in shares:
        for f in many("SELECT stored_name FROM files WHERE share_id = ?", s["id"]):
            vault.delete(f["stored_name"])
            nfiles += 1
        run("DELETE FROM files WHERE share_id = ?", s["id"])
    run("DELETE FROM codes WHERE expires_at < ?", now_iso())
    return {"shares": len(shares), "files": nfiles}


@bp.route("/")
@admin_required
def home():
    stats = {
        "users": one("SELECT COUNT(*) n FROM users")["n"],
        "shares": one("SELECT COUNT(*) n FROM shares")["n"],
        "active": one("SELECT COUNT(*) n FROM shares WHERE revoked = 0 AND expires_at > ?", now_iso())["n"],
        "files": one("SELECT COUNT(*) n FROM files")["n"],
        "bytes": one("SELECT COALESCE(SUM(size), 0) n FROM files")["n"],
        "mail_errors": one("SELECT COUNT(*) n FROM outbox WHERE error IS NOT NULL")["n"],
    }
    users = many("SELECT u.*, (SELECT COUNT(*) FROM shares s WHERE s.sender_id = u.id) AS nshares"
                 " FROM users u ORDER BY u.created_at DESC LIMIT 500")
    return render_template("admin/home.html", stats=stats, users=users)


@bp.route("/users/<int:uid>", methods=["POST"])
@admin_required
def user_update(uid):
    me = current_user()
    action = request.form.get("action")
    if uid == me["id"] and action in ("disable", "demote"):
        flash("You cannot disable or demote yourself.", "error")
        return redirect(url_for("admin.home"))
    sql = {"disable": "UPDATE users SET disabled = 1 WHERE id = ?",
           "enable": "UPDATE users SET disabled = 0 WHERE id = ?",
           "promote": "UPDATE users SET is_admin = 1 WHERE id = ?",
           "demote": "UPDATE users SET is_admin = 0 WHERE id = ?"}.get(action)
    if sql:
        run(sql, uid)
        target = one("SELECT email FROM users WHERE id = ?", uid)
        audit(f"admin.user.{action}", target["email"] if target else str(uid))
        flash("Updated.", "ok")
    return redirect(url_for("admin.home"))


@bp.route("/audit")
@admin_required
def audit_log():
    q = request.args.get("q", "").strip()
    if q:
        rows = many("SELECT * FROM audit WHERE actor LIKE ? OR action LIKE ? OR detail LIKE ?"
                    " ORDER BY id DESC LIMIT 1000", f"%{q}%", f"%{q}%", f"%{q}%")
    else:
        rows = many("SELECT * FROM audit ORDER BY id DESC LIMIT 1000")
    return render_template("admin/audit.html", rows=rows, q=q)


@bp.route("/outbox")
@admin_required
def outbox():
    rows = many("SELECT id, ts, to_addr, subject, sent, error FROM outbox ORDER BY id DESC LIMIT 300")
    return render_template("admin/outbox.html", rows=rows)


@bp.route("/purge", methods=["POST"])
@admin_required
def purge():
    res = purge_expired(int(request.form.get("grace_days", 0)))
    audit("admin.purge", f"{res['shares']} shares, {res['files']} files")
    flash(f"Removed {res['files']} files from {res['shares']} expired or revoked shares.", "ok")
    return redirect(url_for("admin.home"))
