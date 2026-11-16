"""Sharing, recipient access, file requests and PGP key management."""

from __future__ import annotations

import os
import re
import shutil
import tempfile
import zipfile
from typing import Optional

from flask import (Blueprint, Response, abort, after_this_request, current_app, flash, redirect,
                   render_template, request, send_file, session, stream_with_context, url_for)

from . import pgp
from .core import (audit, check_code, current_user, in_days, issue_code, login_required, many, normalize_email,
                   now_iso, one, rate_limit, run, send_mail, sha, valid_email, new_token, human_size)
from .storage import IntegrityError

bp = Blueprint("views", __name__)
SAFE_NAME = re.compile(r"[^A-Za-z0-9._ ()+-]")


def vault():
    return current_app.extensions["vault"]


def safe_filename(name: str) -> str:
    name = os.path.basename((name or "").replace("\\", "/")).strip() or "file"
    name = SAFE_NAME.sub("_", name)
    return name[:200]


def _emails(raw: str) -> list[str]:
    out = []
    for part in re.split(r"[,;\s]+", raw or ""):
        e = normalize_email(part)
        if e and e not in out:
            out.append(e)
    return out


def _share_open(share) -> bool:
    return not share["revoked"] and share["expires_at"] > now_iso()


def _tmpdir() -> str:
    d = tempfile.mkdtemp(prefix="sd-", dir=os.path.join(current_app.config["DATA_DIR"]))
    return d


# ====================================================================== dashboard
@bp.route("/")
def index():
    if current_user():
        return redirect(url_for("views.dashboard"))
    return render_template("index.html")


@bp.route("/dashboard")
@login_required
def dashboard():
    me = current_user()
    sent = many(
        "SELECT s.*, (SELECT COUNT(*) FROM files f WHERE f.share_id = s.id) AS nfiles,"
        " (SELECT group_concat(email, ', ') FROM recipients r WHERE r.share_id = s.id) AS who,"
        " (SELECT COALESCE(SUM(downloads), 0) FROM recipients r WHERE r.share_id = s.id) AS downloads"
        " FROM shares s WHERE s.sender_id = ? ORDER BY s.created_at DESC LIMIT 200", me["id"])
    received = many(
        "SELECT r.id AS rid, s.*, u.email AS sender_email, u.name AS sender_name,"
        " (SELECT COUNT(*) FROM files f WHERE f.share_id = s.id) AS nfiles"
        " FROM recipients r JOIN shares s ON s.id = r.share_id JOIN users u ON u.id = s.sender_id"
        " WHERE r.email = ? AND s.revoked = 0 AND s.expires_at > ? ORDER BY s.created_at DESC LIMIT 200",
        me["email"], now_iso())
    return render_template("dashboard.html", sent=sent, received=received, now=now_iso())


# ====================================================================== create a share
def _store_upload(fs, share_id: int, uploaded_by: str, pgp_keys: Optional[list[str]] = None,
                  sign: Optional[tuple[str, str]] = None) -> dict:
    """Store one uploaded file (optionally PGP encrypting it first). Returns the file row values."""
    name = safe_filename(fs.filename)
    limit = current_app.config["MAX_UPLOAD_MB"] * 1024 * 1024
    if pgp_keys:
        tmp = _tmpdir()
        try:
            plain = os.path.join(tmp, "in")
            fs.save(plain)
            if os.path.getsize(plain) > limit:
                raise ValueError("file is larger than the upload limit")
            enc = os.path.join(tmp, "out.pgp")
            pgp.encrypt_file(plain, enc, pgp_keys, sign_private=sign[0] if sign else None,
                             sign_passphrase=sign[1] if sign else None)
            with open(enc, "rb") as fh:
                meta = vault().store(fh)
            name += ".pgp"
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    else:
        meta = vault().store(fs.stream, max_bytes=limit)
    fid = run("INSERT INTO files (share_id, name, size, sha256, stored_name, wrapped_key, nonce, pgp_encrypted,"
              " uploaded_by, uploaded_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
              share_id, name, meta["size"], meta["sha256"], meta["stored_name"], meta["wrapped_key"],
              meta["nonce"], 1 if pgp_keys else 0, uploaded_by, now_iso())
    return {"id": fid, "name": name, **meta}


def _own_keys(user_id: int):
    return many("SELECT * FROM pgp_keys WHERE user_id = ? AND kind = 'own' ORDER BY created_at DESC", user_id)


def _contact_key(user_id: int, email: str):
    return one("SELECT * FROM pgp_keys WHERE user_id = ? AND kind = 'contact' AND email = ?"
               " ORDER BY created_at DESC", user_id, email)


@bp.route("/send", methods=["GET", "POST"])
@login_required
def send():
    me = current_user()
    cfg = current_app.config
    kind = request.values.get("kind", "send")
    if kind not in ("send", "request"):
        abort(400)
    if request.method == "POST":
        recipients = _emails(request.form.get("recipients", ""))
        files = [f for f in request.files.getlist("files") if f and f.filename]
        days = max(1, min(int(request.form.get("expires_days") or cfg["DEFAULT_EXPIRY_DAYS"]), cfg["MAX_EXPIRY_DAYS"]))
        max_dl = request.form.get("max_downloads") or None
        max_dl = max(1, int(max_dl)) if max_dl else None
        use_pgp = request.form.get("pgp") == "on"
        errors = []
        if not recipients:
            errors.append("Add at least one recipient email.")
        bad = [e for e in recipients if not valid_email(e)]
        if bad:
            errors.append("These addresses look wrong: " + ", ".join(bad))
        if len(recipients) > 50:
            errors.append("Up to 50 recipients per share.")
        if kind == "send" and not files:
            errors.append("Choose at least one file.")

        pgp_keys, sign = None, None
        own = None
        if use_pgp:
            own_id = request.form.get("own_key_id")
            own = one("SELECT * FROM pgp_keys WHERE id = ? AND user_id = ? AND kind = 'own'", own_id, me["id"]) if own_id else None
            if kind == "send":
                missing = [e for e in recipients if not _contact_key(me["id"], e)]
                if missing:
                    errors.append("Add a PGP public key for: " + ", ".join(missing) + " (Keys page), or turn PGP off.")
                else:
                    pgp_keys = [_contact_key(me["id"], e)["public_armored"] for e in recipients]
                    if own:
                        pgp_keys.append(own["public_armored"])  # so you can still open what you sent
                        pw = request.form.get("sign_passphrase") or ""
                        if pw:
                            priv = vault().decrypt_text(own["private_blob"])
                            if not pgp.check_passphrase(priv, pw):
                                errors.append("The signing passphrase is not right.")
                            else:
                                sign = (priv, pw)
            elif not own:
                errors.append("Pick which of your keys incoming files should be encrypted to.")
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("send.html", kind=kind, own_keys=_own_keys(me["id"]), form=request.form)

        share_id = run(
            "INSERT INTO shares (kind, sender_id, subject, message, created_at, expires_at, max_downloads,"
            " require_code, allow_reply, notify_download, pgp_encrypted, request_key_id)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            kind, me["id"], (request.form.get("subject") or "")[:200], (request.form.get("message") or "")[:5000],
            now_iso(), in_days(days), max_dl, 1 if request.form.get("require_code") == "on" else 0,
            1 if (request.form.get("allow_reply") == "on" or kind == "request") else 0,
            1 if request.form.get("notify_download") == "on" else 0,
            1 if (pgp_keys or (use_pgp and kind == "request")) else 0,
            own["id"] if (use_pgp and kind == "request" and own) else None)
        try:
            stored = [_store_upload(f, share_id, me["email"], pgp_keys, sign) for f in files]
        except (ValueError, pgp.PGPError) as exc:
            run("DELETE FROM shares WHERE id = ?", share_id)
            flash(str(exc), "error")
            return render_template("send.html", kind=kind, own_keys=_own_keys(me["id"]), form=request.form)

        base = cfg["BASE_URL"]
        sender = me["name"] or me["email"]
        for email in recipients:
            token = new_token()
            run("INSERT INTO recipients (share_id, email, token_hash) VALUES (?,?,?)", share_id, email, sha(token))
            link = f"{base}{url_for('views.open_link', token=token)}"
            if kind == "send":
                lines = [f"{sender} ({me['email']}) sent you {len(stored)} file(s) with {cfg['APP_NAME']}.", ""]
                if request.form.get("subject"):
                    lines.append(f"Subject: {request.form['subject']}")
                if request.form.get("message"):
                    lines += ["", request.form["message"]]
                lines += ["", "Files:"] + [f"  {s['name']}  ({human_size(s['size'])}, SHA-256 {s['sha256'][:16]}...)" for s in stored]
                if pgp_keys:
                    lines += ["", "The files are PGP encrypted to your public key. Decrypt them with your private key."]
                lines += ["", f"Open: {link}", f"The link expires in {days} day(s)."]
                subject = f"{sender} sent you files"
            else:
                lines = [f"{sender} ({me['email']}) asked you to upload files with {cfg['APP_NAME']}.", ""]
                if request.form.get("message"):
                    lines += [request.form["message"], ""]
                lines += [f"Upload here: {link}", f"The link expires in {days} day(s)."]
                subject = f"{sender} requested files from you"
            send_mail(email, subject, "\n".join(lines))
        audit(f"share.{kind}", f"to {', '.join(recipients)}; files {', '.join(s['name'] for s in stored)}"
              f"; expires {days}d; pgp {bool(pgp_keys) or (use_pgp and kind == 'request')}", share_id)
        flash("Sent. Recipients will get an email with a secure link." if kind == "send"
              else "Request sent. You will get an email when files arrive.", "ok")
        return redirect(url_for("views.share_detail", share_id=share_id))
    return render_template("send.html", kind=kind, own_keys=_own_keys(me["id"]), form={})


def _my_share(share_id: int):
    s = one("SELECT * FROM shares WHERE id = ?", share_id)
    if s is None or s["sender_id"] != current_user()["id"]:
        abort(404)
    return s


@bp.route("/shares/<int:share_id>")
@login_required
def share_detail(share_id):
    s = _my_share(share_id)
    files = many("SELECT * FROM files WHERE share_id = ? ORDER BY id", share_id)
    recips = many("SELECT * FROM recipients WHERE share_id = ? ORDER BY email", share_id)
    events = many("SELECT * FROM audit WHERE share_id = ? ORDER BY id DESC LIMIT 200", share_id)
    return render_template("share_detail.html", s=s, files=files, recips=recips, events=events,
                           open=_share_open(s), own_keys=_own_keys(current_user()["id"]))


@bp.route("/shares/<int:share_id>/revoke", methods=["POST"])
@login_required
def revoke(share_id):
    _my_share(share_id)
    run("UPDATE shares SET revoked = 1 WHERE id = ?", share_id)
    audit("share.revoked", share_id=share_id)
    flash("Share revoked. The links no longer work.", "ok")
    return redirect(url_for("views.share_detail", share_id=share_id))


@bp.route("/shares/<int:share_id>/extend", methods=["POST"])
@login_required
def extend(share_id):
    _my_share(share_id)
    days = max(1, min(int(request.form.get("days", 7)), current_app.config["MAX_EXPIRY_DAYS"]))
    run("UPDATE shares SET expires_at = ? WHERE id = ?", in_days(days), share_id)
    audit("share.extended", f"{days} days from now", share_id)
    flash(f"Expiry moved to {days} day(s) from now.", "ok")
    return redirect(url_for("views.share_detail", share_id=share_id))


# ====================================================================== downloads
def _stream(f, as_name: Optional[str] = None, audit_action: str = "file.downloaded",
            actor: Optional[str] = None) -> Response:
    gen = vault().open(f["stored_name"], f["wrapped_key"], f["nonce"])

    @stream_with_context
    def body():
        try:
            yield from gen
        except IntegrityError:
            current_app.logger.error("integrity check failed for file %s", f["id"])
            raise

    audit(audit_action, f["name"], f["share_id"], actor=actor)
    resp = Response(body(), mimetype="application/octet-stream")
    resp.headers["Content-Disposition"] = f'attachment; filename="{as_name or f["name"]}"'
    resp.headers["Content-Length"] = str(f["size"])
    resp.headers["X-Content-SHA256"] = f["sha256"]
    return resp


@bp.route("/shares/<int:share_id>/f/<int:file_id>")
@login_required
def owner_download(share_id, file_id):
    _my_share(share_id)
    f = one("SELECT * FROM files WHERE id = ? AND share_id = ?", file_id, share_id)
    if f is None:
        abort(404)
    return _stream(f, audit_action="file.downloaded.owner")


# ====================================================================== recipient access
@bp.route("/s/<token>", methods=["GET"])
def open_link(token):
    rate_limit("link", 60)
    rec = one("SELECT * FROM recipients WHERE token_hash = ?", sha(token))
    if rec is None:
        abort(404)
    share = one("SELECT * FROM shares WHERE id = ?", rec["share_id"])
    if not _share_open(share):
        return render_template("gone.html"), 410
    me = current_user()
    if not share["require_code"] or (me and me["email"] == rec["email"]):
        _grant(rec["id"])
        return redirect(url_for("views.recipient", rid=rec["id"]))
    session["pending_rid"] = rec["id"]
    return render_template("recipient_code.html", email=rec["email"], token=token)


@bp.route("/s/<token>/code", methods=["POST"])
def send_access_code(token):
    rate_limit("code", 5)
    rec = one("SELECT * FROM recipients WHERE token_hash = ?", sha(token))
    if rec is None:
        abort(404)
    code = issue_code(rec["email"], "access", ref=str(rec["id"]))
    send_mail(rec["email"], f"Your {current_app.config['APP_NAME']} access code",
              f"Your access code is {code}. It expires in 15 minutes.")
    flash(f"We emailed a 6 digit code to {rec['email']}.", "ok")
    return render_template("recipient_code.html", email=rec["email"], token=token, sent=True)


@bp.route("/s/<token>/verify", methods=["POST"])
def verify_access_code(token):
    rate_limit("access", 20)
    rec = one("SELECT * FROM recipients WHERE token_hash = ?", sha(token))
    if rec is None:
        abort(404)
    if check_code(rec["email"], "access", request.form.get("code", ""), ref=str(rec["id"])):
        _grant(rec["id"])
        audit("recipient.verified", rec["email"], rec["share_id"], actor=rec["email"])
        return redirect(url_for("views.recipient", rid=rec["id"]))
    flash("That code is not right or has expired.", "error")
    return render_template("recipient_code.html", email=rec["email"], token=token, sent=True)


def _grant(rid: int) -> None:
    grants = set(session.get("grants", []))
    grants.add(rid)
    session["grants"] = sorted(grants)[-50:]


def _recipient(rid: int):
    rec = one("SELECT * FROM recipients WHERE id = ?", rid)
    if rec is None:
        abort(404)
    me = current_user()
    if rid not in session.get("grants", []) and not (me and me["email"] == rec["email"]):
        abort(404)
    share = one("SELECT s.*, u.email AS sender_email, u.name AS sender_name FROM shares s"
                " JOIN users u ON u.id = s.sender_id WHERE s.id = ?", rec["share_id"])
    if not _share_open(share):
        abort(410)
    if rec["first_seen"] is None:
        run("UPDATE recipients SET first_seen = ? WHERE id = ?", now_iso(), rid)
    run("UPDATE recipients SET last_seen = ? WHERE id = ?", now_iso(), rid)
    return rec, share


@bp.route("/r/<int:rid>")
def recipient(rid):
    rec, share = _recipient(rid)
    if share["kind"] == "send":
        files = many("SELECT * FROM files WHERE share_id = ? AND uploaded_by = ? ORDER BY id",
                     share["id"], share["sender_email"])
        replies = many("SELECT * FROM files WHERE share_id = ? AND uploaded_by = ? ORDER BY id",
                       share["id"], rec["email"])
    else:
        files = []
        replies = many("SELECT * FROM files WHERE share_id = ? AND uploaded_by = ? ORDER BY id",
                       share["id"], rec["email"])
    me = current_user()
    own = _own_keys(me["id"]) if me else []
    left = None
    if share["max_downloads"]:
        left = max(0, share["max_downloads"] - rec["downloads"])
    return render_template("recipient.html", rec=rec, share=share, files=files, replies=replies,
                           own_keys=own, left=left)


def _count_download(rec, share) -> None:
    if share["max_downloads"] and rec["downloads"] >= share["max_downloads"]:
        abort(403, "The download limit for this share has been reached. Ask the sender to send it again.")
    run("UPDATE recipients SET downloads = downloads + 1 WHERE id = ?", rec["id"])
    if rec["downloads"] == 0 and share["notify_download"]:
        send_mail(share["sender_email"], f"{rec['email']} downloaded your files",
                  f"{rec['email']} opened and downloaded files from your share"
                  f" \"{share['subject'] or 'no subject'}\" at {now_iso()}.")


@bp.route("/r/<int:rid>/f/<int:file_id>")
def recipient_download(rid, file_id):
    rec, share = _recipient(rid)
    f = one("SELECT * FROM files WHERE id = ? AND share_id = ? AND uploaded_by = ?",
            file_id, share["id"], share["sender_email"])
    if f is None:
        abort(404)
    _count_download(rec, share)
    return _stream(f, actor=rec["email"])


@bp.route("/r/<int:rid>/zip")
def recipient_zip(rid):
    rec, share = _recipient(rid)
    files = many("SELECT * FROM files WHERE share_id = ? AND uploaded_by = ?", share["id"], share["sender_email"])
    if not files:
        abort(404)
    _count_download(rec, share)
    tmp = _tmpdir()
    path = os.path.join(tmp, "files.zip")
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as z:
        used = set()
        for f in files:
            name = f["name"]
            while name in used:
                name = "copy_" + name
            used.add(name)
            with z.open(name, "w", force_zip64=True) as out:
                for part in vault().open(f["stored_name"], f["wrapped_key"], f["nonce"]):
                    out.write(part)
    audit("files.downloaded.zip", f"{len(files)} files", share["id"], actor=rec["email"])

    @after_this_request
    def _cleanup(resp):
        shutil.rmtree(tmp, ignore_errors=True)
        return resp

    return send_file(path, as_attachment=True, download_name="files.zip")


@bp.route("/r/<int:rid>/upload", methods=["POST"])
def recipient_upload(rid):
    rate_limit("upload", 30)
    rec, share = _recipient(rid)
    if not share["allow_reply"]:
        abort(403, "This share does not accept uploads.")
    files = [f for f in request.files.getlist("files") if f and f.filename]
    if not files:
        flash("Choose at least one file.", "error")
        return redirect(url_for("views.recipient", rid=rid))
    keys = None
    if share["kind"] == "request" and share["request_key_id"]:
        k = one("SELECT * FROM pgp_keys WHERE id = ? AND user_id = ?", share["request_key_id"], share["sender_id"])
        keys = [k["public_armored"]] if k else None
    try:
        stored = [_store_upload(f, share["id"], rec["email"], keys) for f in files]
    except (ValueError, pgp.PGPError) as exc:
        flash(str(exc), "error")
        return redirect(url_for("views.recipient", rid=rid))
    audit("files.uploaded", ", ".join(s["name"] for s in stored), share["id"], actor=rec["email"])
    send_mail(share["sender_email"], f"{rec['email']} uploaded {len(stored)} file(s)",
              f"{rec['email']} uploaded files to your share \"{share['subject'] or 'no subject'}\":\n"
              + "\n".join(f"  {s['name']} ({human_size(s['size'])}, SHA-256 {s['sha256']})" for s in stored)
              + f"\n\nOpen: {current_app.config['BASE_URL']}{url_for('views.share_detail', share_id=share['id'])}")
    flash(f"Uploaded {len(stored)} file(s). The sender has been told.", "ok")
    return redirect(url_for("views.recipient", rid=rid))


# ====================================================================== decrypt in portal
def _decrypt_and_send(f, key_row, passphrase: str, actor: str):
    tmp = _tmpdir()
    try:
        enc = os.path.join(tmp, "in.pgp")
        out = os.path.join(tmp, "out")
        vault().copy_to(f["stored_name"], f["wrapped_key"], f["nonce"], enc)
        contacts = [r["public_armored"] for r in many(
            "SELECT public_armored FROM pgp_keys WHERE user_id = ?", key_row["user_id"])]
        info = pgp.decrypt_file(enc, out, vault().decrypt_text(key_row["private_blob"]), passphrase, contacts)
    except (pgp.PGPError, IntegrityError) as exc:
        shutil.rmtree(tmp, ignore_errors=True)
        flash(f"Could not decrypt: {exc}", "error")
        return None
    audit("file.decrypted.portal", f"{f['name']}; signed={info['signed']} valid={info['signature_valid']}",
          f["share_id"], actor=actor)
    name = f["name"][:-4] if f["name"].lower().endswith((".pgp", ".gpg", ".asc")) else f["name"] + ".decrypted"

    @after_this_request
    def _cleanup(resp):
        shutil.rmtree(tmp, ignore_errors=True)
        return resp

    resp = send_file(out, as_attachment=True, download_name=name)
    if info["signed"]:
        resp.headers["X-PGP-Signature"] = ("valid " if info["signature_valid"] else "INVALID ") + (info["signer"] or "")
    return resp


@bp.route("/r/<int:rid>/f/<int:file_id>/decrypt", methods=["POST"])
@login_required
def recipient_decrypt(rid, file_id):
    rec, share = _recipient(rid)
    me = current_user()
    f = one("SELECT * FROM files WHERE id = ? AND share_id = ?", file_id, share["id"])
    key = one("SELECT * FROM pgp_keys WHERE id = ? AND user_id = ? AND kind = 'own'",
              request.form.get("key_id"), me["id"])
    if f is None or key is None:
        abort(404)
    _count_download(rec, share)
    resp = _decrypt_and_send(f, key, request.form.get("passphrase", ""), me["email"])
    return resp or redirect(url_for("views.recipient", rid=rid))


@bp.route("/shares/<int:share_id>/f/<int:file_id>/decrypt", methods=["POST"])
@login_required
def owner_decrypt(share_id, file_id):
    _my_share(share_id)
    me = current_user()
    f = one("SELECT * FROM files WHERE id = ? AND share_id = ?", file_id, share_id)
    key = one("SELECT * FROM pgp_keys WHERE id = ? AND user_id = ? AND kind = 'own'",
              request.form.get("key_id"), me["id"])
    if f is None or key is None:
        abort(404)
    resp = _decrypt_and_send(f, key, request.form.get("passphrase", ""), me["email"])
    return resp or redirect(url_for("views.share_detail", share_id=share_id))


# ====================================================================== PGP keys
@bp.route("/keys")
@login_required
def keys():
    me = current_user()
    rows = many("SELECT * FROM pgp_keys WHERE user_id = ? ORDER BY kind DESC, created_at DESC", me["id"])
    return render_template("keys.html", own=[r for r in rows if r["kind"] == "own"],
                           contacts=[r for r in rows if r["kind"] == "contact"])


@bp.route("/keys/generate", methods=["POST"])
@login_required
def keys_generate():
    rate_limit("keygen", 10, 3600)
    me = current_user()
    pw, pw2 = request.form.get("passphrase", ""), request.form.get("passphrase2", "")
    if pw != pw2:
        flash("The two passphrases do not match.", "error")
        return redirect(url_for("views.keys"))
    try:
        info = pgp.generate_key(request.form.get("name") or me["name"] or me["email"].split("@")[0],
                                me["email"], pw, request.form.get("algorithm", "ed25519"),
                                request.form.get("expire", "2y"))
    except pgp.PGPError as exc:
        flash(str(exc), "error")
        return redirect(url_for("views.keys"))
    run("INSERT INTO pgp_keys (user_id, kind, label, email, fingerprint, algorithm, expires, public_armored,"
        " private_blob, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        me["id"], "own", request.form.get("label") or "My key", me["email"], info.fingerprint,
        f"{info.algorithm}{' ' + str(info.length) if info.length else ''}", info.expires, info.public_armored,
        vault().encrypt_text(info.private_armored), now_iso())
    audit("pgp.key.generated", info.fingerprint)
    flash("Key pair created. Share your public key with partners. Keep your passphrase safe: "
          "nobody, including the administrator, can recover it.", "ok")
    return redirect(url_for("views.keys"))


@bp.route("/keys/import", methods=["POST"])
@login_required
def keys_import():
    me = current_user()
    armored = request.form.get("armored", "")
    up = request.files.get("keyfile")
    if up and up.filename:
        armored = up.read(200_000).decode("utf-8", "replace")
    try:
        info = pgp.inspect_public_key(armored)
    except pgp.PGPError as exc:
        flash(str(exc), "error")
        return redirect(url_for("views.keys"))
    email = normalize_email(request.form.get("email"))
    if not email:
        m = re.search(r"<([^>]+)>", " ".join(info.uids))
        email = normalize_email(m.group(1)) if m else ""
    if not valid_email(email):
        flash("Tell us which email address this key belongs to.", "error")
        return redirect(url_for("views.keys"))
    if one("SELECT id FROM pgp_keys WHERE user_id = ? AND kind = 'contact' AND fingerprint = ?",
           me["id"], info.fingerprint):
        flash("You already have that key.", "error")
        return redirect(url_for("views.keys"))
    run("INSERT INTO pgp_keys (user_id, kind, label, email, fingerprint, algorithm, expires, public_armored,"
        " created_at) VALUES (?,?,?,?,?,?,?,?,?)",
        me["id"], "contact", request.form.get("label") or ", ".join(info.uids), email, info.fingerprint,
        f"{info.algorithm}{' ' + str(info.length) if info.length else ''}", info.expires, info.public_armored,
        now_iso())
    audit("pgp.key.imported", f"{email} {info.fingerprint}")
    flash(f"Imported the public key for {email}. Check the fingerprint with your partner: {info.fingerprint}", "ok")
    return redirect(url_for("views.keys"))


@bp.route("/keys/<int:key_id>/public.asc")
@login_required
def key_export(key_id):
    k = one("SELECT * FROM pgp_keys WHERE id = ? AND user_id = ?", key_id, current_user()["id"])
    if k is None:
        abort(404)
    return Response(k["public_armored"], mimetype="application/pgp-keys",
                    headers={"Content-Disposition": f'attachment; filename="{k["fingerprint"][-16:]}.asc"'})


@bp.route("/keys/<int:key_id>/private.asc", methods=["POST"])
@login_required
def key_export_private(key_id):
    """Download your own private key (still protected by your passphrase) after re-checking the passphrase."""
    k = one("SELECT * FROM pgp_keys WHERE id = ? AND user_id = ? AND kind = 'own'", key_id, current_user()["id"])
    if k is None:
        abort(404)
    priv = vault().decrypt_text(k["private_blob"])
    if not pgp.check_passphrase(priv, request.form.get("passphrase", "")):
        flash("Passphrase is not right.", "error")
        return redirect(url_for("views.keys"))
    audit("pgp.key.private_exported", k["fingerprint"])
    return Response(priv, mimetype="application/pgp-keys",
                    headers={"Content-Disposition": f'attachment; filename="{k["fingerprint"][-16:]}-private.asc"'})


@bp.route("/keys/<int:key_id>/delete", methods=["POST"])
@login_required
def key_delete(key_id):
    k = one("SELECT * FROM pgp_keys WHERE id = ? AND user_id = ?", key_id, current_user()["id"])
    if k is None:
        abort(404)
    run("DELETE FROM pgp_keys WHERE id = ?", key_id)
    audit("pgp.key.deleted", k["fingerprint"])
    flash("Key deleted.", "ok")
    return redirect(url_for("views.keys"))


# ====================================================================== PGP tools
@bp.route("/tools", methods=["GET"])
@login_required
def tools():
    me = current_user()
    return render_template("tools.html", own=_own_keys(me["id"]),
                           contacts=many("SELECT * FROM pgp_keys WHERE user_id = ? AND kind = 'contact'", me["id"]))


@bp.route("/tools/encrypt", methods=["POST"])
@login_required
def tool_encrypt():
    me = current_user()
    ids = request.form.getlist("key_ids")
    rows = [one("SELECT * FROM pgp_keys WHERE id = ? AND user_id = ?", i, me["id"]) for i in ids]
    rows = [r for r in rows if r]
    up = request.files.get("file")
    if not rows or not up or not up.filename:
        flash("Choose a file and at least one key.", "error")
        return redirect(url_for("views.tools"))
    tmp = _tmpdir()
    plain, enc = os.path.join(tmp, "in"), os.path.join(tmp, "out")
    up.save(plain)
    try:
        pgp.encrypt_file(plain, enc, [r["public_armored"] for r in rows], armor=request.form.get("armor") == "on")
    except pgp.PGPError as exc:
        shutil.rmtree(tmp, ignore_errors=True)
        flash(str(exc), "error")
        return redirect(url_for("views.tools"))
    audit("pgp.tool.encrypt", f"{safe_filename(up.filename)} to {', '.join(r['fingerprint'][-16:] for r in rows)}")

    @after_this_request
    def _cleanup(resp):
        shutil.rmtree(tmp, ignore_errors=True)
        return resp

    ext = ".asc" if request.form.get("armor") == "on" else ".pgp"
    return send_file(enc, as_attachment=True, download_name=safe_filename(up.filename) + ext)


@bp.route("/tools/decrypt", methods=["POST"])
@login_required
def tool_decrypt():
    me = current_user()
    key = one("SELECT * FROM pgp_keys WHERE id = ? AND user_id = ? AND kind = 'own'",
              request.form.get("key_id"), me["id"])
    up = request.files.get("file")
    if key is None or not up or not up.filename:
        flash("Choose a file and one of your keys.", "error")
        return redirect(url_for("views.tools"))
    tmp = _tmpdir()
    enc, out = os.path.join(tmp, "in"), os.path.join(tmp, "out")
    up.save(enc)
    contacts = [r["public_armored"] for r in many("SELECT public_armored FROM pgp_keys WHERE user_id = ?", me["id"])]
    try:
        info = pgp.decrypt_file(enc, out, vault().decrypt_text(key["private_blob"]),
                                request.form.get("passphrase", ""), contacts)
    except pgp.PGPError as exc:
        shutil.rmtree(tmp, ignore_errors=True)
        flash(f"Could not decrypt: {exc}", "error")
        return redirect(url_for("views.tools"))
    audit("pgp.tool.decrypt", f"{safe_filename(up.filename)}; signed={info['signed']} valid={info['signature_valid']}")

    @after_this_request
    def _cleanup(resp):
        shutil.rmtree(tmp, ignore_errors=True)
        return resp

    name = safe_filename(up.filename)
    name = name[:-4] if name.lower().endswith((".pgp", ".gpg", ".asc")) else name + ".decrypted"
    resp = send_file(out, as_attachment=True, download_name=name)
    if info["signed"]:
        resp.headers["X-PGP-Signature"] = ("valid " if info["signature_valid"] else "INVALID ") + (info["signer"] or "")
    return resp
