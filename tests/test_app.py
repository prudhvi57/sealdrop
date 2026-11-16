import io
import os
import re
import sqlite3
import zipfile

import pytest

from sealdrop import create_app, pgp
from sealdrop.storage import IntegrityError, Vault


@pytest.fixture
def app(tmp_path):
    app = create_app({"DATA_DIR": str(tmp_path), "TESTING": True, "TESTING_NO_LIMITS": True,
                      "SESSION_COOKIE_SECURE": False, "BASE_URL": "http://localhost"})
    return app


def db(app):
    c = sqlite3.connect(app.config["DB_PATH"])
    c.row_factory = sqlite3.Row
    return c


def last_mail(app, to):
    row = db(app).execute("SELECT * FROM outbox WHERE to_addr = ? ORDER BY id DESC LIMIT 1", (to,)).fetchone()
    return row["body"] if row else ""


def code_in(text):
    return re.search(r"\b(\d{6})\b", text).group(1)


class Client:
    def __init__(self, app):
        self.app = app
        self.c = app.test_client()
        with self.c.session_transaction() as s:
            s["_csrf"] = "t"

    def get(self, url, **kw):
        return self.c.get(url, **kw)

    def post(self, url, data=None, **kw):
        data = dict(data or {})
        data["_csrf"] = "t"
        return self.c.post(url, data=data, **kw)

    def signup(self, email, password="long password 1", name="User"):
        self.post("/signup", {"email": email, "password": password, "name": name})
        r = self.post("/verify", {"code": code_in(last_mail(self.app, email))})
        assert r.status_code == 302, r.data
        with self.c.session_transaction() as s:
            s["_csrf"] = "t"
        return self


def test_csrf_required(app):
    c = app.test_client()
    assert c.post("/login", data={"email": "a@b.co", "password": "x"}).status_code == 400


def test_signup_verify_login_and_first_user_is_admin(app):
    a = Client(app).signup("alice@example.com")
    assert a.get("/dashboard").status_code == 200
    assert a.get("/admin/").status_code == 200
    b = Client(app).signup("bob@example.com")
    assert b.get("/admin/").status_code == 403
    fresh = Client(app)
    r = fresh.post("/login", {"email": "bob@example.com", "password": "wrong password"})
    assert b"not right" in r.data
    r = fresh.post("/login", {"email": "bob@example.com", "password": "long password 1"})
    assert r.status_code == 302


def test_wrong_verification_code_locks_after_attempts(app):
    c = Client(app)
    c.post("/signup", {"email": "x@example.com", "password": "long password 1"})
    good = code_in(last_mail(app, "x@example.com"))
    for _ in range(5):
        c.post("/verify", {"code": "000000" if good != "000000" else "111111"})
    r = c.post("/verify", {"code": good})
    assert r.status_code == 200 and b"not right" in r.data


def test_signup_domain_restriction(tmp_path):
    app = create_app({"DATA_DIR": str(tmp_path), "TESTING_NO_LIMITS": True, "SESSION_COOKIE_SECURE": False,
                      "SIGNUP_DOMAINS": ["corp.example"]})
    c = Client(app)
    r = c.post("/signup", {"email": "x@gmail.com", "password": "long password 1"})
    assert b"not open" in r.data


def test_share_flow_with_access_code_limits_and_receipt(app):
    alice = Client(app).signup("alice@example.com")
    payload = b"invoice data\n" * 50000
    r = alice.post("/send", {"recipients": "partner@acme.test", "subject": "Invoices", "message": "hi",
                             "expires_days": "3", "max_downloads": "2", "require_code": "on",
                             "notify_download": "on",
                             "files": [(io.BytesIO(payload), "inv.csv"), (io.BytesIO(b"two"), "b.txt")]},
                   content_type="multipart/form-data")
    assert r.status_code == 302
    mail = last_mail(app, "partner@acme.test")
    link = re.search(r"http://localhost(/s/\S+)", mail).group(1)
    assert "inv.csv" in mail

    partner = Client(app)
    r = partner.get(link)
    assert b"Email me a code" in r.data
    token = link.split("/s/")[1]
    partner.post(f"/s/{token}/code")
    r = partner.post(f"/s/{token}/verify", {"code": code_in(last_mail(app, "partner@acme.test"))})
    rid = re.search(r"/r/(\d+)", r.headers["Location"]).group(1)
    page = partner.get(f"/r/{rid}")
    assert b"inv.csv" in page.data and b"2 download(s) left" in page.data
    fid = re.search(rb"/r/%s/f/(\d+)" % rid.encode(), page.data).group(1).decode()
    r = partner.get(f"/r/{rid}/f/{fid}")
    assert r.status_code == 200 and r.data == payload
    assert "downloaded your files" in db(app).execute(
        "SELECT subject FROM outbox WHERE to_addr = 'alice@example.com' ORDER BY id DESC").fetchone()[0]
    z = partner.get(f"/r/{rid}/zip")
    names = zipfile.ZipFile(io.BytesIO(z.data)).namelist()
    assert sorted(names) == ["b.txt", "inv.csv"]
    assert partner.get(f"/r/{rid}/f/{fid}").status_code == 403  # limit of 2 reached

    stranger = Client(app)
    assert stranger.get(f"/r/{rid}").status_code == 404
    assert stranger.get("/s/not-a-token").status_code == 404


def test_revoke_and_files_encrypted_at_rest(app):
    alice = Client(app).signup("alice@example.com")
    secret = b"TOP SECRET PAYROLL 12345"
    r = alice.post("/send", {"recipients": "p@x.test", "files": [(io.BytesIO(secret), "pay.txt")]},
                   content_type="multipart/form-data")
    sid = r.headers["Location"].rsplit("/", 1)[1]
    stored = db(app).execute("SELECT stored_name FROM files").fetchone()[0]
    vault = app.extensions["vault"]
    with open(vault.path(stored), "rb") as fh:
        assert secret not in fh.read()
    link = re.search(r"http://localhost(/s/\S+)", last_mail(app, "p@x.test")).group(1)
    alice.post(f"/shares/{sid}/revoke")
    assert Client(app).get(link).status_code == 410


def test_tampered_file_is_detected(tmp_path):
    v = Vault(str(tmp_path), os.urandom(32))
    meta = v.store(io.BytesIO(os.urandom(3 * 1024 * 1024 + 7)))
    p = v.path(meta["stored_name"])
    data = bytearray(open(p, "rb").read())
    data[100] ^= 1
    open(p, "wb").write(bytes(data))
    with pytest.raises(IntegrityError):
        b"".join(v.open(meta["stored_name"], meta["wrapped_key"], meta["nonce"]))


def test_truncated_file_is_detected(tmp_path):
    v = Vault(str(tmp_path), os.urandom(32))
    meta = v.store(io.BytesIO(os.urandom(2 * 1024 * 1024 + 5)))
    p = v.path(meta["stored_name"])
    data = open(p, "rb").read()
    open(p, "wb").write(data[: 8 + 4 + 1024 * 1024 + 16])  # keep only the first chunk
    with pytest.raises(IntegrityError):
        b"".join(v.open(meta["stored_name"], meta["wrapped_key"], meta["nonce"]))


def test_file_request_and_reply_upload(app):
    alice = Client(app).signup("alice@example.com")
    r = alice.post("/send", {"kind": "request", "recipients": "vendor@v.test", "subject": "Send W-9",
                             "require_code": "on"})
    sid = r.headers["Location"].rsplit("/", 1)[1]
    link = re.search(r"http://localhost(/s/\S+)", last_mail(app, "vendor@v.test")).group(1)
    v = Client(app)
    token = link.split("/s/")[1]
    v.post(f"/s/{token}/code")
    r = v.post(f"/s/{token}/verify", {"code": code_in(last_mail(app, "vendor@v.test"))})
    rid = re.search(r"/r/(\d+)", r.headers["Location"]).group(1)
    r = v.post(f"/r/{rid}/upload", {"files": [(io.BytesIO(b"w9 form"), "w9.pdf")]}, content_type="multipart/form-data")
    assert r.status_code == 302
    assert "uploaded 1 file" in db(app).execute(
        "SELECT subject FROM outbox WHERE to_addr = 'alice@example.com' ORDER BY id DESC").fetchone()[0]
    page = alice.get(f"/shares/{sid}")
    assert b"w9.pdf" in page.data and b"vendor@v.test" in page.data


def test_logged_in_recipient_sees_inbox_without_code(app):
    alice = Client(app).signup("alice@example.com")
    bob = Client(app).signup("bob@example.com")
    alice.post("/send", {"recipients": "bob@example.com", "subject": "Hello Bob", "require_code": "on",
                         "files": [(io.BytesIO(b"x"), "x.txt")]}, content_type="multipart/form-data")
    page = bob.get("/dashboard")
    assert b"Hello Bob" in page.data


def test_pgp_end_to_end_in_portal(app):
    alice = Client(app).signup("alice@example.com")
    bob = Client(app).signup("bob@example.com")
    # Bob creates a key and gives Alice his public key.
    r = bob.post("/keys/generate", {"label": "Bob key", "passphrase": "bob passphrase", "passphrase2": "bob passphrase",
                                    "algorithm": "ed25519", "expire": "1y"})
    assert r.status_code == 302
    page = bob.get("/keys").data.decode()
    key_id = re.search(r"/keys/(\d+)/public.asc", page).group(1)
    bob_pub = bob.get(f"/keys/{key_id}/public.asc").data.decode()
    assert "BEGIN PGP PUBLIC KEY BLOCK" in bob_pub
    r = alice.post("/keys/import", {"armored": bob_pub})
    assert r.status_code == 302
    assert b"bob@example.com" in alice.get("/keys").data

    # Alice sends a PGP encrypted share. The stored file is OpenPGP ciphertext (and also encrypted at rest).
    plain = b"partner payroll file\n" * 1000
    r = alice.post("/send", {"recipients": "bob@example.com", "subject": "Encrypted", "pgp": "on",
                             "files": [(io.BytesIO(plain), "payroll.dat")]}, content_type="multipart/form-data")
    assert r.status_code == 302, r.data
    rid = db(app).execute("SELECT id FROM recipients WHERE email = 'bob@example.com'").fetchone()[0]
    page = bob.get(f"/r/{rid}").data.decode()
    assert "payroll.dat.pgp" in page
    fid = re.search(r"/r/%s/f/(\d+)/decrypt" % rid, page).group(1)
    raw = bob.get(f"/r/{rid}/f/{fid}").data
    assert plain not in raw
    # Wrong passphrase fails, right passphrase returns the original file.
    r = bob.post(f"/r/{rid}/f/{fid}/decrypt", {"key_id": key_id, "passphrase": "nope nope nope"})
    assert r.status_code == 302
    r = bob.post(f"/r/{rid}/f/{fid}/decrypt", {"key_id": key_id, "passphrase": "bob passphrase"})
    assert r.status_code == 200 and r.data == plain

    # Without a key for a recipient, PGP send is refused with a clear message.
    r = alice.post("/send", {"recipients": "nokey@x.test", "pgp": "on", "files": [(io.BytesIO(b"x"), "x")]},
                   content_type="multipart/form-data")
    assert b"Add a PGP public key for: nokey@x.test" in r.data


def test_pgp_tools_encrypt_decrypt(app):
    u = Client(app).signup("u@example.com")
    u.post("/keys/generate", {"label": "k", "passphrase": "passphrase 1", "passphrase2": "passphrase 1",
                              "algorithm": "ed25519"})
    key_id = re.search(r"/keys/(\d+)/public.asc", u.get("/keys").data.decode()).group(1)
    r = u.post("/tools/encrypt", {"key_ids": key_id, "armor": "on", "file": (io.BytesIO(b"hello"), "h.txt")},
               content_type="multipart/form-data")
    assert r.status_code == 200 and b"BEGIN PGP MESSAGE" in r.data
    r2 = u.post("/tools/decrypt", {"key_id": key_id, "passphrase": "passphrase 1",
                                   "file": (io.BytesIO(r.data), "h.txt.asc")}, content_type="multipart/form-data")
    assert r2.status_code == 200 and r2.data == b"hello"
    # private key backup needs the passphrase
    assert u.post(f"/keys/{key_id}/private.asc", {"passphrase": "wrong one"}).status_code == 302
    r3 = u.post(f"/keys/{key_id}/private.asc", {"passphrase": "passphrase 1"})
    assert b"PRIVATE KEY" in r3.data


def test_private_keys_not_stored_in_plaintext(app):
    u = Client(app).signup("u@example.com")
    u.post("/keys/generate", {"label": "k", "passphrase": "passphrase 1", "passphrase2": "passphrase 1"})
    blob = db(app).execute("SELECT private_blob FROM pgp_keys").fetchone()[0]
    assert "PRIVATE KEY" not in blob


def test_reject_private_key_import(app):
    u = Client(app).signup("u@example.com")
    k = pgp.generate_key("X", "x@example.com", "passphrase 1")
    r = u.post("/keys/import", {"armored": k.private_armored, "email": "x@example.com"}, follow_redirects=True)
    assert b"private key" in r.data


def test_admin_purge_and_audit(app):
    a = Client(app).signup("admin@example.com")
    a.post("/send", {"recipients": "p@x.test", "files": [(io.BytesIO(b"x"), "x.txt")]},
           content_type="multipart/form-data")
    c = db(app)
    c.execute("UPDATE shares SET expires_at = '2000-01-01T00:00:00Z'")
    c.commit()
    r = a.post("/admin/purge", follow_redirects=True)
    assert b"Removed 1 files" in r.data
    assert b"share.send" in a.get("/admin/audit").data


def test_security_headers(app):
    r = app.test_client().get("/")
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
