"""OpenPGP operations backed by GnuPG.

Keys are kept in the SealDrop database, not in a long lived keyring. Every operation
runs in a fresh, private, temporary GnuPG home that holds only the keys that operation
needs, and is wiped afterwards. Private keys are stored exactly as GnuPG exports them,
protected by the owner's passphrase. SealDrop never stores the passphrase.
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Iterable, Optional

import gnupg

log = logging.getLogger(__name__)


class PGPError(RuntimeError):
    pass


@dataclass
class KeyInfo:
    fingerprint: str
    uids: list[str]
    algorithm: str
    length: Optional[int]
    expires: Optional[str]
    public_armored: str
    private_armored: Optional[str] = None


@contextmanager
def _home():
    # Short path: gpg-agent sockets must fit in a Unix socket path.
    home = tempfile.mkdtemp(prefix="sd-gpg-", dir=os.environ.get("SEALDROP_GPG_TMP", "/tmp"))
    os.chmod(home, 0o700)
    try:
        g = gnupg.GPG(gnupghome=home)
        g.encoding = "utf-8"
        yield g
    finally:
        # Stop the agent and, where gpg keeps its sockets under /run/user, remove that socket
        # folder too. Otherwise every operation leaves an empty folder behind on the server.
        for cmd in (["gpgconf", "--homedir", home, "--kill", "all"],
                    ["gpgconf", "--homedir", home, "--remove-socketdir"]):
            try:
                subprocess.run(cmd, capture_output=True, timeout=10)
            except (OSError, subprocess.SubprocessError):
                pass
        shutil.rmtree(home, ignore_errors=True)


def _describe(g: gnupg.GPG, fingerprint: str, public: str, private: Optional[str] = None) -> KeyInfo:
    for k in g.list_keys():
        if k["fingerprint"] == fingerprint:
            algo = {"1": "RSA", "17": "DSA", "18": "ECDH", "19": "ECDSA", "22": "EdDSA"}.get(str(k.get("algo")), str(k.get("algo")))
            return KeyInfo(
                fingerprint=fingerprint,
                uids=list(k.get("uids") or []),
                algorithm=algo,
                length=int(k["length"]) if k.get("length") else None,
                expires=k.get("expires") or None,
                public_armored=public,
                private_armored=private,
            )
    raise PGPError("key not found after import")


def generate_key(name: str, email: str, passphrase: str, algorithm: str = "ed25519",
                 expire: str = "2y") -> KeyInfo:
    """Create a new key pair. algorithm is ed25519 (modern, small) or rsa4096 (widest compatibility)."""
    if len(passphrase) < 8:
        raise PGPError("passphrase must be at least 8 characters")
    with _home() as g:
        if algorithm == "rsa4096":
            params = dict(key_type="RSA", key_length=4096, subkey_type="RSA", subkey_length=4096)
        elif algorithm == "ed25519":
            params = dict(key_type="EDDSA", key_curve="ed25519", subkey_type="ECDH", subkey_curve="cv25519")
        else:
            raise PGPError("algorithm must be ed25519 or rsa4096")
        inp = g.gen_key_input(name_real=name, name_email=email, passphrase=passphrase,
                              expire_date=expire, key_usage="sign", subkey_usage="encrypt", **params)
        res = g.gen_key(inp)
        fpr = str(res.fingerprint or "")
        if not fpr:
            raise PGPError(f"key generation failed: {res.stderr[-300:]}")
        public = g.export_keys(fpr)
        private = g.export_keys(fpr, secret=True, passphrase=passphrase)
        if not private:
            raise PGPError("could not export the new private key")
        return _describe(g, fpr, public, private)


def inspect_public_key(armored: str) -> KeyInfo:
    """Validate and describe a public key someone pasted or uploaded."""
    if "PRIVATE KEY" in armored:
        raise PGPError("that is a private key; only import public keys of your partners")
    with _home() as g:
        res = g.import_keys(armored)
        fprs = [f for f in (res.fingerprints or []) if f]
        if len(set(fprs)) != 1:
            raise PGPError("paste exactly one public key")
        fpr = fprs[0]
        return _describe(g, fpr, g.export_keys(fpr))


def check_passphrase(private_armored: str, passphrase: str) -> bool:
    with _home() as g:
        imp = g.import_keys(private_armored, passphrase=passphrase)
        fpr = (imp.fingerprints or [None])[0]
        if not fpr:
            return False
        sig = g.sign("check", keyid=fpr, passphrase=passphrase, detach=True)
        return bool(sig.data)


def encrypt_file(src: str, dst: str, recipient_public_keys: Iterable[str], armor: bool = False,
                 sign_private: Optional[str] = None, sign_passphrase: Optional[str] = None) -> None:
    """Encrypt src to every given public key (and optionally sign) into dst."""
    keys = list(recipient_public_keys)
    if not keys:
        raise PGPError("no recipient keys")
    with _home() as g:
        fprs = []
        for k in keys:
            imp = g.import_keys(k)
            fprs += [f for f in imp.fingerprints if f]
        signer = None
        if sign_private:
            imp = g.import_keys(sign_private, passphrase=sign_passphrase)
            signer = imp.fingerprints[0]
        with open(src, "rb") as fh:
            res = g.encrypt_file(fh, recipients=fprs, output=dst, armor=armor, always_trust=True,
                                 sign=signer, passphrase=sign_passphrase if signer else None)
        if not res.ok:
            raise PGPError(f"encryption failed: {res.status}")


def decrypt_file(src: str, dst: str, private_armored: str, passphrase: str,
                 verify_public_keys: Iterable[str] = ()) -> dict:
    """Decrypt src with a private key. Returns signature details when the file was signed."""
    with _home() as g:
        g.import_keys(private_armored, passphrase=passphrase)
        for k in verify_public_keys:
            g.import_keys(k)
        with open(src, "rb") as fh:
            res = g.decrypt_file(fh, output=dst, passphrase=passphrase, always_trust=True)
        if not res.ok:
            log.warning("gpg decrypt failed (%s): %s", res.status, (res.stderr or "")[-1000:])
            if os.path.exists(dst):
                os.remove(dst)
            msg = "wrong passphrase or the file was not encrypted to this key"
            raise PGPError(f"{msg} ({res.status})")
        return {
            "signed": bool(res.fingerprint),
            "signature_valid": bool(res.valid),
            "signer_fingerprint": res.fingerprint,
            "signer": res.username,
        }
