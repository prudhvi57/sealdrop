"""Encrypted file storage.

Every stored file gets its own random 256-bit data key. The file is encrypted in 1 MiB
chunks with AES-256-GCM, so large files stream in and out without being held in memory,
and any tampering with any chunk is detected on download. The data key is wrapped
(encrypted) with the server master key and saved in the database next to the file record.
Losing the master key means losing the files, so back it up.

File layout on disk: 8 byte magic, then for each chunk a 4 byte length and the
ciphertext (which includes the 16 byte GCM tag). The nonce for chunk i is the 12 byte
file nonce with i added to its last 4 bytes, and the chunk index plus a final-chunk flag
are bound as associated data, so chunks cannot be reordered, dropped or truncated.
"""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import struct
from typing import BinaryIO, Iterator

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"SEALDRP1"
CHUNK = 1024 * 1024


class IntegrityError(RuntimeError):
    pass


def load_or_create_master_key(data_dir: str, env_value: str | None = None) -> bytes:
    if env_value:
        key = base64.b64decode(env_value)
        if len(key) != 32:
            raise ValueError("SEALDROP_MASTER_KEY must be 32 bytes, base64 encoded")
        return key
    path = os.path.join(data_dir, "master.key")
    if os.path.exists(path):
        with open(path, "rb") as fh:
            return base64.b64decode(fh.read().strip())
    key = AESGCM.generate_key(bit_length=256)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(base64.b64encode(key))
    return key


def _nonce(base: bytes, i: int) -> bytes:
    prefix, counter = base[:8], struct.unpack(">I", base[8:])[0]
    return prefix + struct.pack(">I", (counter + i) & 0xFFFFFFFF)


def _aad(i: int, final: bool) -> bytes:
    return struct.pack(">Q?", i, final)


class Vault:
    def __init__(self, files_dir: str, master_key: bytes):
        self.dir = files_dir
        os.makedirs(files_dir, exist_ok=True)
        self.master = AESGCM(master_key)

    def wrap(self, data_key: bytes) -> str:
        n = secrets.token_bytes(12)
        return base64.b64encode(n + self.master.encrypt(n, data_key, b"sealdrop-key")).decode()

    def unwrap(self, wrapped: str) -> bytes:
        raw = base64.b64decode(wrapped)
        return self.master.decrypt(raw[:12], raw[12:], b"sealdrop-key")

    def encrypt_text(self, text: str) -> str:
        n = secrets.token_bytes(12)
        return base64.b64encode(n + self.master.encrypt(n, text.encode(), b"sealdrop-text")).decode()

    def decrypt_text(self, blob: str) -> str:
        raw = base64.b64decode(blob)
        return self.master.decrypt(raw[:12], raw[12:], b"sealdrop-text").decode()

    def path(self, stored_name: str) -> str:
        if not stored_name.isalnum():
            raise ValueError("bad stored name")
        return os.path.join(self.dir, stored_name[:2], stored_name)

    def store(self, stream: BinaryIO, max_bytes: int | None = None) -> dict:
        """Encrypt a stream to disk. Returns stored_name, size, sha256 (of plaintext), wrapped_key, nonce."""
        stored_name = secrets.token_hex(20)
        dest = self.path(stored_name)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        key = AESGCM.generate_key(bit_length=256)
        aes = AESGCM(key)
        base = secrets.token_bytes(12)
        sha = hashlib.sha256()
        size = 0
        i = 0
        try:
            with open(dest, "wb") as out:
                out.write(MAGIC)
                chunk = stream.read(CHUNK)
                while True:
                    nxt = stream.read(CHUNK) if chunk else b""
                    final = not nxt
                    size += len(chunk)
                    if max_bytes is not None and size > max_bytes:
                        raise ValueError("file is larger than the upload limit")
                    sha.update(chunk)
                    ct = aes.encrypt(_nonce(base, i), chunk, _aad(i, final))
                    out.write(struct.pack(">I", len(ct)))
                    out.write(ct)
                    i += 1
                    if final:
                        break
                    chunk = nxt
        except BaseException:
            if os.path.exists(dest):
                os.remove(dest)
            raise
        return {"stored_name": stored_name, "size": size, "sha256": sha.hexdigest(),
                "wrapped_key": self.wrap(key), "nonce": base64.b64encode(base).decode()}

    def open(self, stored_name: str, wrapped_key: str, nonce: str) -> Iterator[bytes]:
        """Yield decrypted chunks. Raises IntegrityError if anything was changed on disk."""
        aes = AESGCM(self.unwrap(wrapped_key))
        base = base64.b64decode(nonce)
        with open(self.path(stored_name), "rb") as fh:
            if fh.read(8) != MAGIC:
                raise IntegrityError("not a SealDrop file")
            i = 0
            header = fh.read(4)
            while header:
                (n,) = struct.unpack(">I", header)
                ct = fh.read(n)
                header = fh.read(4)
                final = not header
                try:
                    yield aes.decrypt(_nonce(base, i), ct, _aad(i, final))
                except Exception as exc:  # cryptography raises InvalidTag
                    raise IntegrityError("stored file failed its integrity check") from exc
                i += 1

    def copy_to(self, stored_name: str, wrapped_key: str, nonce: str, dest_path: str) -> None:
        with open(dest_path, "wb") as out:
            for part in self.open(stored_name, wrapped_key, nonce):
                out.write(part)

    def delete(self, stored_name: str) -> None:
        try:
            os.remove(self.path(stored_name))
        except FileNotFoundError:
            pass
