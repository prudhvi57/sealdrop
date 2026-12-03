# TEMPORARY diagnostic for the intermittent CI decrypt failure. Remove before merge.
import os
from sealdrop import pgp


def test_pgp_roundtrip_many(tmp_path):
    src = tmp_path / "p"
    src.write_bytes(b"hello")
    failures = []
    for i in range(60):
        k = pgp.generate_key("u", "u@x.test", "passphrase 1")
        enc, out = str(tmp_path / f"e{i}"), str(tmp_path / f"o{i}")
        pgp.encrypt_file(str(src), enc, [k.public_armored], armor=True)
        try:
            pgp.decrypt_file(enc, out, k.private_armored, "passphrase 1", [k.public_armored])
        except pgp.PGPError as exc:
            failures.append((i, k.fingerprint, str(exc), k.private_armored))
    for f in failures:
        print("DIAG FAIL", f[0], f[1], f[2])
        print(f[3])
    assert not failures, f"{len(failures)} of 60 failed"
