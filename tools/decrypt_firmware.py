#!/usr/bin/env python3
"""Decrypt every encrypted (type-3) section of the GX8 firmware with the recovered key.

Uses the validated AES from key_test.py. For each type-3 section it decrypts
(AES-128-CBC, 5 rounds, per-section slot as IV) and checks the plaintext SHA-256
against the directory's stored digest, then saves the plaintext.

Usage:
  C:\\Python314\\python -I tools\\decrypt_firmware.py <key-hex> [firmware.bin] [outdir]
"""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import key_test as K

ROUNDS = 5


def main():
    key = bytes.fromhex(sys.argv[1]) if len(sys.argv) > 1 else None
    path = sys.argv[2] if len(sys.argv) > 2 else "firmware/extracted/GX8__V22/GX8__V22.bin"
    outdir = sys.argv[3] if len(sys.argv) > 3 else "analysis/decrypted"
    if not key or len(key) != 16:
        raise SystemExit("usage: decrypt_firmware.py <32-hex-key> [firmware.bin] [outdir]")
    K.selftest()
    os.makedirs(outdir, exist_ok=True)
    secs = K.load_sections(path)
    print(f"{path}: {len(secs)} type-3 (encrypted) sections\n")
    print(f"{'section':<14}{'size':>10}  SHA-256  preview")
    ok = fail = 0
    for name, sec in secs.items():
        pt = K.decrypt_cbc(sec["stored"], key, ROUNDS, sec["slot"])
        match = hashlib.sha256(pt).hexdigest() == sec["digest"]
        ok += match
        fail += (not match)
        out = os.path.join(outdir, f"{name}.bin")
        with open(out, "wb") as h:
            h.write(pt)
        # printable-ASCII preview of the first chunk
        head = pt[:48]
        txt = "".join(chr(b) if 0x20 <= b <= 0x7e else "." for b in head)
        print(f"{name:<14}{len(pt):>#10x}  {'MATCH' if match else 'FAIL ':<7}  {txt}")
    print(f"\n{ok}/{ok + fail} sections decrypt + verify. Plaintext saved to {outdir}/")
    if fail:
        raise SystemExit(f"{fail} section(s) FAILED to verify")


if __name__ == "__main__":
    main()
