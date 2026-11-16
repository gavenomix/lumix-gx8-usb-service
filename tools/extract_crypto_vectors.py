#!/usr/bin/env python3
"""Parse the GX8 UPD directory and dump, per type-3 (encrypted) section, the crypto
test vectors needed to validate a recovered key:
  - stored (encrypted) bytes location (file offset) and size
  - the 16-byte per-entry slot (nonce/IV candidate)
  - the 32-byte digest = SHA-256 of the DECODED image (the correctness oracle)

Read-only parsing of the firmware file; this does NO decryption. A correct key +
cipher, applied to a section's stored bytes, must produce plaintext whose SHA-256
equals that section's digest. eep_ow_a and eep_ow_b share a digest with different
slots/bytes, so they are a second oracle (both must decode to the same plaintext).

Usage: C:\\Python314\\python -I tools\\extract_crypto_vectors.py firmware\\extracted\\GX8__V22\\GX8__V22.bin
"""
import hashlib
import struct
import sys

DIR_START = 0x2EC
ENTRY = 0x5C
COUNT = 23
LEADIN = 0x200  # stored bytes begin 0x200 past the section's file offset


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "firmware/extracted/GX8__V22/GX8__V22.bin"
    data = open(path, "rb").read()
    print(f"{path}: {len(data):,} bytes\n")
    print(f"{'name':<12} {'stored_off':>11} {'size':>9}  slot (nonce/IV)                    digest (sha256)")
    vectors = []
    check = None
    for i in range(COUNT):
        base = DIR_START + i * ENTRY
        ent = data[base:base + ENTRY]
        name = ent[:12].split(b"\x00")[0].decode("latin-1")
        off, size, aux, typ = struct.unpack_from("<IIII", ent, 12)
        digest = ent[28:60]
        slot = ent[60:76]
        if typ == 3:
            so = off + LEADIN
            print(f"{name:<12} {so:>#11x} {size:>#9x}  {slot.hex()}  {digest.hex()}")
            vectors.append((name, so, size, slot.hex(), digest.hex()))
        elif typ == 2 and size and name == "avchd_info":
            win = data[off + LEADIN: off + LEADIN + size]
            check = (name, hashlib.sha256(win).hexdigest(), digest.hex())
    if check:
        ok = check[1] == check[2]
        print(f"\nparse check ({check[0]} type-2): {'MATCH' if ok else 'MISMATCH'} "
              f"({check[1][:16]}... vs {check[2][:16]}...)")
    vectors.sort(key=lambda v: v[2])
    print("\nSmallest type-3 sections (fast key-test targets):")
    for name, so, size, slot, digest in vectors[:3]:
        print(f"  {name}: stored_off={so:#x} size={size:#x}")
        print(f"    slot   = {slot}")
        print(f"    digest = {digest}")


if __name__ == "__main__":
    main()
