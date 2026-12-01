#!/usr/bin/env python3
"""Validate a candidate AES key against the GX8 firmware's encrypted sections.

Offline, read-only analysis of a firmware file the user owns. Given a 16-byte
candidate key (to be recovered from the camera's RAM later), try a matrix of
cipher modes / round counts / IV schemes on an encrypted section's stored bytes
and check whether the decrypted result's SHA-256 matches the section's stored
digest. A match identifies both the key and the cipher.

Pure standard library. Includes a self-test against the FIPS-197 AES-128 vector
so we KNOW the AES is correct before trusting a result. A sibling camera used a
reduced 5-round AES, so the AES core takes a configurable round count.

Usage:
  C:\\Python314\\python -I tools\\key_test.py --selftest
  C:\\Python314\\python -I tools\\key_test.py --key <32 hex chars>
  C:\\Python314\\python -I tools\\key_test.py --keyfile candidates.txt
"""
import argparse
import hashlib
import struct
import sys

# ---------------------------------------------------------------- AES core ----
SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16")
INV_SBOX = bytearray(256)
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
        0x6c, 0xd8, 0xab, 0x4d]


def _xtime(a):
    a <<= 1
    if a & 0x100:
        a ^= 0x11b
    return a & 0xFF


def _mul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        b >>= 1
        a = _xtime(a)
    return r


def _key_expansion(key, rounds):
    """Return (rounds+1) 16-byte round keys as a list of 4x4 column-major states."""
    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    total = 4 * (rounds + 1)
    for i in range(4, total):
        temp = list(words[i - 1])
        if i % 4 == 0:
            temp = temp[1:] + temp[:1]                 # RotWord
            temp = [SBOX[b] for b in temp]             # SubWord
            temp[0] ^= RCON[i // 4 - 1]
        words.append([words[i - 4][j] ^ temp[j] for j in range(4)])
    keys = []
    for r in range(rounds + 1):
        keys.append(bytes(words[4 * r + c][row] for c in range(4) for row in range(4)))
    return keys


def _add_round_key(s, k):
    return bytes(s[i] ^ k[i] for i in range(16))


def _sub_bytes(s, box):
    return bytes(box[b] for b in s)


def _shift_rows(s, inv=False):
    # state is column-major: index = col*4 + row
    out = bytearray(16)
    for row in range(4):
        for col in range(4):
            src = (col - row) % 4 if inv else (col + row) % 4
            out[col * 4 + row] = s[src * 4 + row]
    return bytes(out)


def _mix_columns(s, inv=False):
    out = bytearray(16)
    for c in range(4):
        col = s[c * 4:c * 4 + 4]
        if inv:
            out[c * 4 + 0] = _mul(col[0], 14) ^ _mul(col[1], 11) ^ _mul(col[2], 13) ^ _mul(col[3], 9)
            out[c * 4 + 1] = _mul(col[0], 9) ^ _mul(col[1], 14) ^ _mul(col[2], 11) ^ _mul(col[3], 13)
            out[c * 4 + 2] = _mul(col[0], 13) ^ _mul(col[1], 9) ^ _mul(col[2], 14) ^ _mul(col[3], 11)
            out[c * 4 + 3] = _mul(col[0], 11) ^ _mul(col[1], 13) ^ _mul(col[2], 9) ^ _mul(col[3], 14)
        else:
            out[c * 4 + 0] = _xtime(col[0]) ^ (_xtime(col[1]) ^ col[1]) ^ col[2] ^ col[3]
            out[c * 4 + 1] = col[0] ^ _xtime(col[1]) ^ (_xtime(col[2]) ^ col[2]) ^ col[3]
            out[c * 4 + 2] = col[0] ^ col[1] ^ _xtime(col[2]) ^ (_xtime(col[3]) ^ col[3])
            out[c * 4 + 3] = (_xtime(col[0]) ^ col[0]) ^ col[1] ^ col[2] ^ _xtime(col[3])
    return bytes(out)


def aes_encrypt_block(block, round_keys, rounds):
    s = _add_round_key(block, round_keys[0])
    for r in range(1, rounds):
        s = _sub_bytes(s, SBOX)
        s = _shift_rows(s)
        s = _mix_columns(s)
        s = _add_round_key(s, round_keys[r])
    s = _sub_bytes(s, SBOX)
    s = _shift_rows(s)
    s = _add_round_key(s, round_keys[rounds])
    return s


def aes_decrypt_block(block, round_keys, rounds):
    s = _add_round_key(block, round_keys[rounds])
    s = _shift_rows(s, inv=True)
    s = _sub_bytes(s, INV_SBOX)
    for r in range(rounds - 1, 0, -1):
        s = _add_round_key(s, round_keys[r])
        s = _mix_columns(s, inv=True)
        s = _shift_rows(s, inv=True)
        s = _sub_bytes(s, INV_SBOX)
    s = _add_round_key(s, round_keys[0])
    return s


# ---------------------------------------------------------------- modes -------
def decrypt_ecb(data, key, rounds):
    rk = _key_expansion(key, rounds)
    return b"".join(aes_decrypt_block(data[i:i + 16], rk, rounds) for i in range(0, len(data) - len(data) % 16, 16))


def decrypt_cbc(data, key, rounds, iv):
    rk = _key_expansion(key, rounds)
    out = bytearray()
    prev = iv
    for i in range(0, len(data) - len(data) % 16, 16):
        ct = data[i:i + 16]
        pt = aes_decrypt_block(ct, rk, rounds)
        out += bytes(pt[j] ^ prev[j] for j in range(16))
        prev = ct
    return bytes(out)


def decrypt_ctr(data, key, rounds, nonce12):
    rk = _key_expansion(key, rounds)
    out = bytearray()
    blocks = (len(data) + 15) // 16
    for b in range(blocks):
        counter = nonce12 + struct.pack(">I", b)
        ks = aes_encrypt_block(counter, rk, rounds)
        chunk = data[b * 16:b * 16 + 16]
        out += bytes(chunk[j] ^ ks[j] for j in range(len(chunk)))
    return bytes(out)


# ---------------------------------------------------------------- self test ---
def selftest():
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    expect = "69c4e0d86a7b0430d8cdb78070b4c55a"
    rk = _key_expansion(key, 10)
    ct = aes_encrypt_block(pt, rk, 10)
    if ct.hex() != expect:
        raise SystemExit(f"AES SELF-TEST FAILED: got {ct.hex()}, expected {expect}")
    if aes_decrypt_block(ct, rk, 10) != pt:
        raise SystemExit("AES SELF-TEST FAILED: 10-round decrypt did not round-trip")
    # 5-round round-trip
    rk5 = _key_expansion(key, 5)
    ct5 = aes_encrypt_block(pt, rk5, 5)
    if aes_decrypt_block(ct5, rk5, 5) != pt:
        raise SystemExit("AES SELF-TEST FAILED: 5-round did not round-trip")
    print("AES self-test PASSED (FIPS-197 10-round vector + 5-round round-trip).")


# ---------------------------------------------------------------- firmware ----
DIR_COUNT_OFF, DIR_START, ENTRY, DEFAULT_COUNT, LEADIN = 0x2E8, 0x2EC, 0x5C, 23, 0x200


def load_sections(path):
    data = open(path, "rb").read()
    count = struct.unpack_from("<I", data, DIR_COUNT_OFF)[0]
    if not (1 <= count <= 64):
        count = DEFAULT_COUNT
    secs = {}
    for i in range(count):
        ent = data[DIR_START + i * ENTRY:DIR_START + (i + 1) * ENTRY]
        name = ent[:12].split(b"\x00")[0].decode("latin-1")
        off, size, aux, typ = struct.unpack_from("<IIII", ent, 12)
        if typ == 3:
            secs[name] = {
                "stored": data[off + LEADIN:off + LEADIN + size],
                "slot": ent[60:76], "digest": ent[28:60].hex(),
            }
    return secs


def iv_schemes(slot):
    return [("slot-iv", slot), ("zero-iv", b"\x00" * 16)]


def try_key(sec, key):
    """Return (mode, rounds, iv-scheme) if a scheme decrypts sec to its digest, else None."""
    stored, slot, digest = sec["stored"], sec["slot"], sec["digest"]
    for rounds in (10, 5):
        for name, iv in iv_schemes(slot):
            if hashlib.sha256(decrypt_cbc(stored, key, rounds, iv)).hexdigest() == digest:
                return ("CBC", rounds, name)
            if hashlib.sha256(decrypt_ecb(stored, key, rounds)).hexdigest() == digest:
                return ("ECB", rounds, "n/a")
        if hashlib.sha256(decrypt_ctr(stored, key, rounds, slot[:12])).hexdigest() == digest:
            return ("CTR", rounds, "slot-nonce12")
        if hashlib.sha256(decrypt_ctr(stored, key, rounds, b"\x00" * 12)).hexdigest() == digest:
            return ("CTR", rounds, "zero-nonce")
    return None


def confirm(secs, key, mode, rounds, ivscheme):
    """Cross-check eep_ow_a and eep_ow_b decrypt to the same plaintext under the scheme."""
    a, b = secs.get("eep_ow_a"), secs.get("eep_ow_b")
    if not (a and b):
        return "eep_ow cross-check unavailable"
    def dec(sec):
        if mode == "CBC":
            iv = sec["slot"] if ivscheme == "slot-iv" else b"\x00" * 16
            return decrypt_cbc(sec["stored"], key, rounds, iv)
        if mode == "ECB":
            return decrypt_ecb(sec["stored"], key, rounds)
        nonce = sec["slot"][:12] if ivscheme == "slot-nonce12" else b"\x00" * 12
        return decrypt_ctr(sec["stored"], key, rounds, nonce)
    pa, pb = dec(a), dec(b)
    same = pa == pb
    hashok = hashlib.sha256(pa).hexdigest() == a["digest"]
    return f"eep_ow cross-check: same-plaintext={same}, digest-match={hashok}"


def main():
    ap = argparse.ArgumentParser(description="Validate a candidate AES key against GX8 firmware sections.")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--selftest", action="store_true")
    g.add_argument("--key", help="one candidate key, 32 hex chars")
    g.add_argument("--keyfile", help="file of candidate keys, one hex per line")
    ap.add_argument("--bin", default="firmware/extracted/GX8__V22/GX8__V22.bin")
    ap.add_argument("--section", default="loader1", help="primary test section")
    args = ap.parse_args()

    selftest()  # always runs; aborts on a broken AES
    if args.selftest:
        return 0

    keys = []
    if args.key:
        keys = [args.key.strip()]
    else:
        for line in open(args.keyfile):
            line = line.strip()
            if line and not line.startswith("#"):
                keys.append(line)

    secs = load_sections(args.bin)
    if args.section not in secs:
        raise SystemExit(f"section {args.section} not found (type-3 names: {', '.join(secs)})")
    sec = secs[args.section]
    print(f"Testing {len(keys)} candidate key(s) against {args.section} "
          f"({len(sec['stored'])} bytes, digest {sec['digest'][:16]}...)")

    for k in keys:
        try:
            key = bytes.fromhex(k)
        except ValueError:
            print(f"  {k!r}: not valid hex, skipped")
            continue
        if len(key) != 16:
            print(f"  {k}: not 16 bytes, skipped")
            continue
        hit = try_key(sec, key)
        if hit:
            mode, rounds, ivs = hit
            print(f"\n*** MATCH *** key {k}")
            print(f"    cipher: AES-128 {mode}, {rounds} rounds, IV/nonce={ivs}")
            print(f"    {confirm(secs, key, mode, rounds, ivs)}")
            return 0
        print(f"  {k}: no match across the matrix")
    print("\nNo candidate matched.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
