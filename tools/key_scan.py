#!/usr/bin/env python3
"""Slide a 16-byte window over a RAM dump and test each position as the GX8 AES key.

Reuses the VALIDATED AES core and section/oracle logic from key_test.py (same dir),
so we never re-implement crypto. The firmware's resident key is a plain 16-byte
value somewhere in the dumped RAM; this finds it by testing every window.

Two-tier verify per candidate, built around the research-expected scheme
(5-round AES-128-CBC, slot as IV):
  1. FAST pre-filter: decrypt ONLY loader1's first 16-byte block (1 AES op) and
     reject if the plaintext looks random (too many distinct bytes). Real loader
     plaintext (e.g. an ARM vector table) has repeats/zeros and survives.
  2. QUICK verify: on a survivor, decrypt all of loader1 (4 KB) and check its
     SHA-256 == the stored digest.
  3. CONFIRM: on a SHA hit, run key_test.try_key (full cipher matrix) + the
     eep_ow_a/eep_ow_b same-plaintext cross-check before declaring success.

The fast path ASSUMES 5-round CBC + slot IV (strongly indicated for GM1/GM5/GX8).
If a fast scan finds nothing, re-scan the likely region with --full, which runs
the full cipher matrix (key_test.try_key) on every candidate and makes NO scheme
assumption (slower; use on a targeted --region).

This tool does NOT touch the camera. It only reads a local dump + the firmware .bin.

Usage:
  C:\\Python314\\python -I tools\\key_scan.py --selftest
  C:\\Python314\\python -I tools\\key_scan.py --dump analysis\\gx8_dump.bin \\
      --bin firmware\\extracted\\GX8__V22\\GX8__V22.bin
  ... --stride 4 --region 0x0:0x100000 --max-distinct 13 --full
"""
import argparse
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import key_test as K  # validated AES + load_sections + try_key + confirm + selftest

DEFAULT_ROUNDS = 5
DEFAULT_STRIDE = 4
DEFAULT_MAX_DISTINCT = 13  # keep (full-verify) candidates whose loader1 block0 has <= this many distinct bytes


def encrypt_cbc(data, key, rounds, iv):
    """CBC encrypt (selftest only) using key_test's validated block cipher."""
    rk = K._key_expansion(key, rounds)
    out = bytearray()
    prev = iv
    for i in range(0, len(data) - len(data) % 16, 16):
        pt = data[i:i + 16]
        x = bytes(pt[j] ^ prev[j] for j in range(16))
        ct = K.aes_encrypt_block(x, rk, rounds)
        out += ct
        prev = ct
    return bytes(out)


def filter_p0(cand, c0, slot, rounds, max_distinct):
    """Fast gate: decrypt loader1's first CBC block with cand; keep if non-random.

    Returns True if the candidate should proceed to full verify.
    """
    rk = K._key_expansion(cand, rounds)
    dec = K.aes_decrypt_block(c0, rk, rounds)
    p0 = bytes(dec[j] ^ slot[j] for j in range(16))
    return len(set(p0)) <= max_distinct


def quick_verify(sec, cand, rounds):
    """Decrypt all of loader1 with cand under 5-round CBC + slot IV; SHA must match."""
    stored, slot, digest = sec["stored"], sec["slot"], sec["digest"]
    pt = K.decrypt_cbc(stored, cand, rounds, slot)
    return hashlib.sha256(pt).hexdigest() == digest


def scan(dump, secs, stride, rounds, max_distinct, full, region):
    loader = secs.get("loader1")
    if not loader:
        raise SystemExit("loader1 section not found in the firmware .bin")
    c0 = loader["stored"][:16]
    slot = loader["slot"]
    lo, hi = region
    hi = min(hi, len(dump) - 16)
    if lo > hi:
        raise SystemExit(f"empty scan region 0x{lo:x}..0x{hi:x} (dump is {len(dump)} bytes)")
    tested = full_checks = filtered = skipped = 0
    off = lo
    while off <= hi:
        cand = dump[off:off + 16]
        if cand.count(cand[0]) == 16:  # all-same-byte: not a real key
            skipped += 1
            off += stride
            continue
        tested += 1
        proceed = True
        if not full:
            proceed = filter_p0(cand, c0, slot, rounds, max_distinct)
        if proceed:
            full_checks += 1
            hit = False
            if full:
                res = K.try_key(loader, cand)  # full matrix, no scheme assumption
                if res:
                    mode, rnds, ivs = res
                    hit = True
            else:
                if quick_verify(loader, cand, rounds):
                    res = K.try_key(loader, cand)  # reconfirm + identify exact scheme
                    mode, rnds, ivs = res if res else ("CBC", rounds, "slot-iv")
                    hit = True
            if hit:
                conf = K.confirm(secs, cand, mode, rnds, ivs)
                print(f"\n*** KEY FOUND at dump offset 0x{off:x} ***")
                print(f"    key    = {cand.hex()}")
                print(f"    scheme = AES-128 {mode}, {rnds} rounds, IV/nonce={ivs}")
                print(f"    loader1 SHA-256 oracle: MATCH")
                print(f"    {conf}")
                return cand, off
        else:
            filtered += 1
        if tested % 200000 == 0:
            print(f"  ... {tested} candidates @ 0x{off:x}  (full-verified {full_checks}, filtered {filtered})")
        off += stride
    print(
        f"\nNo key found. Scanned {tested} candidates "
        f"(full-verified {full_checks}, pre-filtered {filtered}, skipped {skipped})."
    )
    return None


def parse_region(text, dump_len):
    if not text:
        return (0, dump_len)
    a, _, b = text.partition(":")
    lo = int(a, 0) if a else 0
    hi = int(b, 0) if b else dump_len
    return (lo, hi)


def run_selftest():
    K.selftest()  # validates the AES core (FIPS-197 + 5-round round-trip)
    key = bytes.fromhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0")
    # Build synthetic sections encrypted with the known key (5-round CBC, slot IV).
    def make(name, plaintext, slot):
        stored = encrypt_cbc(plaintext, key, DEFAULT_ROUNDS, slot)
        return {"stored": stored, "slot": slot,
                "digest": hashlib.sha256(plaintext).hexdigest()}
    # loader1-like plaintext: an ARM vector table + code (structured -> passes filter)
    l1 = (bytes.fromhex("120000ea050000ea040000ea090000ea") + bytes(240)) * 16  # 4096 B
    shared = bytes(range(256)) * 72  # 18432 B, same plaintext for both eep_ow
    secs = {
        "loader1": make("loader1", l1[:4096], bytes.fromhex("e120bb7c785672120b48947cf8b9ff06")),
        "eep_ow_a": make("eep_ow_a", shared[:0x4800], bytes.fromhex("171a08cf00112233445566778899aabb")),
        "eep_ow_b": make("eep_ow_b", shared[:0x4800], bytes.fromhex("c4ea284600112233445566778899aabb")),
    }
    # Plant the key in a random buffer at a known offset; confirm the scan finds it.
    import os as _os
    planted = 0x3a4c
    buf = bytearray(_os.urandom(0x8000))
    buf[planted:planted + 16] = key
    print(f"\n[selftest] planted key at dump offset 0x{planted:x}; scanning...")
    found = scan(bytes(buf), secs, DEFAULT_STRIDE, DEFAULT_ROUNDS,
                 DEFAULT_MAX_DISTINCT, full=False, region=(0, len(buf)))
    if not found or found[1] != planted:
        raise SystemExit("SELFTEST FAILED: scanner did not recover the planted key")
    # Negative control: a buffer with NO key must report nothing.
    neg = scan(bytes(_os.urandom(0x2000)), secs, DEFAULT_STRIDE, DEFAULT_ROUNDS,
               DEFAULT_MAX_DISTINCT, full=False, region=(0, 0x2000))
    if neg is not None:
        raise SystemExit("SELFTEST FAILED: scanner reported a false key on random data")
    # Also confirm --full mode finds it (no scheme assumption / no filter), on a
    # small region around the planted key so the full-matrix pass stays quick.
    full_found = scan(bytes(buf), secs, DEFAULT_STRIDE, DEFAULT_ROUNDS,
                      DEFAULT_MAX_DISTINCT, full=True, region=(planted - 0x80, planted + 0x80))
    if not full_found or full_found[1] != planted:
        raise SystemExit("SELFTEST FAILED: --full mode did not recover the planted key")
    print("\nSELFTEST PASSED: scanner recovers a planted key (fast + full), rejects random.")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Scan a RAM dump for the GX8 firmware AES key.")
    ap.add_argument("--selftest", action="store_true", help="Positive/negative control; run this first.")
    ap.add_argument("--dump", help="RAM dump file to scan.")
    ap.add_argument("--bin", default="firmware/extracted/GX8__V22/GX8__V22.bin",
                    help="Firmware .bin providing the loader1/eep_ow oracles.")
    ap.add_argument("--stride", type=lambda v: int(v, 0), default=DEFAULT_STRIDE,
                    help="Byte step between candidate windows (default 4).")
    ap.add_argument("--rounds", type=int, default=DEFAULT_ROUNDS, help="AES rounds for the fast path (default 5).")
    ap.add_argument("--max-distinct", type=int, default=DEFAULT_MAX_DISTINCT,
                    help="Fast-filter threshold: keep candidates whose loader1 block0 has <= N distinct bytes (default 13). Lower = faster/riskier.")
    ap.add_argument("--full", action="store_true",
                    help="No pre-filter and no scheme assumption: full cipher matrix per candidate (slow; use with --region).")
    ap.add_argument("--region", help="Hex offset range into the dump, START:END (e.g. 0x0:0x100000).")
    args = ap.parse_args(argv)

    if args.selftest:
        run_selftest()
        return 0
    if not args.dump:
        ap.error("--dump is required (or use --selftest)")
    if args.stride <= 0:
        ap.error("--stride must be positive")

    K.selftest()
    dump = open(args.dump, "rb").read()
    secs = K.load_sections(args.bin)
    region = parse_region(args.region, len(dump))
    print(f"Scanning {args.dump} ({len(dump):,} bytes), region 0x{region[0]:x}..0x{min(region[1], len(dump)):x}, "
          f"stride {args.stride}, {'FULL matrix' if args.full else f'fast 5-round CBC (max-distinct {args.max_distinct})'}.")
    found = scan(dump, secs, args.stride, args.rounds, args.max_distinct, args.full, region)
    return 0 if found else 1


if __name__ == "__main__":
    sys.exit(main())
