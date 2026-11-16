#!/usr/bin/env python3
"""Quickly interpret a 1 KB memory block read from the camera (or any raw blob).

Given the saved reply/payload from a `0x5c` block read, report what it looks like
so we can decide the next read fast: entropy (random/encrypted vs structured),
all-zero/0xFF flags, printable strings, and candidate 32-bit little-endian
pointers grouped by the MN103 memory regions (flash ~0x40000000, RAM ~0x70000000,
high ~0x80000000). Prints the first words so a reset/vector table is obvious.

Read-only, offline, stdlib only.

Usage:
  C:\\Python314\\python -I tools\\analyze_block.py analysis\\service_reads\\block_0x40000000_*.reply.bin
  C:\\Python314\\python -I tools\\analyze_block.py <file> [--base 0x40000000]
"""
import argparse
import math
import struct
import sys
from collections import Counter

# 1030-byte 0x5c reply frame: header 01 00 FF 05, [4:1028]=1024 data, cksum, term.
BLOCK_FRAME_LEN = 1030


def extract_payload(raw):
    if len(raw) == BLOCK_FRAME_LEN and raw[0] == 0x01 and raw[1:3] == b"\x00\xff":
        return raw[4:1028], "0x5c reply frame (1024 data bytes extracted)"
    if len(raw) == 1024:
        return raw, "raw 1024-byte payload"
    return raw, f"raw blob ({len(raw)} bytes)"


def entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def strings(data, minlen=4):
    out, cur = [], []
    for b in data:
        if 0x20 <= b < 0x7F:
            cur.append(chr(b))
        else:
            if len(cur) >= minlen:
                out.append("".join(cur))
            cur = []
    if len(cur) >= minlen:
        out.append("".join(cur))
    return out


REGIONS = [
    ("flash 0x40000000-0x41FFFFFF", 0x40000000, 0x42000000),
    ("RAM 0x70000000-0x7FFFFFFF", 0x70000000, 0x80000000),
    ("high 0x80000000-0x8FFFFFFF", 0x80000000, 0x90000000),
    ("low <0x00010000", 0x0, 0x10000),
]


def pointers(data, base):
    hits = {name: [] for name, _, _ in REGIONS}
    for i in range(0, len(data) - 3, 4):
        v = struct.unpack_from("<I", data, i)[0]
        for name, lo, hi in REGIONS:
            if lo <= v < hi:
                hits[name].append((base + i if base is not None else i, v))
                break
    return hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--base", default=None, help="the address this block was read from, e.g. 0x40000000")
    args = ap.parse_args()
    base = int(args.base, 0) if args.base else None

    raw = open(args.file, "rb").read()
    data, kind = extract_payload(raw)
    print(f"{args.file}: {kind}")
    if base is not None:
        print(f"assumed load address: 0x{base:08X}")

    e = entropy(data)
    z = data.count(0)
    f = data.count(0xFF)
    print(f"\nentropy {e:.2f} bits/byte  ({'~random/encrypted' if e > 7.5 else 'structured/plausible code-or-data' if e < 6.5 else 'mixed'})")
    print(f"zero bytes {z}/{len(data)} ({100*z//max(len(data),1)}%), 0xFF bytes {f}/{len(data)}")
    if z == len(data):
        print("  -> ALL ZERO (valid read of blank memory, or unmapped-reads-as-zero)")
    if f == len(data):
        print("  -> ALL 0xFF (blank flash)")

    print("\nfirst 16 words (LE), eyeball for a vector/pointer table:")
    for i in range(0, 64, 16):
        words = [f"{struct.unpack_from('<I', data, i+j)[0]:08x}" for j in range(0, 16, 4) if i + j + 4 <= len(data)]
        addr = f"0x{base+i:08X}" if base is not None else f"+0x{i:03x}"
        print(f"  {addr}: {' '.join(words)}")

    ss = strings(data)
    print(f"\nprintable strings (>=4 chars): {len(ss)}")
    for s in ss[:20]:
        print(f"  {s!r}")

    print("\ncandidate 32-bit LE pointers by region:")
    hits = pointers(data, base)
    any_ptr = False
    for name, _, _ in REGIONS:
        lst = hits[name]
        if lst:
            any_ptr = True
            sample = ", ".join(f"{v:#010x}@{off:#x}" for off, v in lst[:5])
            print(f"  {name}: {len(lst)} — {sample}{' ...' if len(lst) > 5 else ''}")
    if not any_ptr:
        print("  none in the known regions (if this block is still high-entropy, it may be encrypted/compressed)")

    print("\nreading: "
          + ("looks ENCRYPTED/random — a valid read but the region may be ciphertext; " if e > 7.5
             else "looks like real structured code/data — good; " if e < 6.5
             else "mixed content; ")
          + ("pointers into RAM/flash suggest real code — follow them for the next reads."
             if any_ptr else "no obvious pointers yet."))


if __name__ == "__main__":
    main()
