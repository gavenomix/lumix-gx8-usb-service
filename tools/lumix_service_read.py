#!/usr/bin/env python3
"""Read-only sweeps on the GX8 vendor USB service interface.

The camera is a DMC-GX8 the operator owns (service mode enumerates as
04da:2370). Three reads are available. Two are word sweeps. The third
is a single absolute 1 KB block read.

The default sweep reads the settings area: sixteen reads of indices
0x3F80..0x3F8F, area 0x20, opcode 0x38. Each reply contributes two data
bytes. Concatenated, they are a 32-byte identity/settings block. That
confirms the USB pipeline without writing program memory or RAM.

The other sweep is a program-relative word read, opcode 0x70, indices
0..31. Each reply contributes two data bytes. Concatenated, they are a
64-byte block. Select it with --program. That mode is dry-run only:
--program combined with --send is refused, because opcode 0x70 wedges
this DMC-GX8. The opcode stays in the allow-list so the dry-run can
still build the frames.

The block read is opcode 0x5C: one 1030-byte request, one 1024-byte
payload, at a single 1024-aligned address. Select it with --block and
--addr. It is one read, not a loop and not a stream.

Default mode is a dry run. It builds the request frames, prints them,
and sends nothing. Pass --send to perform the identify or block reads.
--program --send is refused and does not open the device.

The write opcode is 0x9C. It uses the same 16-byte length and the same
first byte (0x08) as the word reads, so size and byte[0] cannot tell
them apart. Only byte[3] can. This file never builds a frame with
byte[3] equal to 0x9C, and assert_read_only() rejects that opcode
before every bulk OUT. The same guard covers the 1030-byte block frame:
it checks byte[3], the per-opcode frame shape, and the checksum at the
second-to-last byte.

Run (dry run, identify, sends nothing):
    C:\\Python314\\python -I tools\\lumix_service_read.py
Run (dry run, program, sends nothing):
    C:\\Python314\\python -I tools\\lumix_service_read.py --program
Run (dry run, one block, sends nothing):
    C:\\Python314\\python -I tools\\lumix_service_read.py --block --addr 0x40000000
Run (sixteen identify word-reads):
    C:\\Python314\\python -I tools\\lumix_service_read.py --send
    C:\\Python314\\python -I tools\\lumix_service_read.py --send --out identity.bin
Run (one 1 KB block read):
    C:\\Python314\\python -I tools\\lumix_service_read.py --block --addr 0x40000000 --send
    C:\\Python314\\python -I tools\\lumix_service_read.py --block --addr 0x40000000 --send --out block.bin
    A block send always stores the raw request and raw reply under
    analysis\\service_reads\\ with the address and a UTC timestamp, and
    never overwrites those files. --out is an extra copy of the 1024-byte
    payload after a fully valid reply, and is refused if that file exists.
"""

import argparse
import math
import os
import sys
import time
from datetime import datetime, timezone

PYLIBS = os.environ.get(
    "LUMIX_PYLIBS",
    r"C:\Users\rapto\AppData\Local\Temp\claude\e0a57fa50c2e4cbd\444d5ca7-635a-4324-b1d0-ed14a9b6aa4d\scratchpad\pylibs",
)
if PYLIBS and PYLIBS not in sys.path:
    sys.path.insert(0, PYLIBS)

import usb.backend.libusb1
import usb.core
import usb.util
try:
    import libusb_package
except ImportError:
    libusb_package = None

VID = 0x04DA
PID = 0x2370
EP_OUT = 0x01
EP_IN = 0x82
TIMEOUT_MS = 1500

# Pause between the request OUT and the direction change. Do not shorten it.
# A shortened pause is the one documented way this transport has frozen a body.
SETTLE_S = 0.1

# Identify window. Sixteen words, fixed area, nothing outside this range.
IDENTIFY_AREA = 0x20
IDENTIFY_FIRST = 0x3F80
IDENTIFY_LAST = 0x3F8F  # inclusive

# Byte[3] values a bulk OUT is allowed to carry. This file builds 0x38
# (settings word read), 0x70 (program-relative word read), and 0x5C
# (one absolute 1 KB block read). The write opcode is intentionally absent.
READ_OPCODES = frozenset({0x38, 0x70, 0x5C})

REQUEST_KIND = 0x08
OPCODE_SETTINGS_WORD_READ = 0x38
OPCODE_PROGRAM_WORD_READ = 0x70
REPLY_STATUS = 0x36

# Absolute block read. Kind 0x01, opcode 0x5C, reply status 0x05.
# The frame is 1030 bytes: 4-byte header, two u32 addresses, zero fill
# through byte 1027, checksum at byte 1028, terminator at byte 1029.
OPCODE_BLOCK_READ = 0x5C
BLOCK_KIND = 0x01
BLOCK_REPLY_STATUS = 0x05
BLOCK_DATA_LEN = 1024
BLOCK_FRAME_LEN = 1030
BLOCK_ADDR_LIMIT = 0xFFFFFC00  # exclusive; keeps start+1024 inside a u32

# Program-relative window. Thirty-two words, indices 0..31 inclusive.
PROGRAM_INDEX_COUNT = 32

# Host-side evidence for a block exchange. Script-relative so the folder
# does not depend on the process working directory.
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EVIDENCE_DIR = os.path.join(REPO_ROOT, "analysis", "service_reads")


def frame_checksum(frame):
    """Sum of every byte except byte[0] and the last two bytes, low 8 bits."""
    return sum(frame[1:-2]) & 0xFF


def _header_mismatches(frame, kind):
    """Byte[0..2] problems for a frame whose length was already checked."""
    problems = []
    if frame[0] != kind:
        problems.append(f"byte[0] 0x{frame[0]:02X} != 0x{kind:02X}")
    if frame[1] != 0x00:
        problems.append(f"byte[1] 0x{frame[1]:02X} != 0x00")
    if frame[2] != 0xFF:
        problems.append(f"byte[2] 0x{frame[2]:02X} != 0xFF")
    return problems


def assert_frame_shape(frame, opcode):
    """Require the exact per-opcode layout. Called only from assert_read_only.

    A mismatch raises SystemExit. Length is checked before any later index
    so a short frame cannot raise IndexError instead of the refusal.
    """
    problems = []
    if opcode == OPCODE_SETTINGS_WORD_READ:
        if len(frame) != 16:
            problems.append(f"length {len(frame)} != 16")
        else:
            problems.extend(_header_mismatches(frame, REQUEST_KIND))
            if frame[6] != IDENTIFY_AREA:
                problems.append(
                    f"byte[6] 0x{frame[6]:02X} != area 0x{IDENTIFY_AREA:02X}"
                )
            if frame[15] != 0x00:
                problems.append(f"byte[15] 0x{frame[15]:02X} != 0x00")
    elif opcode == OPCODE_PROGRAM_WORD_READ:
        if len(frame) != 16:
            problems.append(f"length {len(frame)} != 16")
        else:
            problems.extend(_header_mismatches(frame, REQUEST_KIND))
            if frame[15] != 0x00:
                problems.append(f"byte[15] 0x{frame[15]:02X} != 0x00")
    elif opcode == OPCODE_BLOCK_READ:
        if len(frame) != BLOCK_FRAME_LEN:
            problems.append(f"length {len(frame)} != {BLOCK_FRAME_LEN}")
        else:
            problems.extend(_header_mismatches(frame, BLOCK_KIND))
            start = int.from_bytes(frame[4:8], "little")
            end = int.from_bytes(frame[8:12], "little")
            if end == start:
                # Zero-length probe: the window is empty so NO memory is read.
                # Pinned to start==0 so it can never be a disguised real read.
                if start != 0:
                    problems.append(
                        f"zero-length probe requires start 0x{start:08X} == 0"
                    )
            else:
                if start % 1024 != 0:
                    problems.append(f"start 0x{start:08X} is not 1024-aligned")
                expected_end = start + BLOCK_DATA_LEN
                if end != expected_end:
                    problems.append(
                        f"end 0x{end:08X} != start+1024 (0x{expected_end:08X})"
                    )
            if frame[1029] != 0x00:
                problems.append(f"byte[1029] 0x{frame[1029]:02X} != 0x00")
    else:
        problems.append("no frame shape is defined for this opcode")
    if problems:
        raise SystemExit(
            f"REFUSED: opcode 0x{opcode:02X} frame shape mismatch: "
            + "; ".join(problems)
            + "."
        )


def assert_read_only(frame):
    """Refuse the bulk OUT unless the frame is a known read with a valid checksum.

    Called immediately before every bulk OUT, and also by the builders.
    A 16-byte frame whose first byte is 0x08 is NOT enough to call it a
    read: the write uses that same shape. The opcode byte is the only
    distinction, so it is checked on its own, and the write opcode is
    rejected by name before the allow-list.

    Opcode 0x70 stays allow-listed so the dry-run can build those frames.
    main() refuses --program --send before the device is opened.

    After the opcode check, the frame must match that opcode's shape
    (length, header, terminator, and for 0x5C the 1024-byte address
    window). The checksum is frame[-2] and is checked last.
    """
    if frame is None or len(frame) < 4:
        raise SystemExit("REFUSED: frame is too short to send.")
    opcode = frame[3]
    if opcode == 0x9C:
        raise SystemExit("REFUSED: opcode 0x9C is the write and is never sent.")
    if opcode not in READ_OPCODES:
        raise SystemExit(
            f"REFUSED: opcode 0x{opcode:02X} is not an allow-listed read "
            "(0x38, 0x70, 0x5C)."
        )
    assert_frame_shape(frame, opcode)
    expected = frame_checksum(frame)
    actual = frame[-2]
    if actual != expected:
        raise SystemExit(
            f"REFUSED: checksum byte 0x{actual:02X} != calculated 0x{expected:02X}."
        )


def build_settings_word_read(index):
    """Build one 16-byte 0x38 request. The opcode is fixed; it is not a parameter.

    Layout: [0]=0x08, [1]=0x00, [2]=0xFF, [3]=0x38, [4:6]=index u16 LE,
    [6]=area 0x20, [7:14]=0, [14]=checksum, [15]=0x00.
    """
    if not IDENTIFY_FIRST <= index <= IDENTIFY_LAST:
        raise ValueError(
            f"index 0x{index:04X} is outside 0x{IDENTIFY_FIRST:04X}..0x{IDENTIFY_LAST:04X}"
        )
    frame = bytearray(16)
    frame[0] = REQUEST_KIND
    frame[1] = 0x00
    frame[2] = 0xFF
    frame[3] = OPCODE_SETTINGS_WORD_READ
    frame[4] = index & 0xFF
    frame[5] = (index >> 8) & 0xFF
    frame[6] = IDENTIFY_AREA
    # [7:14] stay zero. [14] is the checksum, [15] the terminator.
    frame[14] = frame_checksum(frame)
    frame[15] = 0x00
    assert_read_only(frame)
    return bytes(frame)


def identify_requests():
    """The sixteen identify frames, in index order from 0x3F80 through 0x3F8F."""
    return [build_settings_word_read(index) for index in range(IDENTIFY_FIRST, IDENTIFY_LAST + 1)]


def build_program_word_read(index):
    """Build one 16-byte 0x70 request. The opcode is fixed; it is not a parameter.

    Layout: [0]=0x08, [1]=0x00, [2]=0xFF, [3]=0x70, [4:8]=index u32 LE,
    [8:14]=0, [14]=checksum, [15]=0x00.
    """
    if not 0 <= index < PROGRAM_INDEX_COUNT:
        raise ValueError(f"index {index} is outside 0..31")
    frame = bytearray(16)
    frame[0] = REQUEST_KIND
    frame[1] = 0x00
    frame[2] = 0xFF
    frame[3] = OPCODE_PROGRAM_WORD_READ
    frame[4] = index & 0xFF
    frame[5] = (index >> 8) & 0xFF
    frame[6] = (index >> 16) & 0xFF
    frame[7] = (index >> 24) & 0xFF
    # [8:14] stay zero. [14] is the checksum, [15] the terminator.
    frame[14] = frame_checksum(frame)
    frame[15] = 0x00
    assert_read_only(frame)
    return bytes(frame)


def program_requests():
    """The thirty-two program-relative frames, indices 0 through 31."""
    return [build_program_word_read(index) for index in range(PROGRAM_INDEX_COUNT)]


def build_block_read(addr):
    """Build one 1030-byte 0x5C request. The opcode is fixed; it is not a parameter.

    Layout: [0]=0x01, [1]=0x00, [2]=0xFF, [3]=0x5C, [4:8]=start u32 LE,
    [8:12]=end u32 LE (start+1024), [12:1028]=0, [1028]=checksum, [1029]=0x00.
    addr must be 1024-aligned and satisfy 0 <= addr < 0xFFFFFC00.
    """
    if isinstance(addr, bool) or not isinstance(addr, int):
        raise ValueError(f"addr must be an int, got {type(addr).__name__}")
    if addr % 1024 != 0 or not 0 <= addr < BLOCK_ADDR_LIMIT:
        raise ValueError(
            f"addr {addr} must be 1024-aligned and satisfy "
            f"0 <= addr < 0x{BLOCK_ADDR_LIMIT:08X}"
        )
    frame = bytearray(BLOCK_FRAME_LEN)
    frame[0] = BLOCK_KIND
    frame[1] = 0x00
    frame[2] = 0xFF
    frame[3] = OPCODE_BLOCK_READ
    frame[4] = addr & 0xFF
    frame[5] = (addr >> 8) & 0xFF
    frame[6] = (addr >> 16) & 0xFF
    frame[7] = (addr >> 24) & 0xFF
    end = addr + BLOCK_DATA_LEN
    frame[8] = end & 0xFF
    frame[9] = (end >> 8) & 0xFF
    frame[10] = (end >> 16) & 0xFF
    frame[11] = (end >> 24) & 0xFF
    # [12:1028] stay zero. [1028] is the checksum, [1029] the terminator.
    frame[1028] = frame_checksum(frame)
    frame[1029] = 0x00
    assert_read_only(frame)
    return bytes(frame)


def build_block_probe_zero():
    """Build one 1030-byte 0x5C request with a ZERO-LENGTH window (start==end==0).

    This reads NO memory. Its only purpose is to learn whether the GX8's
    0x5C handler dispatches and replies at all -- the GX9 returned a proper
    success header to exactly this request -- without touching any address.
    The normal 1 KB read is build_block_read; this is strictly the empty probe.
    """
    frame = bytearray(BLOCK_FRAME_LEN)
    frame[0] = BLOCK_KIND
    frame[1] = 0x00
    frame[2] = 0xFF
    frame[3] = OPCODE_BLOCK_READ
    # [4:8] start = 0 and [8:12] end = 0 -> empty window, no memory is read.
    # [12:1028] stay zero. [1028] is the checksum, [1029] the terminator.
    frame[1028] = frame_checksum(frame)
    frame[1029] = 0x00
    assert_read_only(frame)
    return bytes(frame)


def hex_bytes(data):
    return " ".join(f"{byte:02x}" for byte in data)


def ascii_preview(data):
    """Printable ASCII 0x20..0x7E as itself; every other byte as '.'."""
    return "".join(chr(byte) if 0x20 <= byte <= 0x7E else "." for byte in data)


def validate_reply(reply):
    """Check one 0x36 word-read reply. Return a list of problems (empty means valid)."""
    problems = []
    if len(reply) != 16:
        problems.append(f"length {len(reply)} != 16")
        return problems
    if reply[0] != REQUEST_KIND:
        problems.append(f"byte[0] 0x{reply[0]:02X} != 0x08")
    if reply[1:3] != b"\x00\xff":
        problems.append(f"byte[1:3] {reply[1:3].hex()} != 00ff")
    if reply[3] != REPLY_STATUS:
        problems.append(f"byte[3] 0x{reply[3]:02X} != 0x36")
    if reply[6:14] != b"\x00" * 8:
        problems.append(f"byte[6:14] {reply[6:14].hex()} is not all zero")
    expected = frame_checksum(reply)
    if reply[14] != expected:
        problems.append(f"checksum 0x{reply[14]:02X} != calculated 0x{expected:02X}")
    if reply[15] != 0x00:
        problems.append(f"byte[15] 0x{reply[15]:02X} != 0x00")
    return problems


def validate_block_reply(reply):
    """Check one 0x5C block reply by structure only.

    Return a list of problems (empty means valid). The 1024 data bytes
    are not inspected: an all-zero payload is a legitimate read, and
    success does not depend on ASCII strings in the payload.
    """
    problems = []
    if len(reply) != BLOCK_FRAME_LEN:
        problems.append(f"length {len(reply)} != {BLOCK_FRAME_LEN}")
        return problems
    if reply[0] != BLOCK_KIND:
        problems.append(f"byte[0] 0x{reply[0]:02X} != 0x01")
    if reply[1:3] != b"\x00\xff":
        problems.append(f"byte[1:3] {reply[1:3].hex()} != 00ff")
    if reply[3] != BLOCK_REPLY_STATUS:
        problems.append(f"byte[3] 0x{reply[3]:02X} != 0x05")
    expected = frame_checksum(reply)
    if reply[1028] != expected:
        problems.append(f"checksum 0x{reply[1028]:02X} != calculated 0x{expected:02X}")
    if reply[1029] != 0x00:
        problems.append(f"byte[1029] 0x{reply[1029]:02X} != 0x00")
    return problems


def open_camera():
    """Open 04da:2370. No configuration change, no interface reset, no device reset."""
    if libusb_package is not None:
        backend = libusb_package.get_libusb1_backend()
    else:
        backend = usb.backend.libusb1.get_backend()
    if backend is None:
        print("libusb1 backend not found. Install libusb1 (Linux/macOS) or libusb-package (Windows).")
        sys.exit(1)
    dev = usb.core.find(idVendor=VID, idProduct=PID, backend=backend)
    if dev is None:
        print("Device 04da:2370 not found.")
        print("The camera must be in service mode, with WinUSB (Windows) or udev permissions (Linux).")
        sys.exit(1)
    if libusb_package is None:
        try:
            if dev.is_kernel_driver_active(0):
                dev.detach_kernel_driver(0)
        except (NotImplementedError, usb.core.USBError):
            pass
        usb.util.claim_interface(dev, 0)
    return dev


def reply_length(request):
    """Full reply-frame length for this read. Word reads are 16, block reads 1030."""
    opcode = request[3]
    if opcode == OPCODE_BLOCK_READ:
        return BLOCK_FRAME_LEN
    if opcode in (OPCODE_SETTINGS_WORD_READ, OPCODE_PROGRAM_WORD_READ):
        return 16
    raise RuntimeError(f"opcode 0x{opcode:02X} has no reply length")


def exchange(dev, request):
    """One read handshake. The only bulk OUT is the request, after the guard.

    Order is fixed:
      1. control OUT, wIndex 0
      2. bulk OUT the request on 0x01 (16 bytes for a word, 1030 for a block).
         dev.write() must return len(request). A short write raises here,
         before the pause and before any further control transfer or read.
      3. 100 ms pause
      4. control OUT, wIndex 1
      5. bulk IN 1 type byte on 0x82 (must equal request byte[0])
      6. control OUT, wIndex 1
      7. bulk IN the reply on 0x82 (16 bytes for a word, 1030 for a block)
    Timeout is 1500 ms. No retries. No reset.
    """
    assert_read_only(request)
    size = reply_length(request)
    # Bulk-IN bytes seen before a failure. Empty until the type-byte read.
    # On the success path the returned reply is only the second bulk IN.
    received = bytearray()
    try:
        dev.ctrl_transfer(0x40, 0, 0, 0, None, timeout=TIMEOUT_MS)
        written = dev.write(EP_OUT, request, timeout=TIMEOUT_MS)
        if written != len(request):
            raise RuntimeError(
                f"bulk OUT wrote {written} of {len(request)} bytes"
            )
        time.sleep(SETTLE_S)
        dev.ctrl_transfer(0x40, 0, 0, 1, None, timeout=TIMEOUT_MS)
        kind = bytes(dev.read(EP_IN, 1, timeout=TIMEOUT_MS))
        received.extend(kind)
        if len(kind) != 1 or kind[0] != request[0]:
            got = kind.hex() if kind else "empty"
            raise RuntimeError(
                f"type byte {got} != request byte[0] 0x{request[0]:02X}"
            )
        dev.ctrl_transfer(0x40, 0, 0, 1, None, timeout=TIMEOUT_MS)
        return bytes(dev.read(EP_IN, size, timeout=TIMEOUT_MS))
    except Exception as exc:
        # A short write raises above, before the pause and before any
        # further control transfer or read. Attach whatever bulk-IN bytes
        # were already received so the caller can store them.
        try:
            exc.received = bytes(received)
        except Exception:
            pass
        raise


def print_requests(frames):
    print(
        "Identify sweep: 16 settings word-reads, opcode 0x38, "
        f"area 0x{IDENTIFY_AREA:02X}, indices 0x{IDENTIFY_FIRST:04X}..0x{IDENTIFY_LAST:04X}"
    )
    for index, frame in zip(range(IDENTIFY_FIRST, IDENTIFY_LAST + 1), frames):
        print(f"0x{index:04X}  {hex_bytes(frame)}")


def print_program_requests(frames):
    print(
        "Program sweep: 32 program-relative word-reads, opcode 0x70, "
        "indices 0..31"
    )
    for index, frame in zip(range(PROGRAM_INDEX_COUNT), frames):
        print(f"0x{index:04X}  {hex_bytes(frame)}")


def print_block_request(frame, addr):
    """Print one 1030-byte block request. The zero fill is abbreviated."""
    end = addr + BLOCK_DATA_LEN
    zero_fill = BLOCK_FRAME_LEN - 14  # bytes [12:1028]
    print(
        "Block read: one 1 KB absolute read, opcode 0x5C, "
        f"start 0x{addr:08X}, end 0x{end:08X}"
    )
    print(f"Frame length: {len(frame)}")
    print(
        f"byte[0]=0x{frame[0]:02x} byte[3]=0x{frame[3]:02x} "
        f"checksum[1028]=0x{frame[1028]:02x} terminator[1029]=0x{frame[1029]:02x}"
    )
    print(hex_bytes(frame[:12]))
    print(f"... {zero_fill} zero bytes ...")
    print(hex_bytes(frame[-2:]))


def run_sweep(dev, frames, indices=None):
    """Perform the word-reads. Stop on the first error. Return the data block.

    indices defaults to the identify window 0x3F80..0x3F8F. Each valid
    reply contributes the two data bytes at [4:6].
    """
    if indices is None:
        indices = range(IDENTIFY_FIRST, IDENTIFY_LAST + 1)
    block = bytearray()
    for index, request in zip(indices, frames):
        try:
            reply = exchange(dev, request)
        except SystemExit:
            print("No write was sent.")
            raise
        except Exception as exc:
            print(f"Exchange for index 0x{index:04X} failed: {exc}")
            print("No write was sent.")
            return None
        problems = validate_reply(reply)
        if problems:
            print(f"Reply for index 0x{index:04X} failed validation:")
            for problem in problems:
                print(f"  - {problem}")
            print(f"Reply bytes: {hex_bytes(reply)}")
            print("No write was sent.")
            return None
        word = reply[4:6]
        block += word
        print(f"0x{index:04X}  data {hex_bytes(word)}")
    return bytes(block)


def _display_path(path):
    """Path relative to the repo when it fits; otherwise the path as given."""
    try:
        return os.path.relpath(path, REPO_ROOT)
    except ValueError:
        return path


def _write_new(path, data):
    """Create path with data. 'xb' refuses to overwrite an existing file."""
    with open(path, "xb") as handle:
        handle.write(data)


def save_block_evidence(addr, request, reply, error_text=None):
    """Write the raw block exchange under analysis/service_reads/.

    Files are named block_<addr>_<UTC timestamp>.request.bin / .reply.bin,
    plus .error.txt when error_text is set. A same-second collision gets a
    numeric suffix. Nothing here overwrites an existing file.

    reply is the reply frame on the normal return path, including a short
    or malformed frame. On an exception it is whatever bulk-IN bytes had
    been received (possibly empty).
    """
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = f"block_0x{addr:08X}_{stamp}"
    request = bytes(request)
    reply = b"" if reply is None else bytes(reply)
    last_error = None
    for attempt in range(100):
        stem = base if attempt == 0 else f"{base}_{attempt + 1}"
        request_path = os.path.join(EVIDENCE_DIR, stem + ".request.bin")
        reply_path = os.path.join(EVIDENCE_DIR, stem + ".reply.bin")
        error_path = os.path.join(EVIDENCE_DIR, stem + ".error.txt")
        try:
            _write_new(request_path, request)
        except FileExistsError as exc:
            last_error = exc
            continue
        created = [request_path]
        try:
            _write_new(reply_path, reply)
            created.append(reply_path)
            paths = [request_path, reply_path]
            if error_text is not None:
                text = error_text if error_text.endswith("\n") else error_text + "\n"
                _write_new(error_path, text.encode("utf-8"))
                created.append(error_path)
                paths.append(error_path)
            return paths
        except FileExistsError as exc:
            last_error = exc
            for path in created:
                try:
                    os.remove(path)
                except OSError:
                    pass
            continue
        except OSError:
            for path in created:
                try:
                    os.remove(path)
                except OSError:
                    pass
            raise
    raise RuntimeError(
        f"could not allocate an evidence filename under {EVIDENCE_DIR}: {last_error}"
    )


def report_block_reply(reply, addr, out_path):
    """Print one block reply. The raw exchange is saved by the caller.

    --out is an additional copy of the 1024 data bytes, and only after the
    structure checks pass. An existing --out file is left untouched.
    """
    problems = validate_block_reply(reply)
    status = "PASS" if not problems else "FAIL"
    print(f"Block read 0x{addr:08X}: {status}")
    for problem in problems:
        print(f"  - {problem}")
    if len(reply) != BLOCK_FRAME_LEN:
        print("No write was sent.")
        return 1
    data = reply[4:1028]
    print(f"First 64: {hex_bytes(data[:64])}")
    print(f"ASCII: {ascii_preview(data[:64])}")
    print(f"Last 16: {hex_bytes(data[-16:])}")
    print(f"ASCII: {ascii_preview(data[-16:])}")
    if problems:
        print("No write was sent.")
        return 1
    if out_path:
        if os.path.exists(out_path):
            print(f"REFUSED: {out_path} already exists and will not be overwritten.")
            print("No write was sent.")
            return 1
        try:
            _write_new(out_path, data)
        except FileExistsError:
            print(f"REFUSED: {out_path} already exists and will not be overwritten.")
            print("No write was sent.")
            return 1
        except OSError as exc:
            print(f"Could not write {out_path}: {exc}")
            return 1
        print(f"Wrote {BLOCK_DATA_LEN} bytes to {out_path}")
    return 0


def run_block(args):
    """One 1 KB read at args.addr. Dry-run unless --send. Never loops."""
    try:
        frame = build_block_read(args.addr)
    except ValueError as exc:
        print(exc)
        print("No write was sent.")
        return 1

    print_block_request(frame, args.addr)
    if not args.send:
        print("Dry run: no data was sent.")
        if args.out:
            print("--out was ignored because no sweep was performed.")
        return 0

    if args.out and os.path.exists(args.out):
        print(f"REFUSED: {args.out} already exists and will not be overwritten.")
        print("No write was sent.")
        return 1

    print(f"Sending one block read at 0x{args.addr:08X}.")
    dev = open_camera()
    reply = b""
    error_text = None
    try:
        try:
            reply = exchange(dev, frame)
        except SystemExit as exc:
            message = exc.code if isinstance(exc.code, str) else str(exc)
            print(message)
            print("No write was sent.")
            error_text = message
            reply = b""
        except Exception as exc:
            print(f"Block read at 0x{args.addr:08X} failed: {exc}")
            print("No write was sent.")
            got = getattr(exc, "received", b"")
            reply = bytes(got) if isinstance(got, (bytes, bytearray)) else b""
            error_text = str(exc)
            if reply:
                error_text += (
                    f"\nbulk-IN bytes received before failure: {len(reply)}"
                )
    finally:
        usb.util.dispose_resources(dev)

    save_failed = False
    try:
        saved = save_block_evidence(args.addr, frame, reply, error_text)
    except OSError as exc:
        print(f"Could not save evidence: {exc}")
        save_failed = True
    else:
        for path in saved:
            print(f"Saved evidence: {_display_path(path)}")

    if error_text is not None:
        return 1
    code = report_block_reply(reply, args.addr, args.out)
    if save_failed:
        return 1
    return code


def run_probe_zero(args):
    """Zero-length 0x5C probe. Reads NO memory. Dry-run unless --send; never loops."""
    frame = build_block_probe_zero()
    print(
        "Zero-length 0x5C probe: opcode 0x5C, start 0x00000000, end 0x00000000 "
        "(reads NO memory; tests only whether 0x5C dispatches)."
    )
    print(f"Frame length: {len(frame)}")
    print(
        f"byte[0]=0x{frame[0]:02x} byte[3]=0x{frame[3]:02x} "
        f"checksum[1028]=0x{frame[1028]:02x} terminator[1029]=0x{frame[1029]:02x}"
    )
    print(hex_bytes(frame[:12]))
    if not args.send:
        print("Dry run: no data was sent.")
        return 0

    print("Sending one zero-length 0x5C probe (no memory is read).")
    dev = open_camera()
    reply = b""
    error_text = None
    try:
        try:
            reply = exchange(dev, frame)
        except SystemExit as exc:
            message = exc.code if isinstance(exc.code, str) else str(exc)
            print(message)
            print("No write was sent.")
            error_text = message
            reply = b""
        except Exception as exc:
            print(f"Zero-length probe failed: {exc}")
            print("No write was sent.")
            got = getattr(exc, "received", b"")
            reply = bytes(got) if isinstance(got, (bytes, bytearray)) else b""
            error_text = str(exc)
    finally:
        usb.util.dispose_resources(dev)

    try:
        saved = save_block_evidence(0, frame, reply, error_text)
    except OSError as exc:
        print(f"Could not save evidence: {exc}")
    else:
        for path in saved:
            print(f"Saved evidence: {_display_path(path)}")

    if error_text is not None:
        print(
            "Result: NO reply (timeout/refusal). Either 0x5C does not dispatch "
            "on this body, or the handler stalled even with no memory access."
        )
        return 1
    print(f"Reply bytes ({len(reply)}): {hex_bytes(reply[:64])}")
    if len(reply) >= 4 and reply[0] == BLOCK_KIND and reply[3] == BLOCK_REPLY_STATUS:
        print(
            "Result: 0x5C DISPATCHED -- a block-reply header came back with no "
            "memory read. This points to the earlier 0x40000000 freeze being the "
            "ADDRESS / memory access, not the 0x5C opcode itself."
        )
    else:
        print("Result: reply has an unexpected shape; inspect the saved bytes.")
    return 0


def run_dump(args):
    """Sweep a contiguous range of 1 KB 0x5C reads into one --out file.

    Opens the device ONCE, reads --count blocks from --start, and writes each
    1024-byte payload to --out as it goes (checkpointed + flushed), so a freeze
    mid-sweep keeps every block already written. STOPS on the first timeout or
    invalid reply and prints the resume address; never loops past an error, and
    never sends anything further after one. Reads only -- every frame is built
    by build_block_read, which forces opcode 0x5C and passes assert_read_only,
    so the write opcode can never be produced. Dry-run unless --send.
    """
    start = args.start
    count = args.count
    if start is None or count is None:
        print("REFUSED: --dump requires --start and --count.")
        return 1
    if start % 1024 != 0:
        print(f"REFUSED: --start 0x{start:08X} is not 1024-aligned.")
        return 1
    if count <= 0:
        print("REFUSED: --count must be a positive integer.")
        return 1
    last = start + (count - 1) * BLOCK_DATA_LEN
    if start < 0 or last >= BLOCK_ADDR_LIMIT:
        print(
            f"REFUSED: last block 0x{last:08X} is out of range "
            f"(must stay below 0x{BLOCK_ADDR_LIMIT:08X})."
        )
        return 1
    if not args.out:
        print("REFUSED: --dump requires --out FILE.")
        return 1
    if os.path.exists(args.out):
        print(f"REFUSED: {args.out} already exists and will not be overwritten.")
        return 1

    end_excl = start + count * BLOCK_DATA_LEN
    print(
        f"Dump plan: {count} blocks x 1024 B = {count * BLOCK_DATA_LEN} bytes, "
        f"0x{start:08X}..0x{end_excl:08X} (end exclusive), opcode 0x5C, into {args.out}."
    )
    # Build the first frame up front so a bad range fails before any send.
    try:
        build_block_read(start)
    except ValueError as exc:
        print(exc)
        print("No write was sent.")
        return 1

    if not args.send:
        print("Dry run: no data was sent.")
        return 0

    pace_s = max(0, (args.pace or 0)) / 1000.0
    print(
        f"Sending up to {count} block reads (100 ms settle each"
        + (f", +{int(pace_s * 1000)} ms pacing" if pace_s else "")
        + "). Ctrl-C to stop."
    )
    dev = open_camera()
    dumped = 0
    stop_addr = None
    error_text = None
    try:
        with open(args.out, "xb") as handle:
            for i in range(count):
                addr = start + i * BLOCK_DATA_LEN
                frame = build_block_read(addr)  # re-asserts read-only
                try:
                    reply = exchange(dev, frame)
                except SystemExit as exc:
                    error_text = exc.code if isinstance(exc.code, str) else str(exc)
                    print(error_text)
                    stop_addr = addr
                    break
                except KeyboardInterrupt:
                    error_text = "interrupted by user (Ctrl-C)"
                    print("\nInterrupted by user; stopping cleanly.")
                    stop_addr = addr
                    break
                except Exception as exc:
                    error_text = str(exc)
                    got = getattr(exc, "received", b"")
                    partial = bytes(got) if isinstance(got, (bytes, bytearray)) else b""
                    print(f"Read at 0x{addr:08X} failed: {exc}")
                    try:
                        save_block_evidence(addr, frame, partial, error_text)
                    except OSError:
                        pass
                    stop_addr = addr
                    break
                problems = validate_block_reply(reply)
                if problems:
                    error_text = "; ".join(problems)
                    print(f"Reply at 0x{addr:08X} failed validation: {error_text}")
                    try:
                        save_block_evidence(addr, frame, reply, error_text)
                    except OSError:
                        pass
                    stop_addr = addr
                    break
                handle.write(reply[4:4 + BLOCK_DATA_LEN])
                handle.flush()
                dumped += 1
                if dumped % 64 == 0:
                    print(f"  ... {dumped}/{count} blocks (through 0x{addr + BLOCK_DATA_LEN:08X})")
                if pace_s:
                    time.sleep(pace_s)
    finally:
        usb.util.dispose_resources(dev)

    print(f"Dumped {dumped}/{count} blocks ({dumped * BLOCK_DATA_LEN} bytes) to {args.out}.")
    if stop_addr is not None:
        print(f"STOPPED at 0x{stop_addr:08X}. No write was sent.")
        remaining = count - dumped
        print(
            "To resume after recovery, start a NEW file at the stop address: "
            f"--dump --start 0x{stop_addr:08X} --count {remaining} --out <newfile>"
        )
        return 1
    print(f"Complete. The next address after this run is 0x{end_excl:08X}.")
    return 0


def block_entropy(data):
    """Shannon entropy (bits/byte) of a block. 0 = uniform, ~8 = random."""
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    e = 0.0
    for f in freq:
        if f:
            p = f / n
            e -= p * math.log2(p)
    return e


def classify_block(entropy, zero_fraction):
    """Label a sampled block for the recon map."""
    if zero_fraction >= 0.95:
        return "ZEROS/unused"
    if entropy >= 7.5:
        return "*** HIGH-ENTROPY (encrypted/compressed/key?) ***"
    if entropy >= 4.0:
        return "code"
    return "structured-data"


def run_scout(args):
    """Sparse recon: one 1 KB 0x5C read every --step bytes, classified by entropy.

    Samples --count blocks at --start, --start+step, --start+2*step, ... writing
    a text map to --out (address, entropy, zero%, label, first 16 bytes) and the
    raw 1 KB samples to <out>.samples.bin, both checkpointed per sample. STOPS on
    the first timeout/invalid reply and prints how to resume past it. Reads only
    (every frame built by build_block_read -> opcode 0x5C -> assert_read_only);
    no memory is written to the camera. Dry-run unless --send.
    """
    start, step, count = args.start, args.step, args.count
    if start is None or step is None or count is None:
        print("REFUSED: --scout requires --start, --step and --count.")
        return 1
    if start % 1024 != 0:
        print(f"REFUSED: --start 0x{start:08X} is not 1024-aligned.")
        return 1
    if step <= 0 or step % 1024 != 0:
        print(f"REFUSED: --step {step} must be a positive multiple of 1024.")
        return 1
    if count <= 0:
        print("REFUSED: --count must be a positive integer.")
        return 1
    last = start + (count - 1) * step
    if start < 0 or last >= BLOCK_ADDR_LIMIT:
        print(
            f"REFUSED: last sample 0x{last:08X} is out of range "
            f"(must stay below 0x{BLOCK_ADDR_LIMIT:08X})."
        )
        return 1
    if not args.out:
        print("REFUSED: --scout requires --out FILE.")
        return 1
    samples_path = args.out + ".samples.bin"
    for path in (args.out, samples_path):
        if os.path.exists(path):
            print(f"REFUSED: {path} already exists and will not be overwritten.")
            return 1

    print(
        f"Scout plan: {count} samples of 1 KB, every 0x{step:X} bytes, "
        f"0x{start:08X}..0x{last:08X} (last sample), opcode 0x5C. "
        f"Map -> {args.out}, raw samples -> {samples_path}."
    )
    try:
        build_block_read(start)
    except ValueError as exc:
        print(exc)
        print("No write was sent.")
        return 1

    if not args.send:
        print("Dry run: no data was sent.")
        return 0

    pace_s = max(0, (args.pace or 0)) / 1000.0
    print(
        f"Sampling up to {count} blocks (100 ms settle each"
        + (f", +{int(pace_s * 1000)} ms pacing" if pace_s else "")
        + "). Ctrl-C to stop."
    )
    dev = open_camera()
    done = 0
    stop_addr = None
    try:
        with open(args.out, "x", encoding="utf-8") as mapf, \
                open(samples_path, "xb") as samf:
            mapf.write(f"# GX8 scout map: start=0x{start:08X} step=0x{step:X} count={count}\n")
            mapf.write("# address     entropy  zero%  label  first16\n")
            mapf.flush()
            for i in range(count):
                addr = start + i * step
                frame = build_block_read(addr)  # re-asserts read-only
                try:
                    reply = exchange(dev, frame)
                except SystemExit as exc:
                    message = exc.code if isinstance(exc.code, str) else str(exc)
                    print(message)
                    stop_addr = addr
                    break
                except KeyboardInterrupt:
                    print("\nInterrupted by user; stopping cleanly.")
                    stop_addr = addr
                    break
                except Exception as exc:
                    print(f"Sample at 0x{addr:08X} failed: {exc}")
                    got = getattr(exc, "received", b"")
                    partial = bytes(got) if isinstance(got, (bytes, bytearray)) else b""
                    try:
                        save_block_evidence(addr, frame, partial, str(exc))
                    except OSError:
                        pass
                    stop_addr = addr
                    break
                problems = validate_block_reply(reply)
                if problems:
                    print(f"Sample at 0x{addr:08X} failed validation: {'; '.join(problems)}")
                    try:
                        save_block_evidence(addr, frame, reply, "; ".join(problems))
                    except OSError:
                        pass
                    stop_addr = addr
                    break
                data = reply[4:4 + BLOCK_DATA_LEN]
                ent = block_entropy(data)
                zf = data.count(0) / len(data)
                label = classify_block(ent, zf)
                line = f"0x{addr:08X}  {ent:5.2f}  {zf*100:3.0f}%  {label}  {data[:16].hex()}"
                mapf.write(line + "\n")
                mapf.flush()
                samf.write(data)
                samf.flush()
                done += 1
                print("  " + line)
                if pace_s:
                    time.sleep(pace_s)
    finally:
        usb.util.dispose_resources(dev)

    print(f"Sampled {done}/{count} blocks. Map: {args.out}")
    if stop_addr is not None:
        resume = stop_addr + step
        remaining = count - done - 1
        print(f"STOPPED at 0x{stop_addr:08X} (froze/failed). No write was sent.")
        if remaining > 0:
            print(
                "To resume past it: --scout "
                f"--start 0x{resume:08X} --step 0x{step:X} --count {remaining} --out <newfile>"
            )
        return 1
    print("Scout complete.")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Read-only GX8 service-interface sweep. "
            "Default: identify, 16 word-reads, opcode 0x38, indices 0x3F80..0x3F8F. "
            "--program: 32 word-reads, opcode 0x70, indices 0..31, dry-run only. "
            "--block --addr: one 1 KB absolute read, opcode 0x5C. "
            "Sends nothing unless --send is given. "
            "--program --send is refused."
        )
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--identify",
        action="store_true",
        help="Identify sweep, opcode 0x38 (the default when no mode flag is given).",
    )
    mode.add_argument(
        "--program",
        action="store_true",
        help=(
            "Program-relative word-read sweep, opcode 0x70, indices 0..31. "
            "Dry-run only; --send is refused."
        ),
    )
    mode.add_argument(
        "--block",
        action="store_true",
        help="One absolute 1 KB read, opcode 0x5C, at --addr. Not a loop.",
    )
    mode.add_argument(
        "--probe-zero",
        action="store_true",
        help=(
            "Zero-length 0x5C probe: reads NO memory (start==end==0); tests only "
            "whether the 0x5C handler dispatches. Takes no --addr."
        ),
    )
    mode.add_argument(
        "--dump",
        action="store_true",
        help=(
            "Sweep a contiguous range of 1 KB 0x5C reads into --out, checkpointed, "
            "stopping on the first error. Requires --start and --count."
        ),
    )
    mode.add_argument(
        "--scout",
        action="store_true",
        help=(
            "Sparse recon: one 1 KB 0x5C read every --step bytes, classified by "
            "entropy, into a map file. Requires --start, --step and --count."
        ),
    )
    parser.add_argument(
        "--addr",
        type=lambda value: int(value, 0),
        help="Start address for --block. Hex such as 0x40000000 is accepted. Required with --block.",
    )
    parser.add_argument(
        "--start",
        type=lambda value: int(value, 0),
        help="First address for --dump (1024-aligned). Hex such as 0x80000000 is accepted.",
    )
    parser.add_argument(
        "--count",
        type=int,
        help="Number of 1 KB blocks for --dump, or number of samples for --scout.",
    )
    parser.add_argument(
        "--step",
        type=lambda value: int(value, 0),
        help="Spacing in bytes between --scout samples (positive multiple of 1024).",
    )
    parser.add_argument(
        "--pace",
        type=int,
        default=0,
        help=(
            "Extra pause in milliseconds between reads for --dump/--scout "
            "(on top of the fixed 100 ms settle). Default 0. Use ~15 for long sweeps."
        ),
    )
    parser.add_argument(
        "--send",
        action="store_true",
        help=(
            "Transmit the reads for the selected mode. Refused for --program "
            "(opcode 0x70). Omit to print the frames and send nothing."
        ),
    )
    parser.add_argument(
        "--out",
        metavar="FILE",
        help=(
            "On a fully valid sweep, write the collected block to this file. "
            "For --block this is an extra copy of the 1024-byte payload and "
            "is refused if the file already exists. The raw block exchange "
            "is always saved under analysis/service_reads/."
        ),
    )
    args = parser.parse_args(argv)

    if args.block and args.addr is None:
        parser.error("--block requires --addr")
    if args.addr is not None and not args.block:
        parser.error("--addr requires --block")
    if args.dump and (args.start is None or args.count is None):
        parser.error("--dump requires --start and --count")
    if args.scout and (args.start is None or args.step is None or args.count is None):
        parser.error("--scout requires --start, --step and --count")
    if (args.start is not None or args.count is not None) and not (args.dump or args.scout):
        parser.error("--start and --count require --dump or --scout")
    if args.step is not None and not args.scout:
        parser.error("--step requires --scout")
    if args.pace and not (args.dump or args.scout):
        parser.error("--pace requires --dump or --scout")
    # 0x70 stays in READ_OPCODES so the dry-run builder can still checksum
    # those frames. Transmitting it wedges this body, so refuse here,
    # before any frame is sent and before the device is opened.
    if args.program and args.send:
        print(
            "REFUSED: opcode 0x70 (--program) is known to wedge the DMC-GX8 "
            "and must not be transmitted; dry-run only."
        )
        return 1
    if args.probe_zero:
        return run_probe_zero(args)
    if args.scout:
        return run_scout(args)
    if args.dump:
        return run_dump(args)
    if args.block:
        return run_block(args)

    if args.program:
        frames = program_requests()
        print_program_requests(frames)
        indices = range(PROGRAM_INDEX_COUNT)
        sending = "Sending 32 program word-reads."
        byte_count = PROGRAM_INDEX_COUNT * 2
        block_label = "Program block"
    else:
        frames = identify_requests()
        print_requests(frames)
        indices = None
        sending = "Sending 16 word-reads."
        byte_count = 32
        block_label = "Identity block"

    if not args.send:
        print("Dry run: no data was sent.")
        if args.out:
            print("--out was ignored because no sweep was performed.")
        return 0

    print(sending)
    dev = open_camera()
    try:
        block = run_sweep(dev, frames, indices)
    finally:
        usb.util.dispose_resources(dev)

    if block is None:
        return 1
    if len(block) != byte_count:
        print(f"Collected {len(block)} bytes; expected {byte_count}. Not saving.")
        print("No write was sent.")
        return 1

    print(f"{block_label}: {hex_bytes(block)}")
    print(f"ASCII: {ascii_preview(block)}")
    if args.out:
        try:
            with open(args.out, "wb") as handle:
                handle.write(block)
        except OSError as exc:
            print(f"Could not write {args.out}: {exc}")
            return 1
        print(f"Wrote {byte_count} bytes to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
