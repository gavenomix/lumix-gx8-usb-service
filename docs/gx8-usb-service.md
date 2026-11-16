# DMC-GX8 — USB service-mode key recovery and firmware decryption

An independent extension of
[flickering-star/lumix-firmware-research](https://github.com/flickering-star/lumix-firmware-research)
(GM1 / GM5 / GX9) to the **Panasonic Lumix DMC-GX8**. Everything here was reproduced on
the author's own camera. **No firmware image, no backup, and no AES key value is published
here** — only the method and read-only tools, so a GX8 owner can recover their own.

## Demonstrated result

- The GX8 (firmware v2.2) type-3 sections are **AES-128-CBC, 5 rounds, per-section slot as IV**
  — the same reduced-AES family as GM1/GM5/GX9.
- The resident key is a **plain 16-byte value in RAM** and was recovered by reading the running
  camera's memory over the vendor USB service interface, then scanning for the key. All 18
  encrypted sections then decrypt and match their stored SHA-256 digests.
- **The GX8 is ARM**, not the MN103 its Venus-Engine lineage suggests (see below).
- A simple **touchscreen keep-alive** defeats the service-mode auto-power-off, which otherwise
  caps continuous dumping at ~4 minutes.

## Boundary (what this does NOT do)

- **No flashing.** No modified firmware was written to the camera.
- **No recovery path is validated** — a bad flash can brick the body; this work does not solve that.
- The update **signature + "policy" gate was not bypassed**. This is read-only study only.
- **The key value and decrypted firmware are not distributed.** Recover your own.

## Target and transport

- DMC-GX8, firmware v2.2. In vendor service mode the body enumerates **`04DA:2370`** (WinUSB;
  bulk OUT `0x01`, bulk IN `0x82`). This is the interface Panasonic's adjustment software uses —
  not standard PTP/MTP (which exposes no memory access).
- Read opcodes used: **`0x38`** (settings word) and **`0x5C`** (1 KB absolute block). The write
  opcode `0x9C` is never built by the tools here. The handshake and frame format are
  flickering-star's; see their GM1/GX9 protocol docs.

## GX8-specific findings

1. **CPU is ARM.** Reading the MN103 program base `0x40000000`, and opcode `0x70`
   (program-relative read), both **freeze** the GX8 — exactly as on the ARM GX9, and unlike the
   MN103 GM1/GM5 where they work. The live image is in RAM at **`0x80000000`**; a read there
   returns an ARM exception vector table and CP15 MMU/cache setup. So the GX8's Venus Engine is
   ARM-based, not MN103.
2. **Memory map (observed on the running body):** NAND (`IC6003`) is behind a controller and is
   **not CPU-mapped** at `0x40000000` (hence the freeze). The active firmware image sits in RAM
   at `0x80000000–0x81C00000`; a full AES implementation (S-box / inverse S-box / Te0 / Rcon) is
   at `~0x814a4940`; the resident key was found at `0x807AC7A8`.
3. **Service-mode keep-alive.** The body auto-powers-off after ~4 minutes of *inactivity*, and
   USB service reads do **not** reset that timer — so a long dump dies mid-stream. A periodic
   **tap on the touchscreen** (~every 2 minutes) resets the inactivity timer and keeps the camera
   on for unlimited continuous dumping. (The "Self Timer Auto Off" menu item does not cover it.)
4. **Cipher.** AES-128-CBC, **5 rounds** (Panasonic's reduced-round AES), IV = the directory
   entry's 16-byte slot — identical scheme to the siblings. Note: the AES code contains the full
   10-entry standard Rcon table, but the key schedule only runs 5 rounds (a brief false lead).
5. **Key recovery.** Dump the RAM image, then slide a 16-byte window over it, testing each offset
   as the key by decrypting the small `loader1` section (4 KB) and comparing SHA-256 to its stored
   digest, cross-checked by the `eep_ow_a`/`eep_ow_b` same-plaintext oracle. The key is a plain
   16-byte value at a 4-byte-aligned offset, as on the GX9.

## Reproduce it on your own GX8 (outline)

1. Enter the vendor service mode and bind WinUSB/libusb to `04DA:2370`.
2. `lumix_service_read.py --send` (0x38 identify) — confirm the body answers.
3. `--probe-zero --send` — a zero-length 0x5C that reads no memory; confirms the block-read
   opcode dispatches without touching an address.
4. `--scout --start 0x80000000 --step 0x100000 --count 128 ...` — locate the active image band by
   entropy.
5. `--dump --start <addr> --count <n> --pace 15 ...` the image band, **tapping the screen ~every
   2 min** to keep the body awake. Dumps checkpoint and resume on any stop.
6. `key_scan.py --dump <ramdump> --bin <your GX8 firmware.bin>` — recover the key.
7. `decrypt_firmware.py <key> <firmware.bin>` — decrypt and SHA-verify all sections.

(You supply your own camera and your own copy of the firmware; nothing proprietary is shipped here.)

## Safety

- **Every tool here is read-only.** `lumix_service_read.py` refuses the write opcode `0x9C` by
  name and validates each frame's opcode/length/checksum before any transfer; it can never build
  a write. A wrong *read* address can still freeze the body (recover with a battery pull), but
  nothing is written.
- **Do not flash.** Writing firmware is out of scope here and is not safe: no validated recovery
  exists for the GX8, and a bad write can permanently brick the camera.

## Credit

This is built entirely on **flickering-star/lumix-firmware-research**. The service-USB protocol,
the frame/handshake format, the reduced-round-AES insight, and the overall RAM-read method all
come from that archive (GM1 / GM5 / GX9). This document only extends the method to the GX8 and
adds the ARM confirmation and the touchscreen keep-alive. Their archive states it is unmaintained
and does not accept contributions, so this is published separately as an independent reproduction.
