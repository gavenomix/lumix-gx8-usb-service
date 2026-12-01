# lumix-gx8-usb-service

Independent reproduction and extension of
[flickering-star/lumix-firmware-research](https://github.com/flickering-star/lumix-firmware-research)
to the **Panasonic Lumix DMC-GX8**: recovering the firmware's resident AES key from the running
camera's RAM over its vendor USB service interface, and decrypting the v2.2 firmware.

Reproduced on the author's own camera, for study of hardware the author owns.

## What's here

- **`docs/gx8-usb-service.md`** — the method, the GX8-specific findings (ARM CPU, memory map,
  cipher, the touchscreen keep-alive), and a step-by-step to reproduce it on your own GX8.
- **`tools/`** — read-only service-USB reader + the offline key-scan / verify / decrypt tools.
  Uses `libusb_package` on Windows and falls back to system `libusb1` on Linux/macOS (on Linux,
  grant non-root access to `04da:2370` via udev:
  `SUBSYSTEM=="usb", ATTR{idVendor}=="04da", ATTR{idProduct}=="2370", MODE="0666", TAG+="uaccess"`).

## Also verified on

- **DMC-GX80 / DMC-GX85 (`MC262`)** — same `04da:2370` vendor USB service interface and ARMv7
  image base at `0x80000000`; key recovered read-only from v1.0 RAM (`0x807CE5E4`) on Linux,
  decrypting and SHA-256 verifying all 21/21 encrypted sections of official `GX80_V13.bin`.

## What's NOT here (on purpose)

- **No AES key value**, **no decrypted firmware**, **no camera backup.** Following the upstream
  archive's norm, this ships the *method* so you recover the key from *your own* camera — not
  Panasonic's key material.
- **Nothing about flashing.** This is read-only study. See Safety.

## Safety

- The service-USB reader is **read-only**: it refuses the write opcode and validates every frame
  before sending. A wrong read address can freeze the camera (recover with a battery pull), but
  nothing is written to it.
- **Do not flash modified firmware.** There is no validated recovery for the GX8; a bad write can
  permanently brick the camera. That is out of scope here.

## Credit

All of the underlying method — the service-USB protocol, frame format, and reduced-round-AES
scheme — is **flickering-star/lumix-firmware-research** (GM1 / GM5 / GX9). This repo extends it to
the GX8 and adds the ARM confirmation and the keep-alive trick. That archive is unmaintained and
does not accept contributions, so this is published separately as an independent reproduction, not
a fork submission.

## License

The author should choose a license before publishing (the upstream archive states no general
license). The tools here are original work; pick what you're comfortable with (e.g. MIT, or
"all rights reserved" if you prefer).
