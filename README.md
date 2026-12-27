# GuliKit Hyperlink 2 (PC05 V2.0) — GameSir G7 Pro RE Notes & CLI Patcher

Reverse-engineering notes and a standalone, stdlib-only Python CLI patcher for enabling **GameSir G7 Pro** (Classic BT `Report 0x07` + `Col01 Report 0x02`) on a **GuliKit Hyperlink 2 (PC05)** adapter running official firmware **V2.0**.

> **Disclaimer / Risk Notice:** This is an **unofficial, experimental** reverse-engineering project and is **not** affiliated with or endorsed by GuliKit or GameSir. Flashing modified firmware carries brick risk. **No firmware binaries are distributed in this repository**—you must supply your own official `PC05_V2.0.bin`. Always keep a backup of stock `PC05_V2.0.bin` for bootloader recovery.

![8-bit illustration: the stock PC05 has no slot for the G7 Pro, the patcher verifies the stock file and builds the Draft v2 image, then the G7 Pro pairs](assets/pc05-g7-demo.gif)

*Illustration, not real footage. Terminal lines are what `patch_pc05_g7.py` prints, with values from this README; hashes are trimmed.*

## Reference Hashes

| Image | Size | SHA-256 |
|---|---|---|
| Stock `PC05_V2.0.bin` (required input) | `88,392` B | `9a3201856e40f64e3a9612e8696f13d62c8c0d9d9c6e4ad0f0b8d05ca19dd37d` |
| Patched Draft v2 (reference output) | `88,392` B | `5eb062947b64019ddd885da78940fbf799073d0adc5aacb703b12ec63d51aca4` |

## Offline browser patcher (no Python needed)

1. Download [`pc05_g7_offline.html`](pc05_g7_offline.html) as a standalone file (GitHub's **Download raw file** button), then open the saved HTML in a modern browser. You may disconnect from the internet first.
2. Read the experimental/brick-risk warning and retain your original stock backup.
3. Choose or drag-and-drop your official PC05 V2.0 stock file. The tool checks its exact length, SHA-256, all five original-byte guards, and the exact patched Draft v2 SHA-256.
4. Download the separate `PC05_V2.0_g7_draft.bin` only after all checks pass. Choose a separate save location; do not overwrite the untouched stock backup.

The HTML contains six fixed patch writes matching the Python CLI, not a complete firmware image. It never uploads, opens hardware, or flashes your receiver. Web Crypto must be available in the local browser; otherwise the tool stops and you can use the Python CLI below. Previously verified hardware is the **GuliKit Hyperlink 2 PC05 V2.0 + GameSir G7 Pro Wuchang + Nintendo Switch Pro USB mode**; other versions and variants are unverified. The existing [known limits](#known-limits) and [stock recovery steps](#bootloader-rollback-stock-recovery) still apply. Browser patcher tests use synthetic non-firmware fixtures only and are not new hardware verification.

## CLI Usage

Requires Python 3 (standard library only; zero external dependencies).

```bash
# 1. Verify stock PC05_V2.0.bin SHA-256 and all original-byte guards (no output written)
python patch_pc05_g7.py --input PC05_V2.0.bin --verify-only

# 2. Generate patched Draft v2 image offline (refuses to overwrite --input)
python patch_pc05_g7.py --input PC05_V2.0.bin --output PC05_V2.0_g7_draft.bin
```

`patch_pc05_g7.py` **never** writes to or flashes hardware drives. It fails closed if the input file size, stock SHA-256, Patch 1 string slot, Patch 3 hook bytes, Patch 4 `BL` bytes, Patch 6 stub bytes, or Patch 6 `w4` slot do not match verbatim.

## Verified Hardware Findings

- **Architecture & Base:** Plaintext ARM Cortex-M (Thumb-2 LE), XIP base `0x10003000`, `88,392` B (`0x15948`), no in-file CRC or cryptographic signature.
- **Controller Slot `idx 8`:** Repurposes `'GuliKit Controller XW'` (`0x01535c`) to `'GameSir-G7 Pro'` for exact `strcmp` matching (`0x1000dc6c`). `SERVICE_DISCOVERY_CFM` (`0x1000dcd4`) already routes `idx 8` to the `0x045E:0x02FD` parser path (`0x100165e0`).
- **Handler Cave (`0x10014b64..0x10014bf5`):** `140 / 146` bytes (`6` B headroom) in the repurposed `TEST Pro Controller BLE` handler, guarded by a 4-byte `nop; nop` at `0x10014b56` and hooked via `0x100165f2` (`beq.w 0x10014b64`).
- **Input Mapping Verified Live (Windows BT HID + `XInputGetStateEx` ordinal 100):**
  - `Report 0x07` (`len >= 11`): `buf[1]` LX, `buf[2]` LY (inverted), `buf[3]` RX, `buf[4]` RY (inverted; live `+32767` Up / `-32512` Down), `buf[5]` low nibble 0-based hat (`0..7`, `0xF` neutral), `buf[6..7]` buttons (`A/B/X/Y/LB/RB/View/Menu/L3/R3`), `buf[8]` LT (`0..255`), `buf[9]` RT (`0..255`).
  - `Col01 Report 0x02`: `buf[1]` bit 7 caches Home into `[r7+0]` and RMW-sets `[r4+4]` bit 17 (`0x00020000`), driving both Switch Home and XInput Guide (`0x0400`).
  - Back paddles mapped onboard by the controller emit `A` (`0x1000`) and `B` (`0x2000`) normally through PC05.
- **Nintendo Switch Pro USB Mode:** **Verified live** on Draft v2 (`5eb062947b64019ddd885da78940fbf799073d0adc5aacb703b12ec63d51aca4`).
- **Rumble No-Op (`Patch 6`):** G7 Pro `Col02` advertises `OutLen=0`. Both `w4` callers (`0x1000de9e`, `0x1000df04`) do **not** NULL-check `w4`, so `idx 8`'s `w4` slot (`0x0145c0`) is repointed from `0x1001641F` to existing stock leaf stub `0x1000E0B1` (`movs r0, #0; bx lr`). Live `XInputSetState(0, 32000, 32000)` (`0.5s` on, then `0,0`) passed with **`drops=0`, `errors=0`**, continuous ~315 Hz packet flow (`+158` during / `+318` post), and zero PnP error devices.

## Known Limits

- **`Share` / Switch `Capture` (`slot 15`):** Currently disabled (`0xFF`). Not exposed over PC05 XInput mode; capturing its raw BT bit requires a brief direct Windows BT session.
- **`Report 0x02` Defensive Edges:** Non-Home `buf[1]` bits (`0x01..0x7F`) or `buf[2]` consumer keys can clear cached Home while Home is held (see [docs/offsets.md](docs/offsets.md) for the offline fuzzer summary and `len == 0` guard note; `buf[2]` check is outside the remaining `6` B cave headroom).
- **`Controller (FMD U Disk)` in `joy.cpl`:** Stale per-user Windows registry cache (`HKCU\System\CurrentControlSet\Control\MediaProperties\PrivateProperties\Joystick\OEM\VID_045E&PID_028E\OEMName`), **not** a firmware string. The live PC05 HID product string is `Controller (GuliKit X)`.
- **Idle Stick Offset (XInput only):** G7 Pro 8-bit sticks idle slightly off `0x80`, appearing as small values in un-deadzoned XInput. Switch Pro mode (`0x10015bf2`) already enforces a `0x12c` (`~14.6%`) deadzone.

## Bootloader Rollback (Stock Recovery)

1. Put PC05 into bootloader mode using its side button until the `GuliKitPC05` USB drive mounts (FAT, `~462 KB` free).
2. Copy your untouched backup of official `PC05_V2.0.bin` (`9a3201856e40f64e3a9612e8696f13d62c8c0d9d9c6e4ad0f0b8d05ca19dd37d`) to `<DRIVE>:\PC05_V2.0.bin`.
3. Wait for the drive to auto-unmount and reboot (do not unplug mid-write).

See [docs/offsets.md](docs/offsets.md) for full address tables and offline fuzzer results.
## License

The original source code, tests, and original documentation in this repository are licensed under the [MIT License](LICENSE), copyright (c) 2026 LanceOsom. This grant does not cover third-party firmware, vendor-owned code or excerpts, or third-party trademarks. Their respective rights holders retain their rights; no permission to redistribute vendor firmware is granted. The experimental firmware risk notice above remains applicable.
