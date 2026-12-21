# PC05 V2.0 Reverse-Engineering Offsets & Audit Summary

All addresses apply to stock `PC05_V2.0.bin` (`88,392` B, SHA-256 `9a3201856e40f64e3a9612e8696f13d62c8c0d9d9c6e4ad0f0b8d05ca19dd37d`) loaded at XIP base **`0x10003000`**.

## Firmware & Patch Footprint

- **File Size:** `88,392` B (`0x15948`), plaintext ARMv7-M Thumb-2 LE.
- **Integrity / Footer:** Zero in-file CRC or signature check. Keil scatter-load table (`0x0153f8..0x015427`) terminates at `0x10018948 == EOF 0x015948`.
- **Draft v2 Diff:** `183` changed bytes across `10` contiguous ranges (output SHA-256 `5eb062947b64019ddd885da78940fbf799073d0adc5aacb703b12ec63d51aca4`).
- **Cave Budget:** `0x10014b64..0x10014bef` = **`140 / 146` B** (`6` B remaining before `0x10014bf6`).

## Key Functions & Tables

| File Offset | Virtual Address | Symbol / Purpose |
|---|---|---|
| `0x0002b4` | `0x100032b4` | `strcmp` used by controller allowlist matching |
| `0x00b0b0` | `0x1000e0b0` | Leaf stub `movs r0, #0; bx lr` (Thumb ptr `0x1000e0b1`, Patch 6 `w4` target) |
| `0x00ac6c` | `0x1000dc6c` | Remote name lookup against controller table (`idx 1..8` Classic, `9..10` BLE) |
| `0x00acb4` | `0x1000dcb4` | `SERVICE_DISCOVERY_CFM` handler (`0x1000dcd4` overrides `idx 4`/`8` VID:PID to `0x045E:0x02FD`) |
| `0x00ae9e` | `0x1000de9e` | `w4` caller (`cntlr_rumble_once_to`) — **no NULL check** before `blx r2` |
| `0x00af04` | `0x1000df04` | `w4` caller (host rumble dispatch) — **no NULL check** before `blx r2` |
| `0x00bdf4` | `0x1000edf4` | 0-based hat `TBB` helper (`0..7` → `0x00100000..0x00800000`, `>= 8` → `0`) |
| `0x00ce00` | `0x1000fe00` | USB report dispatch (`0x1000fe76` tests bit 17 for XInput Guide endpoint) |
| `0x00d0d4` | `0x100100d4` | Button remapper (explicitly skips `0xFF` entries at `0x100100f0`) |
| `0x00e544` | `0x10011544` | Clamped `s16` negate (`-32768` → `+32767`) |
| `0x011b56` | `0x10014b56` | Index 10 (`TEST Pro Controller BLE`) call site → patched to `nop; nop` |
| `0x011b64` | `0x10014b64` | Repurposed cave hosting G7 Pro `Report 0x07` + `Col01 Report 0x02` handler |
| `0x012b90` | `0x10015b90` | Switch Pro Report `0x30` builder (`0x10015bf2` enforces `0x12c` stick deadzone; `ZL`/`ZR` use `cbz`) |
| `0x01341e` | `0x1001641e` | Stock `idx 4/8/9` `w4` rumble callback (`0x1001641f`) |
| `0x013428` | `0x10016428` | Stock `idx 4/8/9` `w5` periodic Switch Pro tick |
| `0x0134dc` | `0x100164dc` | Xbox 360 XInput report builder (`lsrs r0, r0, #7` trigger scaling) |
| `0x0135e0` | `0x100165e0` | `0x02FD` Xbox Classic parser entry (hooked at `0x100165f2` for `ctrl_idx == 8`) |
| `0x0143e0` | `0x100173e0` | Button remapper table base (`idx 8` @ `0x014460`, Switch out @ `0x0144a0`, XInput out @ `0x0144b0`) |
| `0x0144f0` | `0x100174f0` | Controller table base (`stride 0x18`, `idx 0..10`; `idx 8` `w4` @ `0x0145c0`) |
| `0x01535c` | `0x1001835c` | `idx 8` BT remote name slot (`22` B incl. NUL, `'GuliKit Controller XW'` → `'GameSir-G7 Pro'`) |

## `idx 8` Button Bit-Index Table (`0x014460`)

| Slot | Source Bit / Value | Internal Bit | Switch Pro (`0x0144a0`) | Status |
|---|---|---|---|---|
| 0 | `A` (`buf[6] & 0x01`) | `0` | `B` | Verified live |
| 1 | `B` (`buf[6] & 0x02`) | `1` | `A` | Verified live |
| 2 | `X` (`buf[6] & 0x08`) | `3` | `Y` | Verified live |
| 3 | `Y` (`buf[6] & 0x10`) | `4` | `X` | Verified live |
| 4 | `LB` (`buf[6] & 0x40`) | `6` | `L` | Verified live |
| 5 | `RB` (`buf[6] & 0x80`) | `7` | `R` | Verified live |
| 6 | `View` (`buf[7] & 0x04`) | `10` | `Minus` | Verified live |
| 7 | `Menu` (`buf[7] & 0x08`) | `11` | `Plus` | Verified live |
| 8 | `L3` (`buf[7] & 0x20`) | `13` | `L3` | Verified live |
| 9 | `R3` (`buf[7] & 0x40`) | `14` | `R3` | Verified live |
| 10–13 | D-pad (`buf[5] & 0x0F`, 0-based) | `20..23` | Up/Down/Left/Right | Verified live |
| 14 | `Home` (`Col01 Report 0x02`, `buf[1] & 0x80`) | `17` | `Home` (XInput Guide `0x0400`) | Verified live |
| 15 | `Share` | `0xFF` | Disabled (`Capture` unmapped) | Uncaptured |

## Offline Thumb-2 Fuzzer Results (Draft v2)

Instruction-accurate Thumb-2 emulation of `0x10014b64..0x10014bef` with `r1..r3` poisoned across every `BL` and OOB read detection on `hid_buf`:

- **Result:** **`648 / 651` passed** (`3` defensive edge-case failures).
- **Passing:** `len 1..64` truncated/oversized `0x07` & `0x02` frames, all 254 unknown report IDs (`0x00..0xFF`), all 256 `buf[5]` hat values, stick/trigger extremes (`0x00, 0x01, 0x7F, 0x80, 0x81, 0xFE, 0xFF`), `r8`/stack balance, Home toggle preserving other buttons, and `Report 0x07` preserving cached Home.
- **Defensive Failures (Non-Blocking in Draft v2):**
  1. `len0_oob`: `len == 0` reads `hid_buf[0]` before length guard (still returns `0`).
  2. `r02_non_home_preserves_guide`: `127/127` non-Home `buf[1]` values (`0x01..0x7F`) on `Report 0x02` clear cached Home.
  3. `r02_byte2_preserves_guide`: `Report 0x02` `[02 00 01]` clears cached Home (outside the remaining `6` B cave headroom).
- **Zero-Cost Hardening Option:** Replacing 4× 4-byte `sub.w r0, r0, #0x80` with 4× 2-byte `subs r0, #0x80` (`0x3880`) reclaims `8` B—enough to add both `cmp r2, #0; beq fail` and `lsls r1, r0, #25; bne fail` while staying at `140 / 146` B.

## Static Verification Notes

- All 6 firmware `cmp rN, #8` sites are safe/beneficial (`0x1000df70` already skips connect-time rumble pulse `0x1000de04` for `idx 8`).
- All 3 callers of `w4` paths (`0x1001520a`, `0x100162fe`, `0x10015802`) discard `r0`.
- Zero binary xrefs enter `0x10014b54..0x10014c00` other than the NOP'd `0x10014b56` call site.
