#!/usr/bin/env python3
"""Standalone stdlib-only CLI patcher for GuliKit Hyperlink 2 (PC05 V2.0).

Targets GameSir G7 Pro (Classic BT, Report 0x07 + Col01 Report 0x02 Home)
by repurposing controller table slot idx 8 ('GuliKit Controller XW') and
the unused 'TEST Pro Controller BLE' handler cave (0x10014b64..0x10014bf5).

Produces byte-identical Draft v2:
  Stock SHA-256 : 9a3201856e40f64e3a9612e8696f13d62c8c0d9d9c6e4ad0f0b8d05ca19dd37d
  Draft v2 SHA  : 5eb062947b64019ddd885da78940fbf799073d0adc5aacb703b12ec63d51aca4

This script NEVER flashes hardware and NEVER bundles firmware binaries.
"""

from __future__ import annotations

import argparse
import hashlib
import pathlib
import struct
import sys

EXPECTED_SIZE = 88392
EXPECTED_STOCK_SHA256 = "9a3201856e40f64e3a9612e8696f13d62c8c0d9d9c6e4ad0f0b8d05ca19dd37d"
REFERENCE_DRAFT_V2_SHA256 = "5eb062947b64019ddd885da78940fbf799073d0adc5aacb703b12ec63d51aca4"

BASE = 0x10003000

# Verified firmware offsets / virtual addresses in PC05_V2.0.bin
NAME_OFF = 0x01535C              # 'GuliKit Controller XW\0' (22 bytes incl. NUL)
NAME_SLOT_LEN = 22
EXPECTED_NAME = b"GuliKit Controller XW\x00"

IDX8_TBL_OFF = 0x014460          # 16-byte button bit-index map for ctrl_idx == 8

HOOK_VA = 0x100165F2             # inside 0x100165e0 (replaces 12 bytes ..0x100165fd)
HOOK_OFF = HOOK_VA - BASE
EXPECTED_HOOK_BYTES = bytes.fromhex("082902d1112a00d109212160")

IDX10_CALL_VA = 0x10014B56       # Index 10 ('TEST Pro Controller BLE') BL to 0x10014b64
IDX10_CALL_OFF = IDX10_CALL_VA - BASE
EXPECTED_IDX10_CALL = bytes.fromhex("00f005f8")

CAVE_VA = 0x10014B64             # repurposed cave (146 bytes before 0x10014bf6)
CAVE_OFF = CAVE_VA - BASE
CAVE_MAX_LEN = 0x10014BF6 - CAVE_VA  # 146 bytes

IDX8_W4_OFF = 0x0145C0           # va 0x100175c0, idx 8 rumble callback slot
OLD_IDX8_W4 = 0x1001641F         # stock Xbox rumble callback
NOOP_W4_OFF = 0x00B0B0           # va 0x1000e0b0: movs r0, #0; bx lr
EXPECTED_NOOP_STUB = b"\x00\x20\x70\x47"
NOOP_W4_THUMB = 0x1000E0B1       # Thumb function pointer to 0x1000e0b0

HAT_HELPER_VA = 0x1000EDF4       # 0-based hat (0..7) -> D-pad bits 0x00100000..0x00800000
INV_HELPER_VA = 0x10011544       # clamped s16 negate (-32768 -> +32767)

# Reconciled against live Windows BT HID + XInputGetStateEx (ordinal 100) captures
G7_CONFIG = {
    "remote_name": b"GameSir-G7 Pro",
    "report_id": 0x07,
    "home_report_id": 0x02,      # Col01 Report 0x02: buf[1] bit 7 -> bit 17 (Guide 0x0400)
    "min_len": 11,
    "lx_off": 1,                 # 0xFF = Right
    "ly_off": 2,                 # 0x00 = Up (inverted)
    "rx_off": 3,                 # 0xFF = Right
    "ry_off": 4,                 # 0x00 = Up (inverted; live Up=+32767, Down=-32512)
    "lt_off": 8,                 # analog 0..255
    "rt_off": 9,                 # analog 0..255
    "invert_ly": True,
    "invert_ry": True,
    # idx 8 button bit-index table @ 0x014460 (16 slots -> Switch Pro out_mode=1 @ 0x0144a0)
    "idx8_btn_bits": [
        0,     # slot  0: A (buf[6] 0x01)      -> Switch B
        1,     # slot  1: B (buf[6] 0x02)      -> Switch A
        3,     # slot  2: X (buf[6] 0x08)      -> Switch Y
        4,     # slot  3: Y (buf[6] 0x10)      -> Switch X
        6,     # slot  4: LB (buf[6] 0x40)     -> Switch L
        7,     # slot  5: RB (buf[6] 0x80)     -> Switch R
        10,    # slot  6: View (buf[7] 0x04)   -> Switch Minus
        11,    # slot  7: Menu (buf[7] 0x08)   -> Switch Plus
        13,    # slot  8: L3 (buf[7] 0x20)     -> Switch L3
        14,    # slot  9: R3 (buf[7] 0x40)     -> Switch R3
        20,    # slot 10: D-pad Up    (0x0)    -> 0x00100000
        21,    # slot 11: D-pad Down  (0x4)    -> 0x00200000
        22,    # slot 12: D-pad Left  (0x6)    -> 0x00400000
        23,    # slot 13: D-pad Right (0x2)    -> 0x00800000
        17,    # slot 14: Home (Col01 0x02:80) -> 0x00020000
        0xFF,  # slot 15: Share/Capture        -> disabled (unmapped)
    ],
}


# ---------------------------------------------------------------------------
# Minimal ARMv7-M Thumb-16 / Thumb-32 helpers (stdlib-only)
# ---------------------------------------------------------------------------
def thumb_expand_imm(i: int, imm3: int, imm8: int) -> int:
    imm12 = (i << 11) | (imm3 << 8) | imm8
    top = (imm12 >> 10) & 3
    if top == 0:
        sub = (imm12 >> 8) & 3
        if sub == 0:
            return imm8
        if sub == 1:
            return (imm8 << 16) | imm8
        if sub == 2:
            return (imm8 << 24) | (imm8 << 8)
        return (imm8 << 24) | (imm8 << 16) | (imm8 << 8) | imm8
    unrot = 0x80 | (imm12 & 0x7F)
    rot = (imm12 >> 7) & 0x1F
    return ((unrot >> rot) | (unrot << (32 - rot))) & 0xFFFFFFFF


def t16(hw: int) -> bytes:
    return struct.pack("<H", hw & 0xFFFF)


def t32(hw1: int, hw2: int) -> bytes:
    return struct.pack("<2H", hw1 & 0xFFFF, hw2 & 0xFFFF)


def enc_nop() -> bytes:
    return t16(0xBF00)


def enc_movs_imm(rd: int, imm8: int) -> bytes:
    return t16(0x2000 | (rd << 8) | (imm8 & 0xFF))


def enc_cmp_imm(rn: int, imm8: int) -> bytes:
    return t16(0x2800 | (rn << 8) | (imm8 & 0xFF))


def enc_lsls_imm(rd: int, rm: int, imm5: int) -> bytes:
    return t16(0x0000 | ((imm5 & 0x1F) << 6) | (rm << 3) | rd)


def enc_lsrs_imm(rd: int, rm: int, imm5: int) -> bytes:
    return t16(0x0800 | ((imm5 & 0x1F) << 6) | (rm << 3) | rd)


def enc_ldrb_imm(rt: int, rn: int, imm5: int) -> bytes:
    return t16(0x7800 | ((imm5 & 0x1F) << 6) | (rn << 3) | rt)


def enc_strb_imm(rt: int, rn: int, imm5: int) -> bytes:
    return t16(0x7000 | ((imm5 & 0x1F) << 6) | (rn << 3) | rt)


def enc_ldrh_imm(rt: int, rn: int, imm: int) -> bytes:
    assert imm % 2 == 0 and 0 <= imm <= 62
    return t16(0x8800 | ((imm // 2) << 6) | (rn << 3) | rt)


def enc_strh_imm(rt: int, rn: int, imm: int) -> bytes:
    assert imm % 2 == 0 and 0 <= imm <= 62
    return t16(0x8000 | ((imm // 2) << 6) | (rn << 3) | rt)


def enc_ldr_imm(rt: int, rn: int, imm: int) -> bytes:
    assert imm % 4 == 0 and 0 <= imm <= 124
    return t16(0x6800 | ((imm // 4) << 6) | (rn << 3) | rt)


def enc_str_imm(rt: int, rn: int, imm: int) -> bytes:
    assert imm % 4 == 0 and 0 <= imm <= 124
    return t16(0x6000 | ((imm // 4) << 6) | (rn << 3) | rt)


def enc_orrs_reg(rdn: int, rm: int) -> bytes:
    return t16(0x4300 | (rm << 3) | rdn)


def enc_sxth(rd: int, rm: int) -> bytes:
    return t16(0xB200 | (rm << 3) | rd)


def enc_and_w_imm8(rd: int, rn: int, imm8: int) -> bytes:
    assert 0 <= imm8 <= 0xFF
    return t32(0xF000 | rn, (rd << 8) | imm8)


def enc_orr_w_0x20000(rd: int, rn: int) -> bytes:
    assert thumb_expand_imm(1, 3, 0x00) == 0x00020000
    return t32(0xF440 | rn, (3 << 12) | (rd << 8) | 0x00)


def enc_bic_w_0x20000(rd: int, rn: int) -> bytes:
    assert thumb_expand_imm(1, 3, 0x00) == 0x00020000
    return t32(0xF420 | rn, (3 << 12) | (rd << 8) | 0x00)


def enc_sub_w_imm8(rd: int, rn: int, imm8: int) -> bytes:
    assert 0 <= imm8 <= 0xFF
    return t32(0xF1A0 | rn, (rd << 8) | imm8)


def enc_pop_w(reg_mask: int) -> bytes:
    return t32(0xE8BD, reg_mask & 0xFFFF)


def enc_b_t16(pc_va: int, target_va: int) -> bytes:
    offset = target_va - (pc_va + 4)
    assert offset % 2 == 0 and -2048 <= offset <= 2046, f"b out of range: {offset}"
    return t16(0xE000 | ((offset // 2) & 0x7FF))


def enc_b_cond_t16(pc_va: int, target_va: int, cond: int) -> bytes:
    offset = target_va - (pc_va + 4)
    assert offset % 2 == 0 and -256 <= offset <= 254, f"b.cond out of range: {offset}"
    return t16(0xD000 | (cond << 8) | ((offset // 2) & 0xFF))


def enc_b_cond_w(pc_va: int, target_va: int, cond: int) -> bytes:
    offset = target_va - (pc_va + 4)
    assert offset % 2 == 0 and -(1 << 20) <= offset < (1 << 20), f"b.cond.w out of range: {offset}"
    imm21 = offset & 0x1FFFFF
    s_bit = (imm21 >> 20) & 1
    j2 = (imm21 >> 19) & 1
    j1 = (imm21 >> 18) & 1
    imm6 = (imm21 >> 12) & 0x3F
    imm11 = (imm21 >> 1) & 0x7FF
    hw1 = 0xF000 | (s_bit << 10) | (cond << 6) | imm6
    hw2 = 0x8000 | (j1 << 13) | (j2 << 11) | imm11
    return t32(hw1, hw2)


def enc_bl(pc_va: int, target_va: int) -> bytes:
    offset = target_va - (pc_va + 4)
    assert offset % 2 == 0 and -(1 << 24) <= offset < (1 << 24), f"bl out of range: {offset}"
    imm25 = offset & 0x1FFFFFF
    s_bit = (imm25 >> 24) & 1
    i1 = (imm25 >> 23) & 1
    i2 = (imm25 >> 22) & 1
    imm10 = (imm25 >> 12) & 0x3FF
    imm11 = (imm25 >> 1) & 0x7FF
    j1 = ((~i1) ^ s_bit) & 1
    j2 = ((~i2) ^ s_bit) & 1
    hw1 = 0xF000 | (s_bit << 10) | imm10
    hw2 = 0xD000 | (j1 << 13) | (j2 << 11) | imm11
    return t32(hw1, hw2)


def build_report07_handler(cfg: dict, base_va: int) -> bytes:
    """Build Thumb-2 handler for G7 Pro Report 0x07 + Col01 Report 0x02 Home.

    Entry state (from 0x100165e0 stack frame {r2,r3,r4,r5,r6,r7,r8,lr}):
      r1 = ctrl_idx (8), r2 = len, r4 = out_struct, r6 = hid_buf, r7 = state_ptr
    """
    pop_mask = 0x81FC  # {r2, r3, r4, r5, r6, r7, r8, pc}
    code = bytearray()

    def cur_va() -> int:
        return base_va + len(code)

    # Dispatch Report ID: 0x07 (gamepad) or 0x02 (Home/Xbox)
    code += enc_ldrb_imm(0, 6, 0)                  # ldrb r0, [r6, #0]
    code += enc_cmp_imm(0, cfg["report_id"])       # cmp  r0, #0x07
    patch_beq_07 = len(code)
    code += enc_nop()                              # beq  handle_07
    code += enc_cmp_imm(0, cfg["home_report_id"])  # cmp  r0, #0x02
    patch_bne_fail1 = len(code)
    code += enc_nop()                              # bne  fail
    code += enc_cmp_imm(2, 2)                      # cmp  r2, #2
    patch_bcc_fail2 = len(code)
    code += enc_nop()                              # bcc  fail

    # Report 0x02: Home/Xbox button (buf[1] bit 7 -> cached [r7+0] + [r4+4] bit 17)
    code += enc_ldrb_imm(0, 6, 1)                  # ldrb r0, [r6, #1]
    code += enc_lsrs_imm(0, 0, 7)                  # lsrs r0, r0, #7
    code += enc_strb_imm(0, 7, 0)                  # strb r0, [r7, #0]
    code += enc_lsls_imm(0, 0, 17)                 # lsls r0, r0, #17
    code += enc_ldr_imm(1, 4, 4)                   # ldr  r1, [r4, #4]
    code += enc_bic_w_0x20000(1, 1)                # bic.w r1, r1, #0x20000
    code += enc_orrs_reg(1, 0)                     # orrs r1, r0
    code += enc_str_imm(1, 4, 4)                   # str  r1, [r4, #4]
    patch_b_ok = len(code)
    code += enc_nop()                              # b    ok

    # handle_07: validate len >= 11
    h07_va = cur_va()
    code += enc_cmp_imm(2, cfg["min_len"])         # cmp  r2, #11
    patch_bcc_fail3 = len(code)
    code += enc_nop()                              # bcc  fail

    # Hat switch: buf[5] low nibble (0-based 0..7, 0x0f=neutral) -> 0x1000edf4
    code += enc_ldrb_imm(0, 6, 5)
    code += enc_and_w_imm8(0, 0, 0x0F)
    code += enc_bl(cur_va(), HAT_HELPER_VA)

    # Buttons: buf[6..7] u16le OR'd with hat D-pad bits + cached Home [r7+0]
    code += enc_ldrh_imm(5, 6, 6)
    code += enc_orrs_reg(5, 0)
    code += enc_ldrb_imm(0, 7, 0)
    code += enc_lsls_imm(0, 0, 31)
    patch_beq_skip_home = len(code)
    code += enc_nop()                              # beq  skip_home
    code += enc_orr_w_0x20000(5, 5)                # orr.w r5, r5, #0x20000
    skip_home_va = cur_va()
    code += enc_str_imm(5, 4, 4)                   # str  r5, [r4, #4]

    # Sticks: u8 [0..255] -> s16 (val - 0x80) << 8, Y inverted via 0x10011544
    stick_specs = [
        (cfg["lx_off"], 0x08, False),
        (cfg["ly_off"], 0x0A, cfg["invert_ly"]),
        (cfg["rx_off"], 0x0C, False),
        (cfg["ry_off"], 0x0E, cfg["invert_ry"]),
    ]
    for src_off, dst_off, inv in stick_specs:
        code += enc_ldrb_imm(0, 6, src_off)
        code += enc_sub_w_imm8(0, 0, 0x80)
        code += enc_lsls_imm(0, 0, 8)
        if inv:
            code += enc_sxth(0, 0)
            code += enc_bl(cur_va(), INV_HELPER_VA)
        code += enc_strh_imm(0, 4, dst_off)

    # Triggers: u8 [0..255] -> s16 val << 7 (0..32640, exact round-trip with >> 7)
    code += enc_ldrb_imm(0, 6, cfg["lt_off"])
    code += enc_lsls_imm(0, 0, 7)
    code += enc_strh_imm(0, 4, 0x10)
    code += enc_ldrb_imm(0, 6, cfg["rt_off"])
    code += enc_lsls_imm(0, 0, 7)
    code += enc_strh_imm(0, 4, 0x12)

    # ok: return 1
    ok_va = cur_va()
    code += enc_movs_imm(0, 1)
    code += enc_pop_w(pop_mask)

    # fail: return 0
    fail_va = cur_va()
    code += enc_movs_imm(0, 0)
    code += enc_pop_w(pop_mask)

    # Back-patch branches (cond: 0=EQ, 1=NE, 3=CC/LO)
    code[patch_beq_07 : patch_beq_07 + 2] = enc_b_cond_t16(base_va + patch_beq_07, h07_va, 0)
    code[patch_bne_fail1 : patch_bne_fail1 + 2] = enc_b_cond_t16(base_va + patch_bne_fail1, fail_va, 1)
    code[patch_bcc_fail2 : patch_bcc_fail2 + 2] = enc_b_cond_t16(base_va + patch_bcc_fail2, fail_va, 3)
    code[patch_b_ok : patch_b_ok + 2] = enc_b_t16(base_va + patch_b_ok, ok_va)
    code[patch_bcc_fail3 : patch_bcc_fail3 + 2] = enc_b_cond_t16(base_va + patch_bcc_fail3, fail_va, 3)
    code[patch_beq_skip_home : patch_beq_skip_home + 2] = enc_b_cond_t16(base_va + patch_beq_skip_home, skip_home_va, 0)

    return bytes(code)


def verify_stock_image(orig: bytes) -> str:
    if len(orig) != EXPECTED_SIZE:
        raise ValueError(f"Unexpected firmware size: {len(orig)} (expected {EXPECTED_SIZE})")
    orig_sha = hashlib.sha256(orig).hexdigest()
    if orig_sha != EXPECTED_STOCK_SHA256:
        raise ValueError(f"Stock SHA-256 mismatch: {orig_sha} (expected {EXPECTED_STOCK_SHA256})")

    # Fail-closed original-byte guards across all patched sites
    old_name = orig[NAME_OFF : NAME_OFF + NAME_SLOT_LEN]
    if old_name != EXPECTED_NAME:
        raise ValueError(f"Patch 1 guard failed at 0x{NAME_OFF:06x}: {old_name!r}")

    old_hook = orig[HOOK_OFF : HOOK_OFF + 12]
    if old_hook != EXPECTED_HOOK_BYTES:
        raise ValueError(f"Patch 3 guard failed at 0x{HOOK_VA:08x}: {old_hook.hex()}")

    old_idx10 = orig[IDX10_CALL_OFF : IDX10_CALL_OFF + 4]
    if old_idx10 != EXPECTED_IDX10_CALL:
        raise ValueError(f"Patch 4 guard failed at 0x{IDX10_CALL_VA:08x}: {old_idx10.hex()}")

    noop_stub = orig[NOOP_W4_OFF : NOOP_W4_OFF + 4]
    if noop_stub != EXPECTED_NOOP_STUB:
        raise ValueError(f"Patch 6 stub guard failed at 0x{NOOP_W4_OFF:06x}: {noop_stub.hex()}")

    old_w4 = struct.unpack_from("<I", orig, IDX8_W4_OFF)[0]
    if old_w4 != OLD_IDX8_W4:
        raise ValueError(f"Patch 6 slot guard failed at 0x{IDX8_W4_OFF:06x}: 0x{old_w4:08x}")

    return orig_sha


def apply_patch(orig: bytes) -> tuple[bytes, int, list[tuple[int, int]], int]:
    draft = bytearray(orig)

    # Patch 1: Remote name at 0x01535c ('GuliKit Controller XW\0', 22 bytes)
    new_name = G7_CONFIG["remote_name"] + b"\x00"
    assert len(new_name) <= NAME_SLOT_LEN
    draft[NAME_OFF : NAME_OFF + NAME_SLOT_LEN] = new_name.ljust(NAME_SLOT_LEN, b"\x00")

    # Patch 2: idx 8 button bit-index table at 0x014460 (16 bytes)
    btn_tbl = bytes(G7_CONFIG["idx8_btn_bits"])
    assert len(btn_tbl) == 16
    draft[IDX8_TBL_OFF : IDX8_TBL_OFF + 16] = btn_tbl

    # Patch 3: Hook at 0x100165f2 (file 0x0135f2, 12 bytes)
    hook = bytearray()
    hook += enc_str_imm(1, 4, 0)
    hook += enc_cmp_imm(1, 8)
    hook += enc_b_cond_w(HOOK_VA + len(hook), CAVE_VA, 0)
    hook += enc_nop() + enc_nop()
    assert len(hook) == 12
    draft[HOOK_OFF : HOOK_OFF + 12] = hook

    # Patch 4: 4-byte NOP guard at 0x10014b56 (Index 10 'TEST Pro Controller BLE')
    draft[IDX10_CALL_OFF : IDX10_CALL_OFF + 4] = enc_nop() + enc_nop()

    # Patch 5: Report 0x07 + 0x02 Home handler in isolated cave 0x10014b64
    handler = build_report07_handler(G7_CONFIG, CAVE_VA)
    if len(handler) > CAVE_MAX_LEN:
        raise ValueError(f"Handler overflow: {len(handler)} > {CAVE_MAX_LEN}")
    draft[CAVE_OFF : CAVE_OFF + len(handler)] = handler

    # Patch 6: Repoint idx 8 w4 rumble callback (0x0145c0) -> stock no-op stub 0x1000e0b1
    struct.pack_into("<I", draft, IDX8_W4_OFF, NOOP_W4_THUMB)

    # Post-patch assertions
    assert len(draft) == EXPECTED_SIZE
    assert list(draft[IDX8_TBL_OFF : IDX8_TBL_OFF + 16]) == G7_CONFIG["idx8_btn_bits"]
    assert struct.unpack_from("<I", draft, IDX8_W4_OFF)[0] == NOOP_W4_THUMB

    diff_offs = [i for i in range(len(orig)) if orig[i] != draft[i]]
    ranges: list[tuple[int, int]] = []
    for o in diff_offs:
        if not ranges or o > ranges[-1][1] + 1:
            ranges.append((o, o))
        else:
            ranges[-1] = (ranges[-1][0], o)

    return bytes(draft), len(handler), ranges, len(diff_offs)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Patch stock GuliKit PC05_V2.0.bin for GameSir G7 Pro (Classic BT Report 0x07).",
    )
    parser.add_argument("--input", required=True, type=pathlib.Path, help="Path to stock PC05_V2.0.bin")
    parser.add_argument("--output", type=pathlib.Path, help="Path to write patched output .bin")
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Validate stock SHA-256 and all original-byte guards without writing an output file.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if not args.verify_only and args.output is None:
        print("ERROR: --output is required unless --verify-only is specified.", file=sys.stderr)
        return 2
    if args.output is not None and args.output.resolve() == args.input.resolve():
        print("ERROR: --output must not overwrite --input.", file=sys.stderr)
        return 2

    orig = args.input.read_bytes()
    orig_sha = verify_stock_image(orig)
    print(f"Input OK: {args.input.name} ({len(orig)} bytes, SHA-256={orig_sha})")
    print("All 5 original-byte guards PASSED (Patches 1, 3, 4, 6 stub & slot).")

    if args.verify_only:
        return 0

    draft, handler_len, ranges, total_diff = apply_patch(orig)
    draft_sha = hashlib.sha256(draft).hexdigest()
    args.output.write_bytes(draft)

    print(f"Output written: {args.output.name} ({len(draft)} bytes, delta=0)")
    print(f"Output SHA-256: {draft_sha}")
    if draft_sha == REFERENCE_DRAFT_V2_SHA256:
        print("Matches Draft v2 reference SHA-256 EXACTLY.")
    else:
        print(f"WARNING: differs from Draft v2 reference SHA-256 ({REFERENCE_DRAFT_V2_SHA256})")
    print(f"Handler size  : {handler_len} / {CAVE_MAX_LEN} bytes (headroom={CAVE_MAX_LEN - handler_len} bytes)")
    print(f"Total changed : {total_diff} bytes across {len(ranges)} contiguous range(s):")
    for a, b in ranges:
        print(f"  0x{a:06x}..0x{b:06x} ({b - a + 1} B, va 0x{BASE + a:08x}..0x{BASE + b:08x})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
