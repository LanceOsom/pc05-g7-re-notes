# Synthetic non-firmware tests only; no firmware is fetched, reconstructed, bundled, or flashed.
from __future__ import annotations

import contextlib
import io
import os
import pathlib
import re
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import patch_pc05_g7 as p

FORBIDDEN_SUFFIXES = frozenset({".bin", ".zip", ".img", ".uf2", ".hex", ".elf", ".pcap", ".pcapng"})
FORBIDDEN_NAMES = ("btsnoop", "report07_map")
SKIP_DIRS = frozenset({".git", ".ruff_cache", ".pytest_cache", "__pycache__", "test-artifacts"})
PROFILE_PATH_RE = re.compile(r"(?i)\b[a-z]:[/\\]+(?:u" + r"sers|docu" + r"ments)[/\\]")
EDITING_PATH_RE = re.compile(r"(?i)\bd:[/\\]+ed" + r"iting\b")
USES_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}$")


def _synthetic_image() -> bytes:
    buf = bytearray([0xA5]) * p.EXPECTED_SIZE
    for offset, value in (
        (p.NAME_OFF, p.EXPECTED_NAME),
        (p.HOOK_OFF, p.EXPECTED_HOOK_BYTES),
        (p.IDX10_CALL_OFF, p.EXPECTED_IDX10_CALL),
        (p.NOOP_W4_OFF, p.EXPECTED_NOOP_STUB),
        (p.IDX8_W4_OFF, p.OLD_IDX8_W4.to_bytes(4, "little")),
    ):
        buf[offset : offset + len(value)] = value
    return bytes(buf)


def _tracked_files() -> list[pathlib.Path]:
    proc = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "ls-files", "-z"],
        capture_output=True,
        check=False,
    )
    if proc.returncode == 0 and proc.stdout:
        items = [rel.decode("utf-8", errors="replace") for rel in proc.stdout.split(b"\x00") if rel]
        return [REPO_ROOT / rel for rel in items if (REPO_ROOT / rel).is_file()]
    files: list[pathlib.Path] = []
    for root, dirs, names in os.walk(REPO_ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in names:
            files.append(pathlib.Path(root) / name)
    return files


class PatchPC05Tests(unittest.TestCase):
    def test_synthetic_apply_patch_deterministic_and_within_cave(self) -> None:
        img = _synthetic_image()
        snapshot = bytes(img)
        out1, handler_len1, ranges1, diff1 = p.apply_patch(img)
        out2, handler_len2, ranges2, diff2 = p.apply_patch(img)
        self.assertEqual(img, snapshot)
        self.assertEqual(out1, out2)
        self.assertEqual(ranges1, ranges2)
        self.assertEqual(diff1, diff2)
        self.assertEqual(len(out1), p.EXPECTED_SIZE)
        self.assertEqual(handler_len1, 140)
        self.assertEqual(handler_len1, handler_len2)
        self.assertLessEqual(handler_len1, p.CAVE_MAX_LEN)
        name_slot = out1[p.NAME_OFF : p.NAME_OFF + p.NAME_SLOT_LEN]
        self.assertTrue(name_slot.startswith(b"GameSir-G7 Pro\x00"))
        self.assertEqual(list(out1[p.IDX8_TBL_OFF : p.IDX8_TBL_OFF + 16]), p.G7_CONFIG["idx8_btn_bits"])
        self.assertEqual(struct.unpack_from("<I", out1, p.IDX8_W4_OFF)[0], p.NOOP_W4_THUMB)

    def test_verify_stock_image_rejects_wrong_size_and_synthetic_hash(self) -> None:
        for bad in (b"", b"\x00" * (p.EXPECTED_SIZE - 1), b"\x00" * (p.EXPECTED_SIZE + 1)):
            with self.assertRaisesRegex(ValueError, "Unexpected firmware size"):
                p.verify_stock_image(bad)
        with self.assertRaisesRegex(ValueError, "Stock SHA-256 mismatch"):
            p.verify_stock_image(_synthetic_image())

    def test_cli_fail_closed_in_temp_dir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pc05-synth-") as tmp:
            tmp_dir = pathlib.Path(tmp)
            inp = tmp_dir / "synthetic_input.bin"
            out = tmp_dir / "synthetic_output.bin"
            data = _synthetic_image()
            inp.write_bytes(data)

            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc_missing = p.main(["--input", str(inp)])
            self.assertEqual(rc_missing, 2)

            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc_same = p.main(["--input", str(inp), "--output", str(inp)])
            self.assertEqual(rc_same, 2)
            self.assertEqual(inp.read_bytes(), data)

            with self.assertRaisesRegex(ValueError, "Stock SHA-256 mismatch"):
                p.main(["--input", str(inp), "--verify-only"])

            with self.assertRaisesRegex(ValueError, "Stock SHA-256 mismatch"):
                p.main(["--input", str(inp), "--output", str(out)])
            self.assertFalse(out.exists())

    def test_repo_guardrails_no_binaries_captures_or_personal_paths(self) -> None:
        files = _tracked_files()
        self.assertGreater(len(files), 0)
        for path in files:
            rel = path.relative_to(REPO_ROOT).as_posix()
            self.assertNotIn(path.suffix.lower(), FORBIDDEN_SUFFIXES, rel)
            lower_name = path.name.lower()
            for token in FORBIDDEN_NAMES:
                self.assertNotIn(token, lower_name, rel)
            raw = path.read_bytes()
            if b"\x00" in raw[:8192]:
                continue
            text = raw.decode("utf-8", errors="replace")
            self.assertIsNone(PROFILE_PATH_RE.search(text), rel)
            self.assertIsNone(EDITING_PATH_RE.search(text), rel)

    def test_workflows_pinned_and_least_privilege(self) -> None:
        wf_dir = REPO_ROOT / ".github" / "workflows"
        workflows = sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml")))
        self.assertGreater(len(workflows), 0)
        for wf in workflows:
            text = wf.read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertRegex(text, r"(?m)^permissions:\s*\{\s*\}\s*$", wf.name)
            self.assertRegex(text, r"(?m)^\s+timeout-minutes:\s*\d+\s*$", wf.name)
            self.assertNotRegex(text, r"(?m)^\s+paths(?:-ignore)?:", wf.name)
            for line in lines:
                stripped = line.strip()
                if stripped.startswith("#"):
                    continue
                self.assertNotRegex(stripped, r"\bwrite-all\b", wf.name)
                self.assertNotRegex(stripped, r":\s*write\b", wf.name)
            uses_indices = [i for i, ln in enumerate(lines) if re.match(r"^\s*(?:-\s*)?uses:", ln)]
            self.assertGreater(len(uses_indices), 0, wf.name)
            for pos, idx in enumerate(uses_indices):
                target = lines[idx].split("uses:", 1)[1].split("#", 1)[0].strip().strip("'\"")
                self.assertRegex(target, USES_PIN_RE, f"{wf.name}:{idx + 1} unpinned {target}")
                if target.startswith("actions/checkout@"):
                    end = uses_indices[pos + 1] if pos + 1 < len(uses_indices) else len(lines)
                    block = "\n".join(lines[idx:end])
                    self.assertRegex(block, r"persist-credentials:\s*false", wf.name)

    def test_dependabot_groups_github_actions_only(self) -> None:
        dep_path = REPO_ROOT / ".github" / "dependabot.yml"
        self.assertTrue(dep_path.is_file())
        text = dep_path.read_text(encoding="utf-8")
        self.assertRegex(text, r'package-ecosystem:\s*["\']?github-actions["\']?')
        self.assertRegex(text, r'interval:\s*["\']?weekly["\']?')
        self.assertRegex(text, r'day:\s*["\']?monday["\']?')
        self.assertRegex(text, r'time:\s*["\']?09:00["\']?')
        self.assertRegex(text, r'timezone:\s*["\']?Asia/Manila["\']?')
        self.assertRegex(text, r"(?m)^\s+ignore:\s*$")
        self.assertIn("version-update:semver-major", text)
        self.assertRegex(text, r"(?m)^\s+groups:\s*$")
        group_block = text.split("groups:", 1)[1]
        self.assertRegex(group_block, r"(?m)^\s+update-types:\s*$")
        self.assertRegex(group_block, r'(?m)^\s+-\s*["\']?minor["\']?\s*$')
        self.assertRegex(group_block, r'(?m)^\s+-\s*["\']?patch["\']?\s*$')
        self.assertNotRegex(group_block, r'(?m)^\s+-\s*["\']?major["\']?\s*$')
        self.assertNotRegex(text, r'package-ecosystem:\s*["\']?(?:pip|npm)["\']?')


if __name__ == "__main__":
    unittest.main()
