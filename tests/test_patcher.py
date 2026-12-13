"""End-to-end, fail-closed, and UAC elevation tests for patch_streamdock.py and Patch-StreamDock.ps1."""

from __future__ import annotations

import hashlib
import io
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

PROJECT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_DIR))

import patch_streamdock  # noqa: E402

PY_SCRIPT = PROJECT_DIR / "patch_streamdock.py"
PS_SCRIPT = PROJECT_DIR / "Patch-StreamDock.ps1"
PS_GUI_SCRIPT = PROJECT_DIR / "Patch-StreamDock-GUI.ps1"
CMD_LAUNCHER = PROJECT_DIR / "StreamDock-Patcher.cmd"
INSTALLED_EXE = Path(r"C:\Program Files (x86)\StreamDock\StreamDock.exe")

REGION_OFFSET = 0x3D1471
REGION_VA = 0x1403D2071
K1PRO_OFFSET = 0x36F210
K1PRO_VA = 0x14036FE10
BG_FOCUS_OFFSET = 0x3EC4B8
BG_FOCUS_VA = 0x1403ED0B8
BG_EARLY_RETURN_OFFSET = 0x3ED53C
BG_UNPATCHED_REL32 = b"\x9d\x1f\x00\x00"
BG_PATCHED_REL32 = b"\x80\x10\x00\x00"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def find_ps_shell() -> str:
    for candidate in ("pwsh", "powershell"):
        found = shutil.which(candidate)
        if found:
            return found
    raise RuntimeError("Neither pwsh nor powershell found on PATH.")


def build_synthetic_pe_with_bg_focus_sites(site_count: int) -> bytes:
    """Build a minimal valid PE32+ image containing `site_count` verified background_focus sites."""
    image_base = 0x140000000
    text_rva = 0x1000
    text_raw = 0x400
    text_size = 0x1000
    rdata_rva = 0x2000
    rdata_raw = 0x1400
    rdata_size = 0x400

    buf = bytearray(rdata_raw + rdata_size)
    buf[0:2] = b"MZ"
    e_lfanew = 0x80
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<H", buf, e_lfanew + 6, 2)  # NumberOfSections
    opt_size = 0xF0
    struct.pack_into("<H", buf, e_lfanew + 20, opt_size)
    opt_off = e_lfanew + 24
    struct.pack_into("<H", buf, opt_off, 0x20B)  # PE32+
    struct.pack_into("<Q", buf, opt_off + 24, image_base)

    sec_off = opt_off + opt_size
    buf[sec_off : sec_off + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", buf, sec_off + 8, text_size, text_rva, text_size, text_raw)
    sec2 = sec_off + 40
    buf[sec2 : sec2 + 8] = b".rdata\x00\x00"
    struct.pack_into("<IIII", buf, sec2 + 8, rdata_size, rdata_rva, rdata_size, rdata_raw)

    # Populate .rdata strings
    strings = {
        "req": (0x00, b"--------- requestType  \x00"),
        "semi": (0x20, b";\x00"),
        "bg": (0x30, b"--RunInBackground\x00"),
        "scheme": (0x50, b"://\x00"),
    }
    str_vas: dict[str, int] = {}
    for key, (off, raw_s) in strings.items():
        buf[rdata_raw + off : rdata_raw + off + len(raw_s)] = raw_s
        str_vas[key] = image_base + rdata_rva + off

    iat_qstr_dtor_va = image_base + rdata_rva + 0x100
    show_target_va = image_base + text_rva + 0xF00

    def emit_lea(pos: int, reg_modrm: int, target_va: int) -> int:
        instr_va = image_base + text_rva + pos
        disp = target_va - (instr_va + 7)
        buf[text_raw + pos : text_raw + pos + 3] = bytes((0x48, 0x8D, reg_modrm))
        struct.pack_into("<i", buf, text_raw + pos + 3, disp)
        return pos + 7

    for idx in range(site_count):
        base = idx * 0x300
        slot_arg1 = 0x58
        slot_args = 0x70

        p = base
        p = emit_lea(p, 0x15, str_vas["req"])   # lea rdx, "--------- requestType  "
        p = emit_lea(p, 0x0D, str_vas["semi"])  # lea rcx, ";"

        # jle show_va
        jle_pos = p
        show_pos = base + 0x200
        fallthrough_pos = show_pos - 11
        early_return_pos = base + 0x120
        msg_dtor_pos = show_pos + 20

        buf[text_raw + p : text_raw + p + 5] = bytes((0x48, 0x8D, 0x4C, 0x24, slot_args))
        buf[text_raw + p + 5 : text_raw + p + 11] = b"\xff\x15\x00\x00\x00\x00"
        buf[text_raw + p + 11 : text_raw + p + 16] = b"\x83\xf8\x01\x0f\x8e"
        struct.pack_into("<i", buf, text_raw + p + 16, show_pos - (jle_pos + 20))
        p += 20

        # Primary pattern: lea rdx, "--RunInBackground"; lea rcx, [rsp+58]; call neq; test al, al; je fallthrough
        p = emit_lea(p, 0x15, str_vas["bg"])
        buf[text_raw + p : text_raw + p + 5] = bytes((0x48, 0x8D, 0x4C, 0x24, slot_arg1))
        p += 5
        buf[text_raw + p : text_raw + p + 6] = b"\xff\x15\x00\x00\x00\x00"
        p += 6
        buf[text_raw + p : text_raw + p + 4] = b"\x84\xc0\x0f\x84"
        je_next_pos = p + 8
        struct.pack_into("<i", buf, text_raw + p + 4, fallthrough_pos - je_next_pos)
        p += 8

        # Forward anchor: "://"
        p = emit_lea(p, 0x0D, str_vas["scheme"])

        # Early-return cleanup block
        ep = early_return_pos
        buf[text_raw + ep : text_raw + ep + 5] = bytes((0x48, 0x8D, 0x4C, 0x24, slot_arg1))
        buf[text_raw + ep + 5 : text_raw + ep + 7] = b"\xff\x15"
        struct.pack_into(
            "<i",
            buf,
            text_raw + ep + 7,
            iat_qstr_dtor_va - (image_base + text_rva + ep + 11),
        )
        buf[text_raw + ep + 11] = 0x90
        buf[text_raw + ep + 12 : text_raw + ep + 17] = bytes((0x48, 0x8B, 0x44, 0x24, slot_args))
        jmp_pos = ep + 0x30
        buf[text_raw + jmp_pos : text_raw + jmp_pos + 2] = b"\x90\xe9"
        struct.pack_into("<i", buf, text_raw + jmp_pos + 2, msg_dtor_pos - (jmp_pos + 6))

        # Fallthrough + showStreamDock + epilogue destructors
        fp = fallthrough_pos
        buf[text_raw + fp : text_raw + fp + 5] = bytes((0x48, 0x8D, 0x4C, 0x24, slot_arg1))
        buf[text_raw + fp + 5 : text_raw + fp + 7] = b"\xff\x15"
        struct.pack_into(
            "<i",
            buf,
            text_raw + fp + 7,
            iat_qstr_dtor_va - (image_base + text_rva + fp + 11),
        )
        buf[text_raw + fp + 11 : text_raw + fp + 15] = b"\x49\x8b\xcf\xe8"
        struct.pack_into(
            "<i",
            buf,
            text_raw + fp + 15,
            show_target_va - (image_base + text_rva + show_pos + 8),
        )
        buf[text_raw + fp + 19] = 0x90
        buf[text_raw + fp + 20 : text_raw + fp + 25] = bytes((0x48, 0x8D, 0x4C, 0x24, slot_args))
        buf[text_raw + fp + 25 : text_raw + fp + 31] = b"\xe8\x00\x00\x00\x00\x90"
        buf[text_raw + fp + 31 : text_raw + fp + 36] = b"\x49\x8b\xcd\xff\x15"
        struct.pack_into(
            "<i",
            buf,
            text_raw + fp + 36,
            iat_qstr_dtor_va - (image_base + text_rva + fp + 40),
        )

    return bytes(buf)


class SyntheticBackgroundFocusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ps_shell = find_ps_shell()

    def run_py(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(PY_SCRIPT), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def run_ps(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self.ps_shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(PS_SCRIPT), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_background_focus_ambiguity_rejected_both_scripts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            single_path = Path(tmp) / "single.exe"
            single_path.write_bytes(build_synthetic_pe_with_bg_focus_sites(1))
            res_ok = self.run_py("--target", str(single_path), "--check", "--patches", "background_focus")
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            self.assertIn("state=unpatched", res_ok.stdout)

            dup_path = Path(tmp) / "dup.exe"
            dup_path.write_bytes(build_synthetic_pe_with_bg_focus_sites(2))
            dup_hash = sha256_file(dup_path)

            res_py = self.run_py(
                "--target", str(dup_path), "--apply", "--patches", "background_focus", "--no-elevate"
            )
            self.assertNotEqual(res_py.returncode, 0)
            self.assertIn("Ambiguous matches", res_py.stderr)
            self.assertEqual(sha256_file(dup_path), dup_hash)

            res_ps = self.run_ps(
                "-Target", str(dup_path), "-Mode", "Apply", "-Patches", "background_focus", "-NoElevate"
            )
            self.assertNotEqual(res_ps.returncode, 0)
            self.assertIn("Ambiguous matches", res_ps.stderr + res_ps.stdout)
            self.assertEqual(sha256_file(dup_path), dup_hash)

    def test_cli_flag_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "single.exe"
            target.write_bytes(build_synthetic_pe_with_bg_focus_sites(1))

            for bad_args in (
                ("--target", str(target), "--check", "--patches", "background_focus", "--include-k1pro"),
                ("--target", str(target), "--check", "--all", "--include-background-focus"),
                ("--target", str(target), "--check", "--patches", "background_focus", "--all"),
                ("--target", str(target), "--check", "--patches", "nonexistent_patch"),
            ):
                res = self.run_py(*bad_args)
                self.assertNotEqual(res.returncode, 0)

            for bad_ps in (
                ("-Target", str(target), "-Mode", "Check", "-Patches", "background_focus", "-IncludeK1Pro"),
                ("-Target", str(target), "-Mode", "Check", "-All", "-IncludeBackgroundFocus"),
                ("-Target", str(target), "-Mode", "Check", "-Patches", "background_focus", "-All"),
                ("-Target", str(target), "-Mode", "Check", "-Patches", "nonexistent_patch"),
            ):
                res = self.run_ps(*bad_ps)
                self.assertNotEqual(res.returncode, 0)


@unittest.skipUnless(INSTALLED_EXE.is_file(), f"Installed binary missing: {INSTALLED_EXE}")
class PatcherEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ps_shell = find_ps_shell()
        raw = bytearray(INSTALLED_EXE.read_bytes())
        _, statuses = patch_streamdock.inspect_all(
            bytes(raw), patch_ids=list(patch_streamdock.ALL_PATCH_IDS)
        )
        for st in statuses:
            if st.state == "patched":
                for i, b in enumerate(st.unpatched_bytes):
                    raw[st.file_offset + i] = b
        cls.orig_bytes = bytes(raw)
        cls.orig_hash = hashlib.sha256(cls.orig_bytes).hexdigest()

    def make_temp_copy(self, tmp_dir: str) -> Path:
        copy_path = Path(tmp_dir) / "StreamDock.exe"
        copy_path.write_bytes(self.orig_bytes)
        return copy_path

    def run_py(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(PY_SCRIPT), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def run_ps(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self.ps_shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(PS_SCRIPT), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def assert_single_region_diff(self, patched_path: Path) -> None:
        patched_bytes = patched_path.read_bytes()
        diffs = [i for i in range(len(self.orig_bytes)) if self.orig_bytes[i] != patched_bytes[i]]
        self.assertEqual(diffs, [REGION_OFFSET])
        self.assertEqual(self.orig_bytes[REGION_OFFSET], 0x01)
        self.assertEqual(patched_bytes[REGION_OFFSET], 0x00)

    def assert_region_and_k1pro_diffs(self, patched_path: Path) -> None:
        patched_bytes = patched_path.read_bytes()
        diffs = [i for i in range(len(self.orig_bytes)) if self.orig_bytes[i] != patched_bytes[i]]
        self.assertEqual(sorted(diffs), sorted([K1PRO_OFFSET, REGION_OFFSET]))
        self.assertEqual(self.orig_bytes[REGION_OFFSET], 0x01)
        self.assertEqual(patched_bytes[REGION_OFFSET], 0x00)
        self.assertEqual(self.orig_bytes[K1PRO_OFFSET], 0x74)
        self.assertEqual(patched_bytes[K1PRO_OFFSET], 0xEB)

    def assert_only_background_focus_diff(self, patched_path: Path) -> None:
        patched_bytes = patched_path.read_bytes()
        diffs = [i for i in range(len(self.orig_bytes)) if self.orig_bytes[i] != patched_bytes[i]]
        self.assertEqual(diffs, [BG_FOCUS_OFFSET, BG_FOCUS_OFFSET + 1])
        self.assertEqual(self.orig_bytes[BG_FOCUS_OFFSET : BG_FOCUS_OFFSET + 4], BG_UNPATCHED_REL32)
        self.assertEqual(patched_bytes[BG_FOCUS_OFFSET : BG_FOCUS_OFFSET + 4], BG_PATCHED_REL32)

    def assert_all_three_diffs(self, patched_path: Path) -> None:
        patched_bytes = patched_path.read_bytes()
        diffs = [i for i in range(len(self.orig_bytes)) if self.orig_bytes[i] != patched_bytes[i]]
        self.assertEqual(
            sorted(diffs),
            sorted([K1PRO_OFFSET, REGION_OFFSET, BG_FOCUS_OFFSET, BG_FOCUS_OFFSET + 1]),
        )
        self.assertEqual(patched_bytes[REGION_OFFSET], 0x00)
        self.assertEqual(patched_bytes[K1PRO_OFFSET], 0xEB)
        self.assertEqual(patched_bytes[BG_FOCUS_OFFSET : BG_FOCUS_OFFSET + 4], BG_PATCHED_REL32)

    def test_python_check_apply_idempotent_revert(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = self.make_temp_copy(tmp)
            bak = target.with_name("StreamDock.exe.bak")

            res = self.run_py("--target", str(target), "--check", "--include-k1pro")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("state=unpatched", res.stdout)
            self.assertIn(hex(REGION_VA), res.stdout.lower())
            self.assertIn(hex(REGION_OFFSET), res.stdout.lower())
            self.assertIn(hex(K1PRO_VA), res.stdout.lower())
            self.assertIn(hex(K1PRO_OFFSET), res.stdout.lower())

            res = self.run_py("--target", str(target), "--apply", "--no-elevate")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(bak.is_file())
            self.assertEqual(sha256_file(bak), self.orig_hash)
            self.assert_single_region_diff(target)
            patched_hash = sha256_file(target)

            bak_mtime_before = bak.stat().st_mtime_ns
            res2 = self.run_py("--target", str(target), "--apply", "--no-elevate")
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertIn("Already patched", res2.stdout)
            self.assertEqual(sha256_file(target), patched_hash)
            self.assertEqual(bak.stat().st_mtime_ns, bak_mtime_before)

            res_rev = self.run_py("--target", str(target), "--revert", "--no-elevate")
            self.assertEqual(res_rev.returncode, 0, res_rev.stderr)
            self.assertEqual(sha256_file(target), self.orig_hash)

            res_rev2 = self.run_py("--target", str(target), "--revert", "--no-elevate")
            self.assertEqual(res_rev2.returncode, 0, res_rev2.stderr)
            self.assertIn("Already unpatched", res_rev2.stdout)
            self.assertEqual(sha256_file(target), self.orig_hash)

    def test_powershell_check_apply_idempotent_revert(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = self.make_temp_copy(tmp)
            bak = target.with_name("StreamDock.exe.bak")

            res = self.run_ps("-Target", str(target), "-Mode", "Check", "-IncludeK1Pro")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("state=unpatched", res.stdout)
            self.assertIn(hex(REGION_VA), res.stdout.lower())
            self.assertIn(hex(REGION_OFFSET), res.stdout.lower())
            self.assertIn(hex(K1PRO_VA), res.stdout.lower())
            self.assertIn(hex(K1PRO_OFFSET), res.stdout.lower())

            res = self.run_ps("-Target", str(target), "-Mode", "Apply", "-NoElevate")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(bak.is_file())
            self.assertEqual(sha256_file(bak), self.orig_hash)
            self.assert_single_region_diff(target)
            patched_hash = sha256_file(target)

            bak_mtime_before = bak.stat().st_mtime_ns
            res2 = self.run_ps("-Target", str(target), "-Mode", "Apply", "-NoElevate")
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertIn("Already patched", res2.stdout)
            self.assertEqual(sha256_file(target), patched_hash)
            self.assertEqual(bak.stat().st_mtime_ns, bak_mtime_before)

            res_rev = self.run_ps("-Target", str(target), "-Mode", "Revert", "-NoElevate")
            self.assertEqual(res_rev.returncode, 0, res_rev.stderr)
            self.assertEqual(sha256_file(target), self.orig_hash)

            res_rev2 = self.run_ps("-Target", str(target), "-Mode", "Revert", "-NoElevate")
            self.assertEqual(res_rev2.returncode, 0, res_rev2.stderr)
            self.assertIn("Already unpatched", res_rev2.stdout)
            self.assertEqual(sha256_file(target), self.orig_hash)

    def test_background_focus_standalone_both_scripts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = self.make_temp_copy(tmp)

            # Python standalone check -> apply -> check -> idempotent apply -> revert -> idempotent revert
            res = self.run_py("--target", str(target), "--check", "--patches", "background_focus")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("background_focus: state=unpatched", res.stdout)
            self.assertIn(hex(BG_FOCUS_VA), res.stdout.lower())
            self.assertIn(hex(BG_FOCUS_OFFSET), res.stdout.lower())
            self.assertNotIn("region_gate", res.stdout)

            res = self.run_py("--target", str(target), "--apply", "--patches", "background_focus", "--no-elevate")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("Applied 2 byte change(s).", res.stdout)
            self.assert_only_background_focus_diff(target)
            py_patched_hash = sha256_file(target)

            res_chk = self.run_py("--target", str(target), "--check", "--patches", "background_focus")
            self.assertEqual(res_chk.returncode, 0, res_chk.stderr)
            self.assertIn("background_focus: state=patched", res_chk.stdout)

            res_idem = self.run_py("--target", str(target), "--apply", "--patches", "background_focus", "--no-elevate")
            self.assertEqual(res_idem.returncode, 0, res_idem.stderr)
            self.assertIn("Already patched", res_idem.stdout)
            self.assertEqual(sha256_file(target), py_patched_hash)

            res_rev = self.run_py("--target", str(target), "--revert", "--patches", "background_focus", "--no-elevate")
            self.assertEqual(res_rev.returncode, 0, res_rev.stderr)
            self.assertIn("Reverted 2 byte change(s).", res_rev.stdout)
            self.assertEqual(sha256_file(target), self.orig_hash)

            res_rev2 = self.run_py("--target", str(target), "--revert", "--patches", "background_focus", "--no-elevate")
            self.assertEqual(res_rev2.returncode, 0, res_rev2.stderr)
            self.assertIn("Already unpatched", res_rev2.stdout)

            # PowerShell standalone check -> apply -> check -> idempotent apply -> revert -> idempotent revert
            res_ps_chk = self.run_ps("-Target", str(target), "-Mode", "Check", "-Patches", "background_focus")
            self.assertEqual(res_ps_chk.returncode, 0, res_ps_chk.stderr)
            self.assertIn("background_focus: state=unpatched", res_ps_chk.stdout)
            self.assertIn(hex(BG_FOCUS_VA), res_ps_chk.stdout.lower())
            self.assertIn(hex(BG_FOCUS_OFFSET), res_ps_chk.stdout.lower())

            res_ps = self.run_ps("-Target", str(target), "-Mode", "Apply", "-Patches", "background_focus", "-NoElevate")
            self.assertEqual(res_ps.returncode, 0, res_ps.stderr)
            self.assertIn("Applied 2 byte change(s).", res_ps.stdout)
            self.assert_only_background_focus_diff(target)
            self.assertEqual(sha256_file(target), py_patched_hash)

            res_ps_idem = self.run_ps(
                "-Target", str(target), "-Mode", "Apply", "-Patches", "background_focus", "-NoElevate"
            )
            self.assertEqual(res_ps_idem.returncode, 0, res_ps_idem.stderr)
            self.assertIn("Already patched", res_ps_idem.stdout)

            res_ps_rev = self.run_ps(
                "-Target", str(target), "-Mode", "Revert", "-Patches", "background_focus", "-NoElevate"
            )
            self.assertEqual(res_ps_rev.returncode, 0, res_ps_rev.stderr)
            self.assertIn("Reverted 2 byte change(s).", res_ps_rev.stdout)
            self.assertEqual(sha256_file(target), self.orig_hash)

            res_ps_rev2 = self.run_ps(
                "-Target", str(target), "-Mode", "Revert", "-Patches", "background_focus", "-NoElevate"
            )
            self.assertEqual(res_ps_rev2.returncode, 0, res_ps_rev2.stderr)
            self.assertIn("Already unpatched", res_ps_rev2.stdout)

    def test_combined_all_patches_and_independent_toggling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = self.make_temp_copy(tmp)

            # Apply region_gate first, then --all applies remaining 3 bytes (k1pro + background_focus)
            res1 = self.run_py("--target", str(target), "--apply", "--no-elevate")
            self.assertEqual(res1.returncode, 0, res1.stderr)
            self.assert_single_region_diff(target)

            res2 = self.run_py("--target", str(target), "--apply", "--all", "--no-elevate")
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertIn("Applied 3 byte change(s).", res2.stdout)
            self.assert_all_three_diffs(target)
            all_patched_hash = sha256_file(target)

            # Revert ONLY background_focus via PowerShell; region_gate + k1pro_dropdown remain active
            res3 = self.run_ps("-Target", str(target), "-Mode", "Revert", "-Patches", "background_focus", "-NoElevate")
            self.assertEqual(res3.returncode, 0, res3.stderr)
            self.assert_region_and_k1pro_diffs(target)

            # Re-apply via PowerShell -IncludeK1Pro -IncludeBackgroundFocus
            res4 = self.run_ps(
                "-Target", str(target), "-Mode", "Apply", "-IncludeK1Pro", "-IncludeBackgroundFocus", "-NoElevate"
            )
            self.assertEqual(res4.returncode, 0, res4.stderr)
            self.assertEqual(sha256_file(target), all_patched_hash)

            # Full revert via PowerShell -All restores exact original SHA-256
            res5 = self.run_ps("-Target", str(target), "-Mode", "Revert", "-All", "-NoElevate")
            self.assertEqual(res5.returncode, 0, res5.stderr)
            self.assertIn("Reverted 4 byte change(s).", res5.stdout)
            self.assertEqual(sha256_file(target), self.orig_hash)

    def test_include_k1pro_and_from_backup_both_scripts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = self.make_temp_copy(tmp)

            res = self.run_py("--target", str(target), "--apply", "--include-k1pro", "--no-elevate")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assert_region_and_k1pro_diffs(target)

            res_rev = self.run_py("--target", str(target), "--revert", "--include-k1pro", "--no-elevate")
            self.assertEqual(res_rev.returncode, 0, res_rev.stderr)
            self.assertEqual(sha256_file(target), self.orig_hash)

            res_ps = self.run_ps("-Target", str(target), "-Mode", "Apply", "-IncludeK1Pro", "-NoElevate")
            self.assertEqual(res_ps.returncode, 0, res_ps.stderr)
            self.assert_region_and_k1pro_diffs(target)

            res_ps_bak = self.run_ps("-Target", str(target), "-Mode", "Revert", "-FromBackup", "-NoElevate")
            self.assertEqual(res_ps_bak.returncode, 0, res_ps_bak.stderr)
            self.assertEqual(sha256_file(target), self.orig_hash)

            res_py_app = self.run_py("--target", str(target), "--apply", "--no-elevate")
            self.assertEqual(res_py_app.returncode, 0, res_py_app.stderr)
            res_py_bak = self.run_py("--target", str(target), "--revert", "--from-backup", "--no-elevate")
            self.assertEqual(res_py_bak.returncode, 0, res_py_bak.stderr)
            self.assertEqual(sha256_file(target), self.orig_hash)

    def test_fail_closed_when_anchor_or_opcode_corrupted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target_anchor = self.make_temp_copy(tmp)
            buf = bytearray(self.orig_bytes)
            idx = buf.find(b"This device is %1 version")
            self.assertGreater(idx, 0)
            buf[idx : idx + 4] = b"XXXX"
            target_anchor.write_bytes(bytes(buf))
            corrupted_hash = sha256_file(target_anchor)

            res_py = self.run_py("--target", str(target_anchor), "--apply", "--no-elevate")
            self.assertNotEqual(res_py.returncode, 0)
            self.assertEqual(sha256_file(target_anchor), corrupted_hash)

            res_ps = self.run_ps("-Target", str(target_anchor), "-Mode", "Apply", "-NoElevate")
            self.assertNotEqual(res_ps.returncode, 0)
            self.assertEqual(sha256_file(target_anchor), corrupted_hash)

            buf2 = bytearray(self.orig_bytes)
            buf2[REGION_OFFSET] = 0x02
            target_anchor.write_bytes(bytes(buf2))
            corrupted_hash2 = sha256_file(target_anchor)

            res_py2 = self.run_py("--target", str(target_anchor), "--apply", "--no-elevate")
            self.assertNotEqual(res_py2.returncode, 0)
            self.assertEqual(sha256_file(target_anchor), corrupted_hash2)

            res_ps2 = self.run_ps("-Target", str(target_anchor), "-Mode", "Apply", "-NoElevate")
            self.assertNotEqual(res_ps2.returncode, 0)
            self.assertEqual(sha256_file(target_anchor), corrupted_hash2)

    def test_background_focus_fail_closed_on_anchor_and_target_corruption(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = self.make_temp_copy(tmp)

            # 1. Corrupt "--RunInBackground" string anchor(s)
            buf1 = bytearray(self.orig_bytes)
            needle1 = b"--RunInBackground\x00"
            pos = 0
            hits1 = 0
            while True:
                idx1 = buf1.find(needle1, pos)
                if idx1 < 0:
                    break
                buf1[idx1 : idx1 + 4] = b"XXXX"
                hits1 += 1
                pos = idx1 + len(needle1)
            self.assertGreater(hits1, 0)
            target.write_bytes(bytes(buf1))
            h1 = sha256_file(target)
            self.assertNotEqual(
                self.run_py("--target", str(target), "--apply", "--patches", "background_focus", "--no-elevate").returncode,
                0,
            )
            self.assertNotEqual(
                self.run_ps("-Target", str(target), "-Mode", "Apply", "-Patches", "background_focus", "-NoElevate").returncode,
                0,
            )
            self.assertEqual(sha256_file(target), h1)

            # 2. Corrupt "--------- requestType  " string anchor(s)
            buf2 = bytearray(self.orig_bytes)
            needle2 = b"--------- requestType  \x00"
            pos = 0
            hits2 = 0
            while True:
                idx2 = buf2.find(needle2, pos)
                if idx2 < 0:
                    break
                buf2[idx2 : idx2 + 4] = b"XXXX"
                hits2 += 1
                pos = idx2 + len(needle2)
            self.assertGreater(hits2, 0)
            target.write_bytes(bytes(buf2))
            h2 = sha256_file(target)
            self.assertNotEqual(
                self.run_py("--target", str(target), "--apply", "--patches", "background_focus", "--no-elevate").returncode,
                0,
            )
            self.assertNotEqual(
                self.run_ps("-Target", str(target), "-Mode", "Apply", "-Patches", "background_focus", "-NoElevate").returncode,
                0,
            )
            self.assertEqual(sha256_file(target), h2)

            # 3. Corrupt je rel32 displacement to unrecognized target
            buf3 = bytearray(self.orig_bytes)
            buf3[BG_FOCUS_OFFSET] = 0x11
            target.write_bytes(bytes(buf3))
            h3 = sha256_file(target)
            self.assertNotEqual(
                self.run_py("--target", str(target), "--apply", "--patches", "background_focus", "--no-elevate").returncode,
                0,
            )
            self.assertNotEqual(
                self.run_ps("-Target", str(target), "-Mode", "Apply", "-Patches", "background_focus", "-NoElevate").returncode,
                0,
            )
            self.assertEqual(sha256_file(target), h3)

            # 4. Corrupt early-return cleanup block so no verified early_return target exists
            buf4 = bytearray(self.orig_bytes)
            buf4[BG_EARLY_RETURN_OFFSET] = 0x90
            target.write_bytes(bytes(buf4))
            h4 = sha256_file(target)
            self.assertNotEqual(
                self.run_py("--target", str(target), "--apply", "--patches", "background_focus", "--no-elevate").returncode,
                0,
            )
            self.assertNotEqual(
                self.run_ps("-Target", str(target), "-Mode", "Apply", "-Patches", "background_focus", "-NoElevate").returncode,
                0,
            )
            self.assertEqual(sha256_file(target), h4)

    def test_python_uac_elevation_trigger_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = self.make_temp_copy(tmp)
            seen_calls: list[list[str]] = []

            def fake_relaunch(argv_args: list[str], output_log: Path) -> int:
                seen_calls.append(argv_args)
                output_log.write_text("Applied 1 byte change(s).\n", encoding="utf-8")
                return 0

            # 1. --apply triggers relaunch_elevated when not admin and replays log
            with (
                mock.patch.object(patch_streamdock, "is_admin", return_value=False),
                mock.patch.object(patch_streamdock, "relaunch_elevated", side_effect=fake_relaunch),
            ):
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    rc = patch_streamdock.main(
                        ["--target", str(target), "--apply", "--include-k1pro", "--include-background-focus"]
                    )
                self.assertEqual(rc, 0)
                self.assertIn("Applied 1 byte change(s).", out.getvalue())
                self.assertEqual(len(seen_calls), 1)
                self.assertIn("--apply", seen_calls[0])
                self.assertIn("--include-k1pro", seen_calls[0])
                self.assertIn("--include-background-focus", seen_calls[0])

                # 2. --patches forwards cleanly to elevated child
                out_p, err_p = io.StringIO(), io.StringIO()
                with redirect_stdout(out_p), redirect_stderr(err_p):
                    rc_p = patch_streamdock.main(["--target", str(target), "--apply", "--patches", "background_focus"])
                self.assertEqual(rc_p, 0)
                self.assertEqual(len(seen_calls), 2)
                self.assertIn("--patches", seen_calls[1])
                self.assertIn("background_focus", seen_calls[1])

                # 3. --revert also triggers relaunch_elevated when not admin
                out2, err2 = io.StringIO(), io.StringIO()
                with redirect_stdout(out2), redirect_stderr(err2):
                    rc2 = patch_streamdock.main(["--target", str(target), "--revert", "--from-backup"])
                self.assertEqual(rc2, 0)
                self.assertEqual(len(seen_calls), 3)
                self.assertIn("--revert", seen_calls[2])
                self.assertIn("--from-backup", seen_calls[2])

                # 4. --check does NOT trigger relaunch_elevated
                out3, err3 = io.StringIO(), io.StringIO()
                with redirect_stdout(out3), redirect_stderr(err3):
                    rc3 = patch_streamdock.main(["--target", str(target), "--check", "--all"])
                self.assertEqual(rc3, 0)
                self.assertEqual(len(seen_calls), 3)

                # 5. --no-elevate does NOT trigger relaunch_elevated
                out4, err4 = io.StringIO(), io.StringIO()
                with redirect_stdout(out4), redirect_stderr(err4):
                    rc4 = patch_streamdock.main(["--target", str(target), "--apply", "--no-elevate"])
                self.assertEqual(rc4, 0)
                self.assertEqual(len(seen_calls), 3)

                # 6. --elevated-child when still non-admin fails closed (no infinite loop)
                out5, err5 = io.StringIO(), io.StringIO()
                with redirect_stdout(out5), redirect_stderr(err5):
                    rc5 = patch_streamdock.main(["--target", str(target), "--apply", "--elevated-child"])
                self.assertEqual(rc5, 1)
                self.assertIn("UAC elevation failed", err5.getvalue())
                self.assertEqual(len(seen_calls), 3)

            # 7. Canceled UAC prompt returns exit code 1 cleanly
            with (
                mock.patch.object(patch_streamdock, "is_admin", return_value=False),
                mock.patch.object(
                    patch_streamdock,
                    "relaunch_elevated",
                    side_effect=patch_streamdock.PatchError("UAC elevation was canceled by the user."),
                ),
            ):
                out6, err6 = io.StringIO(), io.StringIO()
                with redirect_stdout(out6), redirect_stderr(err6):
                    rc6 = patch_streamdock.main(["--target", str(target), "--apply"])
                self.assertEqual(rc6, 1)
                self.assertIn("canceled by the user", err6.getvalue())

    def test_powershell_uac_loop_guard(self) -> None:
        if patch_streamdock.is_admin():
            self.skipTest("Already running as Administrator; non-admin loop guard not applicable.")
        with tempfile.TemporaryDirectory() as tmp:
            target = self.make_temp_copy(tmp)
            res = self.run_ps("-Target", str(target), "-Mode", "Apply", "-ElevatedChild")
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("UAC elevation failed", res.stderr + res.stdout)
            self.assertEqual(sha256_file(target), self.orig_hash)

    def test_gui_selftest_unpatched_partial_and_patched(self) -> None:
        self.assertTrue(CMD_LAUNCHER.is_file(), f"Missing launcher: {CMD_LAUNCHER}")
        cmd_text = CMD_LAUNCHER.read_text(encoding="utf-8")
        self.assertIn("Patch-StreamDock-GUI.ps1", cmd_text)
        self.assertIn("-STA", cmd_text)
        self.assertIn("-ExecutionPolicy Bypass", cmd_text)

        shells = [shutil.which(s) for s in ("powershell", "pwsh") if shutil.which(s)]
        self.assertTrue(shells, "No PowerShell executable found.")

        with tempfile.TemporaryDirectory() as tmp:
            target = self.make_temp_copy(tmp)

            for shell in shells:
                res_unpatched = subprocess.run(
                    [
                        shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-STA",
                        "-File", str(PS_GUI_SCRIPT), "-SelfTest", "-Target", str(target),
                    ],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(res_unpatched.returncode, 0, res_unpatched.stderr)
                self.assertIn("GUI_PATCHES=region_gate", res_unpatched.stdout)
                self.assertIn("GUI_STATUS=Status: Unpatched", res_unpatched.stdout)
                self.assertIn("GUI_PATCH_ENABLED=True", res_unpatched.stdout)
                self.assertIn("GUI_RESTORE_ENABLED=False", res_unpatched.stdout)

            # Apply region_gate only -> default GUI shows Patched, -Patches all shows Partially Patched
            res_apply = self.run_py("--target", str(target), "--apply", "--no-elevate")
            self.assertEqual(res_apply.returncode, 0, res_apply.stderr)

            for shell in shells:
                res_patched = subprocess.run(
                    [
                        shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-STA",
                        "-File", str(PS_GUI_SCRIPT), "-SelfTest", "-Target", str(target),
                    ],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(res_patched.returncode, 0, res_patched.stderr)
                self.assertIn("GUI_STATUS=Status: Patched", res_patched.stdout)
                self.assertIn("GUI_PATCH_ENABLED=False", res_patched.stdout)
                self.assertIn("GUI_RESTORE_ENABLED=True", res_patched.stdout)

                res_partial = subprocess.run(
                    [
                        shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-STA",
                        "-File", str(PS_GUI_SCRIPT), "-SelfTest", "-Target", str(target),
                        "-Patches", "all",
                    ],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(res_partial.returncode, 0, res_partial.stderr)
                self.assertIn("GUI_STATUS=Status: Partially Patched", res_partial.stdout)
                self.assertIn("GUI_PATCH_ENABLED=True", res_partial.stdout)
                self.assertIn("GUI_RESTORE_ENABLED=True", res_partial.stdout)

            # Apply background_focus -> -Patches background_focus shows Patched
            res_bg = self.run_py("--target", str(target), "--apply", "--patches", "background_focus", "--no-elevate")
            self.assertEqual(res_bg.returncode, 0, res_bg.stderr)

            for shell in shells:
                res_bg_gui = subprocess.run(
                    [
                        shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-STA",
                        "-File", str(PS_GUI_SCRIPT), "-SelfTest", "-Target", str(target),
                        "-Patches", "background_focus",
                    ],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(res_bg_gui.returncode, 0, res_bg_gui.stderr)
                self.assertIn("GUI_PATCHES=background_focus", res_bg_gui.stdout)
                self.assertIn("GUI_STATUS=Status: Patched", res_bg_gui.stdout)
                self.assertIn("GUI_PATCH_ENABLED=False", res_bg_gui.stdout)
                self.assertIn("GUI_RESTORE_ENABLED=True", res_bg_gui.stdout)


if __name__ == "__main__":
    unittest.main()
