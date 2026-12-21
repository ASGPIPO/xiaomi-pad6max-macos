"""Unit tests for ADT parser/patcher and boot image safety guards."""
from __future__ import annotations

import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import patch_yudi_adt as adt  # noqa: E402


class TestAdtPatcher(unittest.TestCase):
    def _sample_adt(self) -> bytes:
        product = adt.AdtNode(
            properties=[
                ("name", 0, b"product\x00"),
                ("product-name", 0, b"MacBook Pro\x00"),
                ("partially-occluded-display", 0, struct.pack("<I", 1)),
                ("has-round-cornered-mac-display", 0, struct.pack("<I", 1)),
            ]
        )
        root = adt.AdtNode(
            properties=[("name", 0, b"device-tree\x00"), ("model", 0, b"Mac17,11\x00")],
            children=[product],
        )
        return adt.serialize_adt(root)

    def test_roundtrip_identity(self) -> None:
        raw = self._sample_adt()
        parsed = adt.parse_adt(raw)
        self.assertEqual(adt.serialize_adt(parsed), raw)

    def test_remove_notch_deletes_properties_cleanly(self) -> None:
        raw = self._sample_adt()
        root = adt.parse_adt(raw)
        prod = root.find("/product")
        self.assertIsNotNone(prod)
        for prop in adt.NOTCH_PROPERTIES:
            self.assertTrue(prod.delete_property(prop))
        rebuilt = adt.serialize_adt(root)
        # Each deleted 4-byte property removes 32 (name) + 4 (len) + 4 (val) = 40 bytes
        self.assertEqual(len(rebuilt), len(raw) - 80)
        reparsed = adt.parse_adt(rebuilt)
        prop_names = [k for k, _, _ in reparsed.find("/product").properties]
        self.assertNotIn("partially-occluded-display", prop_names)
        self.assertNotIn("has-round-cornered-mac-display", prop_names)
        self.assertIn("product-name", prop_names)


class TestBootImageGuards(unittest.TestCase):
    def _run_packer(self, kernel_bytes: bytes, kernel_args: str) -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            dummy = d / "dummy.bin"
            dummy.write_bytes(b"X" * 16)
            kernel = d / "kernel.macho"
            kernel.write_bytes(kernel_bytes)
            cmd = [
                sys.executable,
                str(ROOT / "scripts/build_yudi_boot_image.py"),
                "--bootshim", str(dummy),
                "--uefi-fd", str(dummy),
                "--stock-dtb", str(dummy),
                "--kernel-macho", str(kernel),
                "--adt", str(dummy),
                "--root-policies", str(dummy),
                "--trustcache", str(dummy),
                "--mkbootimg", str(dummy),
                "--out-dir", str(d / "out"),
                "--kernel-args", kernel_args,
            ]
            return subprocess.run(cmd, capture_output=True, text=True)

    def test_rejects_overlong_kernel_args(self) -> None:
        args = "use_contiguous_hint=0 " + ("a" * 1020)
        res = self._run_packer(b"\x00" * 64, args)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("BOOT_LINE_LENGTH", res.stderr)

    def test_rejects_missing_ir3_noaliastex_with_metal(self) -> None:
        args = "use_contiguous_hint=0 gpu-metal=1 ci-mps=0"
        res = self._run_packer(b"\x00" * 64, args)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("ir3-debug=noaliastex", res.stderr)

    def test_rejects_unpatched_msr_0xd51be228(self) -> None:
        args = "use_contiguous_hint=0 gpu-metal=1 ir3-debug=noaliastex ci-mps=0"
        res = self._run_packer(b"\x00\x00\x00\x00\x28\xe2\x1b\xd5\x00\x00\x00\x00", args)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("MSR 0xd51be228", res.stderr)


class TestYudiPatchModules(unittest.TestCase):
    def test_patch_tables_valid_and_unique(self) -> None:
        from yudi_patches import apply_replacements
        from yudi_patches.adsp import ADSP_REPLS
        from yudi_patches.backlight import BL_REPLS
        from yudi_patches.cpufreq_thermal import CF_REPLS, TH_HREPLS, TH_REPLS
        from yudi_patches.keyboard import KBP_REPLS
        from yudi_patches.usb_dwc3 import DWC_REPLS

        for name, table in (
            ("keyboard", KBP_REPLS),
            ("backlight", BL_REPLS),
            ("usb_dwc3", DWC_REPLS),
            ("cpufreq", CF_REPLS),
            ("thermal_h", TH_HREPLS),
            ("thermal", TH_REPLS),
            ("adsp", ADSP_REPLS),
        ):
            self.assertGreater(len(table), 0, f"{name} patch table empty")
            targets = [old for old, _ in table]
            self.assertEqual(len(targets), len(set(targets)), f"{name} has duplicate patch targets")

        # Regression guard: backlight-no-sleep shifts __TEXT.__cstring and broke boot in Stage-4.16b
        bl_joined = "\n".join(new for _, new in BL_REPLS)
        self.assertNotIn("backlight-no-sleep", bl_joined)
        self.assertEqual(apply_replacements("abc", [("b", "B")], "smoke"), "aBc")


if __name__ == "__main__":
    unittest.main()
