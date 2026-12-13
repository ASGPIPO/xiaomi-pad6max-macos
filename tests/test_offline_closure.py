"""Tests for YudiRuntimeEvidence.h gate, YudiStorageStart.cpp ABI/VROOTB01 gates,
and scripts/apply_f1_f9_capture.py safety refusals."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from tests.test_probe_parser import build_uefi_probe_log  # noqa: E402
import apply_f1_f9_capture  # noqa: E402


def _make_probe_log(fb_base: str = "0xb8000000", fb_bytes: int = 20736000, width: int = 2880, height: int = 1800) -> str:
    return build_uefi_probe_log(gop_lines=[
        f"GOP {width}x{height} stride_px={width} format=1",
        f"GOP fb_base={fb_base} fb_bytes={fb_bytes}",
    ])


class TestOfflineClosure(unittest.TestCase):
    def test_runtime_evidence_header_blocks_unverified_compile(self) -> None:
        if not shutil.which("clang++"):
            self.skipTest("clang++ not available")
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "gate_check.cpp"
            src.write_text('#include "YudiRuntimeEvidence.h"\nint main() { return 0; }\n', encoding="utf-8")
            proc = subprocess.run(
                ["clang++", "-fsyntax-only", "-I", str(REPO_ROOT / "firmware/entry-handoff"), str(src)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("yudi build blocked", proc.stderr)

    def test_yudi_storage_start_gates(self) -> None:
        if not shutil.which("clang++"):
            self.skipTest("clang++ not available")
        harness = r"""
#include <assert.h>
#include <stddef.h>
extern "C" {
int yudi_source_storage_start(void);
static size_t g_prelinked_sz = 0;
static int g_vroot_ok = 0;
static int g_init_a = 0, g_init_b = 0;
const void *native_source_storage_parent(void) { return nullptr; }
size_t native_prelinked_block_storage_class_size(void) { return g_prelinked_sz; }
int native_source_root_policies_load(void) { return g_vroot_ok; }
void __GLOBAL__sub_I_IOBlockStorageDevice_cpp(void) { g_init_a++; }
void __GLOBAL__sub_I_NativeRamBlock_cpp(void) { g_init_b++; }
}
int main() {
    g_prelinked_sz = 128; g_vroot_ok = 1;
    assert(yudi_source_storage_start() == -1);
    assert(g_init_a == 0 && g_init_b == 0);

    g_prelinked_sz = 256; g_vroot_ok = 0;
    assert(yudi_source_storage_start() == -2);
    assert(g_init_a == 0 && g_init_b == 0);

    g_prelinked_sz = 256; g_vroot_ok = 1;
    assert(yudi_source_storage_start() == 0);
    assert(g_init_a == 1 && g_init_b == 1);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as td:
            hpath = Path(td) / "harness.cpp"
            binpath = Path(td) / "harness"
            hpath.write_text(harness, encoding="utf-8")
            subprocess.run([
                "clang++", "-Wall", "-Wextra", "-Werror",
                "-DYUDI_ALLOW_UNVERIFIED_HOST_SYNTAX_CHECK=1",
                str(REPO_ROOT / "firmware/storage/YudiStorageStart.cpp"),
                str(hpath), "-o", str(binpath),
            ], check=True)
            subprocess.run([str(binpath)], check=True)

    def test_apply_f1_f9_refuses_emulator_and_blt_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "probe.txt"
            out_hdr = Path(td) / "YudiRuntimeEvidence.h"

            # Emulator capture must be refused for --apply
            log_path.write_text(_make_probe_log(), encoding="utf-8")
            rc = apply_f1_f9_capture.main([
                "--probe-log", str(log_path),
                "--collection-environment", "qemu-aarch64",
                "--apply", "--out-header", str(out_hdr),
            ])
            self.assertEqual(rc, 2)
            self.assertFalse(out_hdr.exists())

            # BLT-only (fb_base=0) must be refused for --apply
            log_path.write_text(_make_probe_log(fb_base="0x0", fb_bytes=0), encoding="utf-8")
            rc = apply_f1_f9_capture.main([
                "--probe-log", str(log_path),
                "--collection-environment", "real-device-yudi",
                "--apply", "--out-header", str(out_hdr),
            ])
            self.assertEqual(rc, 2)
            self.assertFalse(out_hdr.exists())

            # Valid real-device capture unlocks generated header cleanly
            log_path.write_text(_make_probe_log(), encoding="utf-8")
            rc = apply_f1_f9_capture.main([
                "--probe-log", str(log_path),
                "--collection-environment", "real-device-yudi",
                "--apply", "--out-header", str(out_hdr),
            ])
            self.assertEqual(rc, 0)
            hdr_text = out_hdr.read_text(encoding="utf-8")
            self.assertIn("YUDI_RUNTIME_EVIDENCE_PACK_VERIFIED 1", hdr_text)
            self.assertIn("YUDI_GOP_WIDTH_PX              2880u", hdr_text)
            self.assertIn("YUDI_GOP_FB_BASE               0xb8000000ULL", hdr_text)


if __name__ == "__main__":
    unittest.main()
