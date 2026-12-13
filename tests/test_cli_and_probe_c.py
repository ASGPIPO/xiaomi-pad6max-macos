import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from yudi_lab import CONFIGS_DIR, REPO_ROOT
from yudi_lab.probe_parser import parse_probe_log
from tests.test_post_unlock_gate import SAMPLE_GETVAR
from tests.test_probe_parser import build_uefi_probe_log


def build_minimal_dtb() -> bytes:
    """Construct a valid minimal Flattened Device Tree (FDT v17) for host probe testing."""
    strings = b"#address-cells\x00#size-cells\x00model\x00compatible\x00reg\x00"
    off_ac = 0
    off_sc = strings.index(b"#size-cells\x00")
    off_model = strings.index(b"model\x00")
    off_compat = strings.index(b"compatible\x00")
    off_reg = strings.index(b"reg\x00")

    def prop(name_off: int, data: bytes) -> bytes:
        pad = (-len(data)) % 4
        return struct.pack(">III", 3, len(data), name_off) + data + (b"\x00" * pad)

    def node_begin(name: bytes) -> bytes:
        raw = name + b"\x00"
        pad = (-len(raw)) % 4
        return struct.pack(">I", 1) + raw + (b"\x00" * pad)

    node_end = struct.pack(">I", 2)
    fdt_end = struct.pack(">I", 9)

    struct_blk = bytearray()
    struct_blk += node_begin(b"")
    struct_blk += prop(off_ac, struct.pack(">I", 2))
    struct_blk += prop(off_sc, struct.pack(">I", 2))
    struct_blk += prop(off_model, b"Xiaomi Pad 6 Max 14\x00")
    struct_blk += prop(off_compat, b"xiaomi,yudi\x00")
    struct_blk += node_begin(b"memory@840000000")
    struct_blk += prop(off_reg, struct.pack(">IIII", 0x8, 0x40000000, 0x0, 0xC0000000))
    struct_blk += node_end
    struct_blk += node_end
    struct_blk += fdt_end

    header_size = 40
    mem_rsv_off = header_size
    mem_rsv = struct.pack(">QQ", 0, 0)  # empty terminator
    struct_off = mem_rsv_off + len(mem_rsv)
    strings_off = struct_off + len(struct_blk)
    total_size = strings_off + len(strings)

    header = struct.pack(
        ">IIIIIIIIII",
        0xD00DFEED,
        total_size,
        struct_off,
        strings_off,
        mem_rsv_off,
        17,
        16,
        0,
        len(strings),
        len(struct_blk),
    )
    return header + mem_rsv + bytes(struct_blk) + strings


class CliAndProbeCTests(unittest.TestCase):
    def test_c_probe_compiles_and_roundtrips_through_python_parser(self):
        probe_c = REPO_ROOT / "probe" / "yudi-probe-v21.c"
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            exe = tmp / "probe_host"
            dtb = tmp / "test.dtb"
            dtb.write_bytes(build_minimal_dtb())

            comp = subprocess.run(
                ["clang", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-DPROBE_HOST_TEST", str(probe_c), "-o", str(exe)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(comp.returncode, 0, comp.stderr)

            run = subprocess.run([str(exe), str(dtb)], capture_output=True, text=True, timeout=5)
            self.assertEqual(run.returncode, 0, run.stderr)

            parsed = parse_probe_log(run.stdout, meta={"collection_environment": "host synthetic DTB test"})
            self.assertTrue(parsed["valid"], parsed["errors"])
            self.assertEqual(parsed["fdt"]["model"], "Xiaomi Pad 6 Max 14")
            self.assertEqual(parsed["evidence"]["F1_memory_reg"], [{"base": 0x840000000, "size": 0xC0000000}])

    def test_cli_subcommands_end_to_end(self):
        cli = str(REPO_ROOT / "yudi_cli.py")
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            gv = tmp / "getvar.txt"
            gv.write_text(SAMPLE_GETVAR, encoding="utf-8")
            plog = tmp / "probe.txt"
            plog.write_text(build_uefi_probe_log(), encoding="utf-8")

            r_e6 = subprocess.run([sys.executable, cli, "e6"], capture_output=True, text=True, timeout=5)
            self.assertEqual(r_e6.returncode, 0, r_e6.stderr)
            self.assertEqual(json.loads(r_e6.stdout)["fixed_count"], 36)

            r_unlock = subprocess.run(
                [sys.executable, cli, "post-unlock", str(gv), "--userdata-first-lba", "0x2a1600"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertEqual(r_unlock.returncode, 0, r_unlock.stderr)
            self.assertEqual(json.loads(r_unlock.stdout)["status"], "PASS")

            r_probe = subprocess.run(
                [sys.executable, cli, "parse-probe", str(plog), "--collection-environment", "yudi test", "--image-sha256", "a" * 64, "--time", "2026-12-12T13:30:00+08:00"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertEqual(r_probe.returncode, 0, r_probe.stderr)
            self.assertTrue(json.loads(r_probe.stdout)["valid"])

            r_audit = subprocess.run(
                [sys.executable, cli, "audit", "--getvar", str(gv), "--probe-log", str(plog)],
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertEqual(r_audit.returncode, 0, r_audit.stderr)
            audit_json = json.loads(r_audit.stdout)
            self.assertEqual(audit_json["summary"]["boot_status"], "DO NOT BOOT")


if __name__ == "__main__":
    unittest.main()
