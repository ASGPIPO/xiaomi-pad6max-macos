import unittest

from yudi_lab.probe_parser import PAGE_MARKER, fnv1a32, parse_probe_log


def build_uefi_probe_log(extra_lines=None, gop_lines=None, mem_map_lines=None, drop_end=False):
    lines = [
        "[probe-v2/start] yudi read-only probe v2.1 (offline draft)",
        "firmware_rev=0x10000 config_tables=2",
        "MRS try CurrentEL",
        "CPU CurrentEL=0x4 EL=1",
        "MRS try MPIDR_EL1",
        "CPU MPIDR_EL1=0x80000000 aff0=0 aff1=0 aff2=0 aff3=0 MT=0 U=0",
        "MRS try MIDR_EL1",
        "CPU MIDR_EL1=0x410fd083 impl=0x41 part=0xd08 variant=0 rev=3",
        "MRS try CNTFRQ_EL0",
        "CPU CNTFRQ_EL0=19200000",
        "MRS try CNTVCT_EL0",
        "CPU CNTVCT t0=1000 t1=1921000 delta_100ms=1920000",
        "MP GetNumberOfProcessors status=0x0 total=8 enabled=8",
    ]
    if gop_lines is not None:
        lines.extend(gop_lines)
    else:
        lines.extend([
            "GOP 1800x2880 stride_px=1800 format=1",
            "GOP fb_base=0xb8000000 fb_bytes=20736000",
        ])
    lines.extend([
        "TABLE FDT present ACPI2 absent",
        "FDT total=4096 ver=17 struct_off=56 struct_sz=512 strings_off=568 strings_sz=64",
        "FDT base=0x840000000",
        "FDT boot_cpuid_phys=0x0",
        "FDT model Xiaomi Pad 6 Max 14 (yudi)",
        "FDT compatible[0] xiaomi,yudi",
        "FDT #address-cells=2",
        "FDT #size-cells=2",
        "FDT memory reg_len=16",
        "FDT mem-reg base=0x840000000 size=0xc0000000",
        "FDT rsv-node 0 ramoops@a7000000",
        "FDT rsv 0 reg base=0xa7000000 size=0x400000",
        "FDT chosen initrd-start=0x850000000",
        "FDT chosen initrd-end=0x851000000",
        "FDT walk nodes=10 cpu_nodes=8 cpu_enable_method=8 memory_nodes=1 psci_nodes=1 ok",
        "FDT ext rsv_nodes=1 rsv_regs=1 memrsv=0 cpu_regs=0 initrd=both",
        "IMAGE base=0x852000000 size=16384 code_type=1 data_type=2",
        "BLOCKIO handles status=0x0 count=1 (geometry only, no content read)",
        "B 0 id=0 rev=0x2001f present=1 removable=0 logical=0 readonly=0",
        "B 0 block=4096 last=999 bytes=4096000 ioalign=0",
    ])
    if extra_lines:
        lines.extend(extra_lines)
    if mem_map_lines is not None:
        lines.extend(mem_map_lines)
    else:
        lines.extend([
            "[map/start] status=0x0 bytes=96 desc_sz=48 desc_ver=1",
            "M type=0 start=0xb8000000 pages=5063 attr=0x8",
            "M type=7 start=0x840000000 pages=1024 attr=0x8",
            "[map/end] entries=2 conventional_pages=1024 largest_conventional_pages=1024",
        ])

    counted = [l for l in lines if l != PAGE_MARKER]
    # Insert a page marker in the middle to verify it is ignored in line count and FNV
    lines_with_page = lines[:10] + [PAGE_MARKER] + lines[10:]
    lines_with_page.append(f"[probe-v2/check] lines_before={len(counted)} fnv1a32=0x{fnv1a32(counted):x}")
    if not drop_end:
        lines_with_page.append("[probe-v2/end]")
    return "\n".join(lines_with_page) + "\n"


class ProbeParserTests(unittest.TestCase):
    def test_valid_uefi_probe_and_bound_f9(self):
        log = build_uefi_probe_log()
        meta = {
            "collection_environment": "real-device post-unlock UEFI",
            "image_sha256": "a" * 64,
            "time": "2026-12-12T13:30:00+08:00",
        }
        res = parse_probe_log(log, meta=meta)
        self.assertTrue(res["valid"], res["errors"])
        self.assertEqual(res["probe_version"], "2.1")
        self.assertEqual(res["page_lines"], 1)
        self.assertEqual(res["evidence"]["binding_verdict"], "BOUND")
        self.assertEqual(res["memory_ledger"]["status"], "RECONCILED-UNPROVEN")
        self.assertEqual(res["memory_ledger"]["screen_usable"], "unproven")
        self.assertEqual(res["e6_runtime_contract_v1"]["dram"], [[0x840000000, 0xC0000000]])

    def test_unbound_without_f9(self):
        res = parse_probe_log(build_uefi_probe_log())
        self.assertTrue(res["valid"])
        self.assertEqual(res["evidence"]["binding_verdict"], "PARSED_UNBOUND")

    def test_rejects_bad_checksum_and_truncation(self):
        bad_fnv = build_uefi_probe_log().replace("fnv1a32=0x", "fnv1a32=0xdeadbeef")
        self.assertFalse(parse_probe_log(bad_fnv)["valid"])
        trunc = build_uefi_probe_log(drop_end=True)
        self.assertFalse(parse_probe_log(trunc)["valid"])

    def test_blt_only_gop_not_reconciled(self):
        blt_log = build_uefi_probe_log(
            gop_lines=["GOP 1280x800 stride_px=1280 format=3 BltOnly", "GOP fb_base=0x0 fb_bytes=0"]
        )
        res = parse_probe_log(blt_log)
        self.assertTrue(res["valid"], res["errors"])
        self.assertEqual(res["memory_ledger"]["status"], "UNRECONCILED-BLT-OR-ZERO-FB")


if __name__ == "__main__":
    unittest.main()
