import unittest

from yudi_lab.memory_e6 import (
    intersect,
    run_e6_runtime_audit,
    run_e6_static_audit,
    union_bytes,
)


class MemoryE6Tests(unittest.TestCase):
    def test_interval_arithmetic(self):
        self.assertEqual(union_bytes([(0, 10), (5, 12)]), 12)
        self.assertEqual(union_bytes([(0, 4), (10, 13)]), 7)
        self.assertIsNone(intersect((0, 4), (4, 8)))

    def test_static_audit_matches_verified_baseline(self):
        res = run_e6_static_audit()
        self.assertEqual(res["fixed_count"], 36)
        self.assertEqual(res["fixed_no_map_count"], 36)
        self.assertEqual(res["fixed_internal_overlaps"], [])
        self.assertEqual(res["dynamic_no_reg_count"], 16)
        self.assertEqual(res["e6_closed_count"], 2)
        self.assertEqual(res["dt_store_slot_owners"], ["cdsp_secure_heap_region@80c00000"])

        by_label = {s["label"]: s for s in res["subjects"]}
        self.assertEqual(by_label["POOL whole (inherited)"]["union_bytes"], 0x35C0000)
        self.assertEqual(by_label["POOL whole (inherited)"]["hit_count"], 5)
        self.assertEqual(by_label["ACTUAL SP stack (inherited asm)"]["union_bytes"], 0x40000)
        self.assertEqual(by_label["DECLARED tail stack (inherited)"]["hit_count"], 0)
        self.assertEqual(by_label["FD BootShim dest (inherited)"]["hit_count"], 0)

    def test_runtime_audit_rejects_missing_fields(self):
        res = run_e6_runtime_audit({"source": "real-device", "dram": "missing"})
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("dram", res["missing_fields"])
        self.assertFalse(res["hardware_evidence"])

    def test_runtime_audit_clean_and_conflict_cases(self):
        clean_rt = {
            "source": "yudi post-unlock fastboot probe v2.1",
            "dram": [[0x840000000, 0xC0000000]],
            "reserved": [[0x840000000, 0x1000000]],
            "framebuffer": [0xB8000000, 0x2000000],
            "fd": [0x850000000, 0x400000],
            "payload": {"fdt": [0x851000000, 0x200000], "initrd": [0x852000000, 0x4000000]},
            "proposed": {"pool": [0x860000000, 0x8000000]},
        }
        ok = run_e6_runtime_audit(clean_rt)
        self.assertEqual(ok["status"], "PASS")
        self.assertTrue(ok["hardware_evidence"])

        # Synthetic source must not flip hardware_evidence to True
        sim = dict(clean_rt, source="QEMU AAVMF simulation")
        sim_res = run_e6_runtime_audit(sim)
        self.assertEqual(sim_res["status"], "PASS")
        self.assertFalse(sim_res["hardware_evidence"])

        # Conflict with runtime reserved region
        bad = dict(clean_rt, proposed={"pool": [0x840000000, 0x200000]})
        bad_res = run_e6_runtime_audit(bad)
        self.assertEqual(bad_res["status"], "FAIL")
        self.assertTrue(any("forbidden/reserved" in e for e in bad_res["errors"]))

        # Out-of-DRAM allocation
        oob = dict(clean_rt, fd=[0xCE000000, 0x200000])
        oob_res = run_e6_runtime_audit(oob)
        self.assertEqual(oob_res["status"], "FAIL")
        self.assertTrue(any("outside runtime DRAM" in e for e in oob_res["errors"]))


if __name__ == "__main__":
    unittest.main()
