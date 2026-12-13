import unittest

from yudi_lab.post_unlock_gate import check_post_unlock_getvar, check_rollback_script_safety

SAMPLE_GETVAR = """
(bootloader) serialno: ABC123SECRET
(bootloader) product: yudi
(bootloader) unlocked: yes
(bootloader) anti: 1
(bootloader) current-slot: a
(bootloader) partition-size:boot_a: 0xc000000
(bootloader) partition-size:vendor_boot_a: 0x6000000
(bootloader) partition-size:dtbo_a: 0x1800000
(bootloader) partition-size:userdata: 0x39b0000000
Finished. Total time: 0.012s
"""


class PostUnlockGateTests(unittest.TestCase):
    def test_valid_post_unlock_getvar_and_redaction(self):
        res = check_post_unlock_getvar(SAMPLE_GETVAR, userdata_first_lba=0x2A1600)
        self.assertEqual(res["status"], "PASS", res["errors"])
        self.assertEqual(res["anti_version"], 1)
        self.assertEqual(res["redacted_getvar"]["serialno"], "[REDACTED]")
        self.assertEqual(sorted(res["matched_partitions"]), ["boot_a", "dtbo_a", "vendor_boot_a"])
        self.assertEqual(res["userdata_geometry"]["status"], "lba_derived")
        self.assertEqual(res["userdata_geometry"]["first_lba"], "0x2a1600")

    def test_rejects_empty_anti_and_locked_bl(self):
        empty_anti = SAMPLE_GETVAR.replace("(bootloader) anti: 1", "(bootloader) anti: ")
        res = check_post_unlock_getvar(empty_anti)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("anti" in e for e in res["errors"]))

        high_anti = SAMPLE_GETVAR.replace("(bootloader) anti: 1", "(bootloader) anti: 2")
        self.assertEqual(check_post_unlock_getvar(high_anti)["status"], "FAIL")

        locked = SAMPLE_GETVAR.replace("(bootloader) unlocked: yes", "(bootloader) unlocked: no")
        self.assertEqual(check_post_unlock_getvar(locked)["status"], "FAIL")

        wrong_prod = SAMPLE_GETVAR.replace("(bootloader) product: yudi", "(bootloader) product: liuqin")
        self.assertEqual(check_post_unlock_getvar(wrong_prod)["status"], "FAIL")

    def test_rollback_script_safety_checks(self):
        safe_sh = "fastboot getvar product\nfastboot flash boot_a images/boot.img\n"
        res_safe = check_rollback_script_safety(safe_sh, "flash_all.sh")
        self.assertTrue(res_safe["safe_to_use"])

        relock_sh = "fastboot flash boot_a images/boot.img\nfastboot oem lock\n"
        res_relock = check_rollback_script_safety(relock_sh, "flash_all_lock.sh")
        self.assertFalse(res_relock["safe_to_use"])

        persist_sh = "fastboot flash persist images/persist.img\n"
        res_persist = check_rollback_script_safety(persist_sh, "custom.sh")
        self.assertFalse(res_persist["safe_to_use"])


if __name__ == "__main__":
    unittest.main()
