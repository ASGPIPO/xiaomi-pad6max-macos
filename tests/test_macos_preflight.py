import unittest

from yudi_lab import CONFIGS_DIR
from yudi_lab.macos_preflight import HARD_GATES_11, audit_macos_board


class MacosPreflightTests(unittest.TestCase):
    def test_shipped_candidate_config_is_redline_clean_and_reports_pending_gates(self):
        board_toml = (CONFIGS_DIR / "board-macos-26C5035r.toml").read_text(encoding="utf-8")
        defconfig = (CONFIGS_DIR / "yudi_macos_26C5035r_defconfig").read_text(encoding="utf-8")
        res = audit_macos_board(board_toml, defconfig)
        self.assertTrue(res["red_line_clean"])
        self.assertTrue(res["native_aes_safe"])
        self.assertEqual(res["policy_mode"], "owner-signed-root-policies")
        self.assertEqual(res["gates_passed"], 0)
        self.assertEqual(res["status"], "FAIL")

    def test_rejects_signature_relaxation_and_native_aes(self):
        board_toml = (CONFIGS_DIR / "board-macos-26C5035r.toml").read_text(encoding="utf-8")
        bad_board = board_toml.replace('"serial=3",', '"serial=3",\n  "cs_enforcement_disable=1",')
        defconfig = (CONFIGS_DIR / "yudi_macos_26C5035r_defconfig").read_text(encoding="utf-8")
        res = audit_macos_board(bad_board, defconfig)
        self.assertFalse(res["red_line_clean"])
        self.assertEqual(res["status"], "FAIL")

        bad_def = defconfig + "\nCONFIG_XNU_NATIVE_AES=y\n"
        res_aes = audit_macos_board(board_toml, bad_def)
        self.assertFalse(res_aes["native_aes_safe"])
        self.assertEqual(res_aes["status"], "FAIL")

    def test_passes_when_all_11_gates_components_and_dts_closed(self):
        board_toml = (
            (CONFIGS_DIR / "board-macos-26C5035r.toml")
            .read_text(encoding="utf-8")
            .replace("include = []", 'include = ["ArmDTPlatform", "ArmCpu", "AppleKeyStoreState"]')
            .replace('source = "PENDING_REAL_DEVICE_F1_F5"', 'source = "device:dts/yudi.dts"')
        )
        full_def = "\n".join(f"{g}=y" for g in HARD_GATES_11) + '\nCONFIG_XNU_CRYPTO_BOOTSTRAP="source"\n'
        res = audit_macos_board(board_toml, full_def)
        self.assertEqual(res["status"], "PASS", res["errors"])
        self.assertEqual(res["gates_passed"], 11)


if __name__ == "__main__":
    unittest.main()
