import unittest
import uuid

from yudi_lab.root_policies_audit import (
    HEADER_ONLY_ITEM_SIZE,
    build_synthetic_bundle,
    verify_vroot_bundle,
)


def make_policy_item(vol_uuid: uuid.UUID, sha_bytes: bytes, size: int = HEADER_ONLY_ITEM_SIZE) -> bytes:
    buf = bytearray(size)
    buf[0:8] = b"ROOTPOL1"
    buf[40:56] = vol_uuid.bytes
    buf[56:88] = sha_bytes
    return bytes(buf)


class RootPoliciesAuditTests(unittest.TestCase):
    def test_valid_three_window_bundle_and_mapping(self):
        specs = [
            ("OS", uuid.UUID("11111111-1111-1111-1111-111111111111"), b"\xaa" * 32),
            ("Cryptex1,SystemOS", uuid.UUID("22222222-2222-2222-2222-222222222222"), b"\xbb" * 32),
            ("Cryptex1,AppOS", uuid.UUID("33333333-3333-3333-3333-333333333333"), b"\xcc" * 32),
        ]
        items = [make_policy_item(u, s) for _, u, s in specs]
        bundle = build_synthetic_bundle(items)
        windows = [
            {"name": n, "volume_uuid": str(u), "image_sha256": s.hex()}
            for n, u, s in specs
        ]
        res = verify_vroot_bundle(bundle, declared_windows=windows)
        self.assertEqual(res["status"], "PASS_STRUCTURAL", res["errors"])
        self.assertEqual(res["count"], 3)
        self.assertFalse(res["cryptographic_signature_verified"])

    def test_rejects_bad_magic_wrong_item_length_and_swapped_windows(self):
        u1 = uuid.UUID("11111111-1111-1111-1111-111111111111")
        u2 = uuid.UUID("22222222-2222-2222-2222-222222222222")
        bundle = build_synthetic_bundle([make_policy_item(u1, b"\x11" * 32), make_policy_item(u2, b"\x22" * 32)])

        bad_magic = b"BADMAGIC" + bundle[8:]
        self.assertEqual(verify_vroot_bundle(bad_magic)["status"], "FAIL")

        bad_len = build_synthetic_bundle([make_policy_item(u1, b"\x11" * 32, size=543)])
        self.assertEqual(verify_vroot_bundle(bad_len)["status"], "FAIL")

        swapped_windows = [
            {"name": "OS", "volume_uuid": str(u2), "image_sha256": (b"\x22" * 32).hex()},
            {"name": "Cryptex1,SystemOS", "volume_uuid": str(u1), "image_sha256": (b"\x11" * 32).hex()},
        ]
        self.assertEqual(verify_vroot_bundle(bundle, declared_windows=swapped_windows)["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
