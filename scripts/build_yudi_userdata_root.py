#!/usr/bin/env python3
"""Build SHNGROOT v2 userdata-root.img for Xiaomi Pad 6 Max 14 (yudi, macOS 27.3 26C5035r).

Byte-for-byte compatible with upstream UniXNU scripts/unixnu/userdata.py:
  0x000000  SHNGROOT v2 4096-byte manifest (trailing SHA-256 over bytes 0..4063)
  0x100000  window "OS"       (raw APFS disk image, block_size=512, flags=1)
  ...       window "SystemOS" (raw APFS disk image, block_size=512, flags=1)
  ...       window "App"      (raw APFS disk image, block_size=512, flags=1)
  ...       object "OS.vroot"       (block_size=4096, flags=3)
  ...       object "SystemOS.vroot" (block_size=4096, flags=3)
  ...       object "App.vroot"      (block_size=4096, flags=3)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path

MIB = 1 << 20
CHUNK = 16 * MIB
YUDI_USERDATA_CAPACITY = 238871883776  # 58,318,331 x 4096 B (measured via fastboot getvar all)


def align_mib(n: int) -> int:
    return (n + MIB - 1) // MIB * MIB


def copy_and_hash(src: Path, dst, offset: int) -> tuple[int, bytes]:
    digest = hashlib.sha256()
    dst.seek(offset)
    total = 0
    with src.open("rb") as f:
        while True:
            buf = f.read(CHUNK)
            if not buf:
                break
            digest.update(buf)
            dst.write(buf)
            total += len(buf)
    return total, digest.digest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ipsw-dir", required=True, type=Path)
    ap.add_argument("--vroot-dir", required=True, type=Path)
    ap.add_argument("--out-dir", required=True, type=Path)
    args = ap.parse_args()

    windows_spec = [
        ("OS", args.ipsw_dir / "141-22233-021.dmg"),
        ("SystemOS", args.ipsw_dir / "141-22145-021.dmg"),
        ("App", args.ipsw_dir / "141-22106-021.dmg"),
    ]
    objects_spec = [
        ("OS.vroot", args.vroot_dir / "tables" / "OS.vroot"),
        ("SystemOS.vroot", args.vroot_dir / "tables" / "SystemOS.vroot"),
        ("App.vroot", args.vroot_dir / "tables" / "App.vroot"),
    ]
    expected = {}
    win_json = args.vroot_dir / "windows.json"
    if win_json.is_file():
        for row in json.loads(win_json.read_text(encoding="utf-8")):
            expected[row["name"]] = row["image_sha256"].lower()

    for name, path in windows_spec + objects_spec:
        if not path.is_file():
            raise SystemExit(f"ERROR: missing input {name}: {path}")

    cursor = MIB
    win_layout = []
    for name, path in windows_spec:
        sz = path.stat().st_size
        win_layout.append((name, cursor, sz, path))
        cursor += align_mib(sz)

    obj_layout = []
    for name, path in objects_spec:
        sz = path.stat().st_size
        obj_layout.append((name, cursor, sz, path))
        cursor += align_mib(sz)

    total = cursor
    if total > YUDI_USERDATA_CAPACITY:
        raise SystemExit(f"ERROR: image {total} > yudi userdata capacity {YUDI_USERDATA_CAPACITY}")

    args.out_dir.mkdir(parents=True, exist_ok=True)
    out_img = args.out_dir / "userdata-root.img"
    out_json = args.out_dir / "userdata-root.json"

    print(f"Building {out_img} ({total} bytes = {total / (1<<30):.2f} GiB)...")
    win_entries = []
    obj_entries = []
    with out_img.open("wb") as target:
        target.truncate(total)
        for name, offset, sz, path in win_layout:
            written, digest = copy_and_hash(path, target, offset)
            if written != sz:
                raise SystemExit(f"ERROR: short copy for {name}")
            hex_d = digest.hex()
            if name in expected and expected[name] != hex_d:
                raise SystemExit(f"ERROR: SHA-256 mismatch for {name}: got {hex_d}, expected {expected[name]}")
            win_entries.append((name, offset, sz, digest))
            print(f"  window {name:10s} offset={offset:#012x} size={sz:12d} sha256={hex_d}")

        for name, offset, sz, path in obj_layout:
            written, digest = copy_and_hash(path, target, offset)
            if written != sz:
                raise SystemExit(f"ERROR: short copy for {name}")
            obj_entries.append((name, offset, sz, digest))
            print(f"  object {name:14s} offset={offset:#012x} size={sz:12d} sha256={digest.hex()}")

        header = bytearray(4096)
        header[0:8] = b"SHNGROOT"
        struct.pack_into("<IIQ", header, 8, 2, len(win_entries) + len(obj_entries), total)
        rows = [(e, 512, 1) for e in win_entries] + [(e, 4096, 3) for e in obj_entries]
        for idx, ((name, offset, sz, digest), blk, flags) in enumerate(rows):
            struct.pack_into("<32sQQII32s40s", header, 24 + 128 * idx, name.encode(), offset, sz, blk, flags, digest, bytes(40))
        header[4064:4096] = hashlib.sha256(bytes(header[:4064])).digest()
        target.seek(0)
        target.write(header)

    report = {
        "schema": "yudi-shngroot-v2/1",
        "device": "yudi",
        "os_profile": "macos-27.3-26C5035r",
        "image_path": str(out_img),
        "image_bytes": total,
        "manifest_sha256": hashlib.sha256(bytes(header)).hexdigest(),
        "userdata_bytes": YUDI_USERDATA_CAPACITY,
        "windows": [{"name": n, "offset": o, "size": s, "sha256": d.hex()} for n, o, s, d in win_entries],
        "objects": [{"name": n, "offset": o, "size": s, "sha256": d.hex()} for n, o, s, d in obj_entries],
        "flash_command": f"fastboot flash userdata {out_img}",
    }
    out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"DONE: {out_img} (manifest sha256 {report['manifest_sha256']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
