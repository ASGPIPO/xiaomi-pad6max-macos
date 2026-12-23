#!/usr/bin/env python3
"""Merge NativeMetal / GPU addon CDHashes into a DarwinBoot trustcache bundle.

Preserves original Apple trustcache modules (mod[0..N-2]) byte-for-byte,
unions the new addon CDHashes into the final owner module (sorted strictly
ascending per DarwinBoot ValidTrustCaches), and validates the output bundle.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import uuid
from pathlib import Path


def valid_like_the_loader(data: bytes) -> bool:
    if len(data) < 8:
        return False
    count = struct.unpack_from("<I", data, 0)[0]
    if not 0 < count <= 128 or len(data) < 4 + 4 * count:
        return False
    for idx in range(count):
        start = struct.unpack_from("<I", data, 4 + 4 * idx)[0]
        end = struct.unpack_from("<I", data, 8 + 4 * idx)[0] if idx + 1 < count else len(data)
        if start < 4 + 4 * count or (start & 3) or end > len(data) or end - start < 24:
            return False
        if struct.unpack_from("<I", data, start)[0] != 2:
            return False
        entries = struct.unpack_from("<I", data, start + 20)[0]
        if end - start != 24 + entries * 24:
            return False
        for e in range(entries):
            at = start + 24 + e * 24
            if not 1 <= data[at + 20] <= 4:
                return False
            if e and data[at - 24 : at - 4] >= data[at : at + 20]:
                return False
    return True


def merge_trustcache(base_path: Path, cdhashes_json: Path, out_path: Path, replace_owner: bool = False) -> dict:
    raw = base_path.read_bytes()
    if not valid_like_the_loader(raw):
        raise SystemExit(f"Base trustcache failed loader validation: {base_path}")
    cnt = struct.unpack_from("<I", raw, 0)[0]
    offs = list(struct.unpack_from(f"<{cnt}I", raw, 4))
    modules = [raw[offs[i] : (offs[i + 1] if i + 1 < cnt else len(raw))] for i in range(cnt)]

    owner_mod = modules[-1]
    n_existing = struct.unpack_from("<I", owner_mod, 20)[0]
    existing_entries: dict[bytes, bytes] = {}
    if not replace_owner:
        for i in range(n_existing):
            at = 24 + 24 * i
            h = owner_mod[at : at + 20]
            meta = owner_mod[at + 20 : at + 24]
            existing_entries[h] = meta

    info = json.loads(cdhashes_json.read_text(encoding="utf-8"))
    new_hashes = [bytes.fromhex(h) for h in info["cdhashes"]]
    for h in new_hashes:
        if len(h) != 20:
            raise SystemExit(f"Invalid CDHash length: {h.hex()}")
        existing_entries.setdefault(h, bytes([2, 0, 0, 0]))

    sorted_hashes = sorted(existing_entries.keys())
    uid = uuid.uuid5(uuid.NAMESPACE_URL, "org.yudi.nativemetal:" + "".join(h.hex() for h in sorted_hashes))
    new_owner = struct.pack("<I16sI", 2, uid.bytes, len(sorted_hashes)) + b"".join(
        h + existing_entries[h] for h in sorted_hashes
    )

    new_modules = [*modules[:-1], new_owner]
    cursor = 4 + 4 * len(new_modules)
    starts = []
    for m in new_modules:
        starts.append(cursor)
        cursor += len(m)
    bundle = struct.pack(f"<{1 + len(new_modules)}I", len(new_modules), *starts) + b"".join(new_modules)
    if not valid_like_the_loader(bundle):
        raise SystemExit("Generated trustcache bundle failed ValidTrustCaches check")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(bundle)
    return {
        "base": str(base_path),
        "out": str(out_path),
        "modules": len(new_modules),
        "owner_entries": len(sorted_hashes),
        "added": len(new_hashes),
        "sha256": hashlib.sha256(bundle).hexdigest(),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base", type=Path, required=True)
    ap.add_argument("--cdhashes", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--replace-owner", action="store_true")
    args = ap.parse_args()
    res = merge_trustcache(args.base, args.cdhashes, args.out, replace_owner=args.replace_owner)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
