"""Owner-signed VROOTB01 root-policies bundle structural & window-mapping verifier.

Implements the format and mapping invariants documented in
yudi-evidence/archive/three-lines-20261210/kernel/rootpolicies-core-draft:
- Outer bundle header: magic b"VROOTB01", version=1, 1 <= count <= 16, total == size,
  32 <= size <= 128 MiB.
- Entry table: monotonic contiguous (offset, length) pairs starting at 32 + 16*count,
  with header-only items exactly 544 bytes (160B header + 384B signature) and no
  gaps/overlaps, ending at total.
- Window table: non-empty unique names and unique 16-byte volume UUIDs matching the
  ordered bundle slots.

Note: For macOS 27.3 (26C5035r), this verifies the upstream owner-signed
per-block policy container structure; cryptographic signature verification still
requires the trust anchor + VerifiedRoot crypto runtime at boot/pack time.
"""
from __future__ import annotations

import struct
from typing import Any, Dict, List, Optional
import uuid

BUNDLE_MAGIC = b"VROOTB01"
BUNDLE_HEADER_FMT = "<8sQQQ"  # magic, version, count, total_size (32 bytes)
ENTRY_FMT = "<QQ"             # offset, length (16 bytes)
MIN_BUNDLE_SIZE = 32
MAX_BUNDLE_SIZE = 128 * 1024 * 1024
HEADER_ONLY_ITEM_SIZE = 544   # 160B header + 384B signature
UUID_OFFSET_IN_ITEM = 40
SHA256_OFFSET_IN_ITEM = 56


def build_synthetic_bundle(items: List[bytes], version: int = 1) -> bytes:
    """Build a valid VROOTB01 container for structural unit tests (non-cryptographic)."""
    count = len(items)
    header_bytes = 32 + 16 * count
    cursor = header_bytes
    entries = []
    for item in items:
        entries.append((cursor, len(item)))
        cursor += len(item)
    out = bytearray(struct.pack(BUNDLE_HEADER_FMT, BUNDLE_MAGIC, version, count, cursor))
    for off, length in entries:
        out.extend(struct.pack(ENTRY_FMT, off, length))
    for item in items:
        out.extend(item)
    return bytes(out)


def verify_vroot_bundle(
    blob: bytes,
    declared_windows: Optional[List[Dict[str, str]]] = None,
    require_header_only: bool = True,
) -> Dict[str, Any]:
    """Validate a VROOTB01 owner-signed root-policies bundle structurally."""
    errors: List[str] = []
    size = len(blob)
    if size < MIN_BUNDLE_SIZE or size > MAX_BUNDLE_SIZE:
        return {
            "schema": "yudi-vroot-audit/1",
            "status": "FAIL",
            "size_bytes": size,
            "errors": [f"bundle size {size} out of bounds [{MIN_BUNDLE_SIZE}, {MAX_BUNDLE_SIZE}]"],
        }

    magic, version, count, total = struct.unpack_from(BUNDLE_HEADER_FMT, blob, 0)
    if magic != BUNDLE_MAGIC:
        errors.append(f"bad magic {magic!r}, expected {BUNDLE_MAGIC!r}")
    if version != 1:
        errors.append(f"unsupported version {version}, expected 1")
    if not (1 <= count <= 16):
        errors.append(f"item count {count} out of bounds [1, 16]")
    if total != size:
        errors.append(f"header total {total} != actual size {size}")

    table_end = 32 + 16 * count
    if table_end > size:
        errors.append(f"entry table end {table_end} exceeds bundle size {size}")
        return {
            "schema": "yudi-vroot-audit/1",
            "status": "FAIL",
            "size_bytes": size,
            "count": count,
            "errors": errors,
        }

    if errors:
        return {
            "schema": "yudi-vroot-audit/1",
            "status": "FAIL",
            "size_bytes": size,
            "count": count,
            "errors": errors,
        }

    entries: List[Dict[str, Any]] = []
    expected_offset = table_end
    for idx in range(count):
        off, length = struct.unpack_from(ENTRY_FMT, blob, 32 + 16 * idx)
        if off != expected_offset:
            errors.append(f"item[{idx}] offset {off} != contiguous expected {expected_offset}")
        if require_header_only and length != HEADER_ONLY_ITEM_SIZE:
            errors.append(f"item[{idx}] length {length} != {HEADER_ONLY_ITEM_SIZE} (header-only)")
        if off + length > size:
            errors.append(f"item[{idx}] [{off}, {off + length}) exceeds bundle size {size}")
            break
        item_uuid = str(uuid.UUID(bytes=blob[off + UUID_OFFSET_IN_ITEM:off + UUID_OFFSET_IN_ITEM + 16])) if length >= UUID_OFFSET_IN_ITEM + 16 else "short"
        item_sha = blob[off + SHA256_OFFSET_IN_ITEM:off + SHA256_OFFSET_IN_ITEM + 32].hex() if length >= SHA256_OFFSET_IN_ITEM + 32 else "short"
        entries.append({
            "index": idx,
            "offset": off,
            "length": length,
            "unauthenticated_uuid": item_uuid,
            "unauthenticated_sha256": item_sha,
        })
        expected_offset = off + length

    if not errors and expected_offset != total:
        errors.append(f"trailing bytes: entries end at {expected_offset}, total is {total}")

    if declared_windows is not None:
        names_seen = set()
        uuids_seen = set()
        if len(declared_windows) != count:
            errors.append(f"declared windows count {len(declared_windows)} != bundle count {count}")
        for idx, win in enumerate(declared_windows):
            wname = win.get("name", "")
            wuuid = win.get("volume_uuid", "").lower()
            wsha = win.get("image_sha256", "").lower()
            if not wname or wname in names_seen:
                errors.append(f"window[{idx}] invalid/duplicate name {wname!r}")
            names_seen.add(wname)
            if not wuuid or wuuid in uuids_seen:
                errors.append(f"window[{idx}] invalid/duplicate volume_uuid {wuuid!r}")
            uuids_seen.add(wuuid)
            if idx < len(entries):
                if entries[idx]["unauthenticated_uuid"].lower() != wuuid:
                    errors.append(
                        f"window[{idx}] ({wname}) UUID {wuuid} != header {entries[idx]['unauthenticated_uuid']}"
                    )
                if entries[idx]["unauthenticated_sha256"].lower() != wsha:
                    errors.append(
                        f"window[{idx}] ({wname}) SHA-256 mismatch"
                    )

    return {
        "schema": "yudi-vroot-audit/1",
        "status": "PASS_STRUCTURAL" if not errors else "FAIL",
        "policy_mode": "owner-signed-root-policies",
        "cryptographic_signature_verified": False,
        "size_bytes": size,
        "count": count,
        "entries": entries,
        "errors": errors,
    }
