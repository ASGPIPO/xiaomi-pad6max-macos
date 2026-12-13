"""Post-BL-unlock fastboot getvar, anti-rollback, and UFS partition gate.

Designed for Xiaomi Pad 6 Max 14 (yudi, MIUI V14.0.3.0.TMHCNXM) after BL unlock:
- Redacts device-unique serial/IMEI/UUID values from parsed summaries.
- Enforces `product == yudi`, `unlocked == yes`, and strict numeric `anti <= 1`
  (explicitly rejecting the stock script bug that defaults empty anti to 0).
- Compares `partition-size:*` against the verified 6-LUN 4KiB GPT template and
  derives `[userdata]` LBA geometry without touching persist/modemst/GPT.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import DEFAULT_UFS_TEMPLATE
from .memory_e6 import parse_int

SENSITIVE_GETVAR_KEYS = {
    "serialno",
    "imei",
    "meid",
    "unlocked-id",
    "token",
    "cpuid",
    "unique-id",
}

GETVAR_LINE_RE = re.compile(r"^(?:\(bootloader\)\s*)?([A-Za-z0-9_.:-]+):\s*(.*)$")


def load_ufs_template(path: Path = DEFAULT_UFS_TEMPLATE) -> Dict[str, Any]:
    """Load the verified 6-LUN UFS partition template for yudi."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def parse_getvar_text(text: str) -> Tuple[Dict[str, List[str]], List[str]]:
    """Parse `fastboot getvar all` lines into key -> list of raw values."""
    parsed: Dict[str, List[str]] = {}
    ignored: List[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.lower().startswith("finished.") or line.lower() == "all:":
            continue
        m = GETVAR_LINE_RE.match(line)
        if not m:
            ignored.append(line)
            continue
        key, value = m.group(1).strip(), m.group(2).strip()
        if key.lower() == "all":
            continue
        parsed.setdefault(key, []).append(value)
    return parsed, ignored


def _redact_getvar(parsed: Dict[str, List[str]]) -> Dict[str, str]:
    redacted: Dict[str, str] = {}
    for key, values in parsed.items():
        if key.lower() in SENSITIVE_GETVAR_KEYS:
            redacted[key] = "[REDACTED]"
        else:
            redacted[key] = values[-1] if len(values) == 1 else " | ".join(values)
    return redacted


def check_post_unlock_getvar(
    getvar_text: str,
    template: Optional[Dict[str, Any]] = None,
    userdata_first_lba: Optional[int] = None,
) -> Dict[str, Any]:
    """Validate real-device fastboot getvar output after BL unlock."""
    tpl = template if template is not None else load_ufs_template()
    raw_map, ignored_lines = parse_getvar_text(getvar_text)
    errors: List[str] = []
    warnings: List[str] = []

    # 1. Product check
    expected_product = tpl["expected_product"]
    prod_vals = raw_map.get("product", [])
    if len(prod_vals) != 1 or prod_vals[0] != expected_product:
        errors.append(f"product mismatch: got {prod_vals!r}, expected [{expected_product!r}]")

    # 2. Bootloader unlock check
    unlocked_vals = raw_map.get("unlocked", [])
    if len(unlocked_vals) != 1 or unlocked_vals[0].lower() not in ("yes", "true", "1"):
        errors.append(f"bootloader not confirmed unlocked: unlocked={unlocked_vals!r}")

    # 3. Strict anti-rollback numeric gate (never default empty/missing to 0)
    anti_vals = raw_map.get("anti", [])
    anti_int: Optional[int] = None
    if len(anti_vals) != 1:
        errors.append(f"anti must appear exactly once, got {anti_vals!r}")
    else:
        val = anti_vals[0].strip()
        if not re.fullmatch(r"\d+", val):
            errors.append(f"anti is non-numeric/empty ({val!r}); refuse empty->0 fallback")
        else:
            anti_int = int(val, 10)
            max_anti = int(tpl["expected_anti_version_max"])
            if anti_int > max_anti:
                errors.append(f"anti={anti_int} exceeds template max {max_anti}")

    # 4. Partition sizes comparison against 6-LUN template
    expected_parts = tpl["expected_partitions"]
    matched_parts: List[str] = []
    mismatched_parts: List[Dict[str, Any]] = []
    for part_name, spec in expected_parts.items():
        key = f"partition-size:{part_name}"
        if key not in raw_map:
            continue
        vals = raw_map[key]
        if len(vals) != 1:
            errors.append(f"duplicate {key}: {vals!r}")
            continue
        try:
            actual_bytes = parse_int(vals[0])
        except ValueError:
            errors.append(f"non-integer {key}: {vals[0]!r}")
            continue
        exp_bytes = int(spec["size_bytes"])
        if actual_bytes == exp_bytes:
            matched_parts.append(part_name)
        else:
            mismatched_parts.append({
                "partition": part_name,
                "expected_bytes": exp_bytes,
                "actual_bytes": actual_bytes,
            })
            errors.append(
                f"partition {part_name} size {actual_bytes} != template {exp_bytes}"
            )

    if not matched_parts and not mismatched_parts:
        warnings.append("no partition-size:* entries found in getvar output")

    # 5. Userdata geometry calculation (4096-byte sectors)
    sector_size = int(tpl["sector_size_bytes"])
    userdata_info: Dict[str, Any] = {"status": "missing"}
    ud_vals = raw_map.get("partition-size:userdata", [])
    if len(ud_vals) == 1:
        try:
            ud_bytes = parse_int(ud_vals[0])
            if ud_bytes <= 0 or ud_bytes % sector_size != 0:
                errors.append(f"partition-size:userdata={ud_bytes} not aligned to {sector_size}B")
            else:
                sectors = ud_bytes // sector_size
                userdata_info = {
                    "status": "size_verified",
                    "size_bytes": ud_bytes,
                    "sector_size": sector_size,
                    "sector_count": sectors,
                }
                if userdata_first_lba is not None:
                    last_lba = userdata_first_lba + sectors - 1
                    userdata_info["status"] = "lba_derived"
                    userdata_info["first_lba"] = hex(userdata_first_lba)
                    userdata_info["last_lba"] = hex(last_lba)
        except ValueError:
            errors.append(f"invalid partition-size:userdata: {ud_vals[0]!r}")

    return {
        "schema": "yudi-post-unlock-gate/1",
        "status": "PASS" if not errors else "FAIL",
        "product": prod_vals[0] if len(prod_vals) == 1 else "missing",
        "unlocked": unlocked_vals[0] if len(unlocked_vals) == 1 else "missing",
        "anti_version": anti_int,
        "current_slot": raw_map.get("current-slot", ["missing"])[-1],
        "matched_partitions": matched_parts,
        "mismatched_partitions": mismatched_parts,
        "userdata_geometry": userdata_info,
        "never_touch_partitions": tpl["never_touch_partitions"],
        "redacted_getvar": _redact_getvar(raw_map),
        "ignored_lines": ignored_lines,
        "errors": errors,
        "warnings": warnings,
    }


def check_rollback_script_safety(
    script_text: str,
    script_name: str,
    template: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Verify a stock rollback script neither relocks BL nor touches protected partitions."""
    tpl = template if template is not None else load_ufs_template()
    errors: List[str] = []
    lower_name = Path(script_name).name.lower()
    if lower_name in [s.lower() for s in tpl["forbidden_rollback_scripts"]]:
        errors.append(f"forbidden relock script name: {script_name}")
    if re.search(r"\boem\s+lock\b", script_text, flags=re.IGNORECASE):
        errors.append("script contains 'oem lock' command (relock forbidden)")

    for part in tpl["never_touch_partitions"]:
        if re.search(rf"\b(?:flash|erase)\s+{re.escape(part)}(?:_[ab])?\b", script_text, flags=re.IGNORECASE):
            errors.append(f"script modifies protected partition {part}")

    # Check whether the script contains the unsafe anti-empty->0 fallback
    has_empty_anti_fallback = bool(re.search(r"CURRENT_ANTI_VER.*0|ver=0", script_text))
    return {
        "schema": "yudi-rollback-safety/1",
        "script_name": script_name,
        "safe_to_use": not errors,
        "requires_manual_anti_gate": has_empty_anti_fallback,
        "errors": errors,
    }
