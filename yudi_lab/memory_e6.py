"""E6 memory conflict, interval-union arithmetic, and runtime F1-F9 validator.

Supports both:
1. Offline baseline audit against the dual-verified SM8475/yudi 36 fixed no-map
   regions, DTBO entry40 regions, and 16 dynamic pool names.
2. Post-BL-unlock runtime audit (--runtime) over real-device captured F1-F9
   memory/reserved/framebuffer/payload JSON contracts.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import DEFAULT_FORBIDDEN_TABLE

U64_LIMIT = 1 << 64
Range = Tuple[int, int]


def parse_int(value: Any) -> int:
    """Parse an integer or hex string into a Python int."""
    if isinstance(value, bool):
        raise ValueError(f"boolean is not a valid address/size: {value!r}")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return int(value.strip(), 0)
    raise ValueError(f"unsupported integer representation: {value!r}")


def hex_str(value: int) -> str:
    """Format a non-negative integer as uppercase hex with 0x prefix."""
    return f"0x{value:X}"


def make_range(base: int, size: int) -> Range:
    """Build a half-open [base, base + size) range with u64 bounds checks."""
    if base < 0 or size <= 0 or base + size > U64_LIMIT:
        raise ValueError(f"invalid u64 range base={base!r} size={size!r}")
    return (base, base + size)


def intersect(a: Range, b: Range) -> Optional[Range]:
    """Return half-open intersection of a and b, or None if disjoint."""
    start = max(a[0], b[0])
    end = min(a[1], b[1])
    return (start, end) if end > start else None


def union_bytes(ranges: Iterable[Range]) -> int:
    """Compute total unique bytes covered by the union of half-open ranges."""
    sorted_ranges = sorted((s, e) for s, e in ranges if e > s)
    total = 0
    cur_start: Optional[int] = None
    cur_end: Optional[int] = None
    for start, end in sorted_ranges:
        if cur_start is None or cur_end is None:
            cur_start, cur_end = start, end
        elif start <= cur_end:
            cur_end = max(cur_end, end)
        else:
            total += cur_end - cur_start
            cur_start, cur_end = start, end
    if cur_start is not None and cur_end is not None:
        total += cur_end - cur_start
    return total


def format_range(r: Range) -> str:
    """Format a half-open range as [0xSTART,0xEND) size=0xSIZE."""
    return f"[{hex_str(r[0])},{hex_str(r[1])}) size={hex_str(r[1] - r[0])}"


def load_forbidden_table(path: Path = DEFAULT_FORBIDDEN_TABLE) -> Dict[str, Any]:
    """Load the dual-verified SM8475/yudi forbidden and dynamic memory table."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _named_ranges_from_table(table: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    fixed: List[Dict[str, Any]] = []
    extra: List[Dict[str, Any]] = []
    for entry in table.get("fixed_no_map", []):
        base = parse_int(entry["base"])
        size = parse_int(entry["size"])
        fixed.append({
            "name": entry["name"],
            "range": make_range(base, size),
            "no_map": bool(entry.get("no_map", True)),
        })
    for entry in table.get("entry40_extra", []):
        base = parse_int(entry["base"])
        size = parse_int(entry["size"])
        extra.append({
            "name": entry["name"],
            "range": make_range(base, size),
            "no_map": bool(entry.get("no_map", False)),
        })
    return fixed, extra


def evaluate_subject(label: str, subject: Range, targets: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Evaluate one candidate memory range against a list of forbidden targets."""
    hits = []
    for target in targets:
        ov = intersect(subject, target["range"])
        if ov is not None:
            hits.append({
                "name": target["name"],
                "no_map": target["no_map"],
                "overlap": [ov[0], ov[1]],
                "overlap_hex": format_range(ov),
                "bytes": ov[1] - ov[0],
            })
    total_union = union_bytes((h["overlap"][0], h["overlap"][1]) for h in hits)
    subj_size = subject[1] - subject[0]
    return {
        "label": label,
        "range": [subject[0], subject[1]],
        "range_hex": format_range(subject),
        "hit_count": len(hits),
        "union_bytes": total_union,
        "union_hex": hex_str(total_union),
        "overlap_pct": round((total_union / subj_size) * 100.0, 2) if subj_size else 0.0,
        "hits": hits,
    }


def run_e6_static_audit(table: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Run the offline E6 conflict check on inherited SM8475 PCDs vs yudi table."""
    tbl = table if table is not None else load_forbidden_table()
    fixed, extra = _named_ranges_from_table(tbl)
    targets = fixed + extra
    pcds = tbl["inherited_sm8475_pcds_unreviewed"]

    pool_base = parse_int(pcds["PcdUefiMemPoolBase"])
    pool_size = parse_int(pcds["PcdUefiMemPoolSize"])
    sp_base = parse_int(pcds["PcdPrePiStackBase"])
    sp_size = parse_int(pcds["PcdPrePiStackSize"])
    fd_base = parse_int(pcds["BootShimDestBase"])
    fd_size = parse_int(pcds["BootShimDestSize"])
    dt_slot = parse_int(pcds["PcdDeviceTreeStore"])

    pool = make_range(pool_base, pool_size)
    tail_stack = make_range(pool_base + pool_size - sp_size, sp_size)
    hob_free = make_range(pool_base, pool_size - sp_size)
    sp_stack = make_range(sp_base, sp_size)
    fd_dest = make_range(fd_base, fd_size)

    internal_overlaps = []
    for idx, a in enumerate(fixed):
        for b in fixed[idx + 1:]:
            if intersect(a["range"], b["range"]) is not None:
                internal_overlaps.append((a["name"], b["name"]))

    slot_owners = [
        t["name"] for t in targets
        if t["range"][0] <= dt_slot < t["range"][1]
    ]

    subjects = [
        evaluate_subject("POOL whole (inherited)", pool, targets),
        evaluate_subject("HOB list+heap free span (inherited)", hob_free, targets),
        evaluate_subject("DECLARED tail stack (inherited)", tail_stack, targets),
        evaluate_subject("ACTUAL SP stack (inherited asm)", sp_stack, targets),
        evaluate_subject("FD BootShim dest (inherited)", fd_dest, targets),
    ]

    fixed_union = union_bytes(t["range"] for t in fixed)
    ramoops_ranges = [t["range"] for t in extra if "ramoops" in t["name"]]
    fixed_plus_ramoops = union_bytes([t["range"] for t in fixed] + ramoops_ranges)

    return {
        "schema": "yudi-e6-audit/1",
        "mode": "offline-static",
        "hardware_evidence": False,
        "e6_closed_count": 2,
        "e6_total_count": 10,
        "fixed_count": len(fixed),
        "fixed_no_map_count": sum(1 for t in fixed if t["no_map"]),
        "fixed_internal_overlaps": internal_overlaps,
        "fixed_union_hex": hex_str(fixed_union),
        "fixed_plus_ramoops_hex": hex_str(fixed_plus_ramoops),
        "dynamic_no_reg_count": len(tbl.get("dynamic_no_static_reg", [])),
        "dt_store_slot_hex": hex_str(dt_slot),
        "dt_store_slot_owners": slot_owners,
        "subjects": subjects,
    }


def _parse_range_list(items: Any, field_name: str) -> List[Range]:
    if not isinstance(items, list) or not items:
        raise ValueError(f"{field_name} must be a non-empty list of [base, size] ranges")
    out: List[Range] = []
    for item in items:
        if isinstance(item, dict):
            base = parse_int(item["base"])
            size = parse_int(item["size"])
        elif isinstance(item, (list, tuple)) and len(item) == 2:
            base = parse_int(item[0])
            size = parse_int(item[1])
        else:
            raise ValueError(f"invalid range item in {field_name}: {item!r}")
        out.append(make_range(base, size))
    return out


def _contained_in_any(r: Range, containers: List[Range]) -> bool:
    return any(c[0] <= r[0] and r[1] <= c[1] for c in containers)


def run_e6_runtime_audit(
    runtime_data: Dict[str, Any],
    table: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Validate post-unlock real-device F1-F9 runtime memory contract against E6 gates.

    Fail-closed: missing or 'missing' fields cause status='FAIL' with explicit
    missing_fields rather than silently passing.
    """
    tbl = table if table is not None else load_forbidden_table()
    fixed, extra = _named_ranges_from_table(tbl)
    static_targets = fixed + extra

    required = ("source", "dram", "reserved", "payload", "framebuffer", "fd", "proposed")
    missing_fields: List[str] = []
    for key in required:
        val = runtime_data.get(key)
        if val is None or val == "missing" or val == "":
            missing_fields.append(key)

    if missing_fields:
        return {
            "schema": "yudi-e6-audit/1",
            "mode": "runtime-f1-f9",
            "status": "FAIL",
            "hardware_evidence": False,
            "missing_fields": missing_fields,
            "errors": [f"missing required runtime field: {k}" for k in missing_fields],
        }

    errors: List[str] = []
    warnings: List[str] = []

    source_str = str(runtime_data["source"])
    lower_src = source_str.lower()
    if any(tok in lower_src for tok in ("qemu", "synthetic", "host", "mock", "aavmf")):
        warnings.append(f"non-device source {source_str!r}: does not qualify as hardware evidence")
        hardware_evidence = False
    else:
        hardware_evidence = True

    try:
        dram_ranges = _parse_range_list(runtime_data["dram"], "dram")
    except ValueError as exc:
        return {
            "schema": "yudi-e6-audit/1",
            "mode": "runtime-f1-f9",
            "status": "FAIL",
            "hardware_evidence": False,
            "missing_fields": [],
            "errors": [str(exc)],
        }

    try:
        rt_reserved = _parse_range_list(runtime_data["reserved"], "reserved")
    except ValueError as exc:
        errors.append(str(exc))
        rt_reserved = []

    rt_targets = [{"name": f"runtime-reserved[{i}]", "range": r, "no_map": True} for i, r in enumerate(rt_reserved)]
    all_forbidden = static_targets + rt_targets

    # Parse framebuffer [base, size]
    fb_val = runtime_data["framebuffer"]
    try:
        fb_range = _parse_range_list([fb_val], "framebuffer")[0]
    except ValueError as exc:
        errors.append(str(exc))
        fb_range = None

    # Parse fd [base, size]
    fd_val = runtime_data["fd"]
    try:
        fd_range = _parse_range_list([fd_val], "fd")[0]
    except ValueError as exc:
        errors.append(str(exc))
        fd_range = None

    # Parse payload (list of [base, size] or dict of named ranges)
    payload_val = runtime_data["payload"]
    payload_items: List[Tuple[str, Range]] = []
    if isinstance(payload_val, dict):
        for name, rng in payload_val.items():
            try:
                payload_items.append((f"payload:{name}", _parse_range_list([rng], f"payload.{name}")[0]))
            except ValueError as exc:
                errors.append(str(exc))
    else:
        try:
            for idx, r in enumerate(_parse_range_list(payload_val, "payload")):
                payload_items.append((f"payload[{idx}]", r))
        except ValueError as exc:
            errors.append(str(exc))

    # Parse proposed allocations (pool, stack, hob, etc.)
    proposed_val = runtime_data["proposed"]
    proposed_items: List[Tuple[str, Range]] = []
    if isinstance(proposed_val, dict):
        for name, rng in proposed_val.items():
            try:
                proposed_items.append((f"proposed:{name}", _parse_range_list([rng], f"proposed.{name}")[0]))
            except ValueError as exc:
                errors.append(str(exc))
    else:
        try:
            for idx, r in enumerate(_parse_range_list(proposed_val, "proposed")):
                proposed_items.append((f"proposed[{idx}]", r))
        except ValueError as exc:
            errors.append(str(exc))

    subjects_to_check: List[Tuple[str, Range]] = []
    if fd_range is not None:
        subjects_to_check.append(("fd", fd_range))
    subjects_to_check.extend(payload_items)
    subjects_to_check.extend(proposed_items)

    conflicts = []
    evaluations = []
    for label, rng in subjects_to_check:
        if not _contained_in_any(rng, dram_ranges):
            errors.append(f"{label} {format_range(rng)} lies outside runtime DRAM ranges")
        ev = evaluate_subject(label, rng, all_forbidden)
        evaluations.append(ev)
        if ev["hit_count"] > 0:
            errors.append(f"{label} {format_range(rng)} overlaps {ev['hit_count']} forbidden/reserved region(s) ({ev['union_hex']})")
            conflicts.append(ev)

    # Check pairwise disjointness among payload, fd, proposed, and framebuffer
    pairwise_items = list(subjects_to_check)
    if fb_range is not None:
        pairwise_items.append(("framebuffer", fb_range))
    for i, (la, ra) in enumerate(pairwise_items):
        for lb, rb in pairwise_items[i + 1:]:
            ov = intersect(ra, rb)
            if ov is not None:
                errors.append(f"{la} overlaps {lb} at {format_range(ov)}")

    status = "PASS" if not errors else "FAIL"
    return {
        "schema": "yudi-e6-audit/1",
        "mode": "runtime-f1-f9",
        "status": status,
        "source": source_str,
        "hardware_evidence": hardware_evidence and status == "PASS",
        "dram_ranges": [[r[0], r[1]] for r in dram_ranges],
        "runtime_reserved_count": len(rt_reserved),
        "evaluations": evaluations,
        "conflicts": conflicts,
        "warnings": warnings,
        "errors": errors,
    }
