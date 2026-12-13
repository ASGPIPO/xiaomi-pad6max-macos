"""Strict fail-closed parser and FNV-1a/32 verifier for yudi-probe-v2/v2.1 logs.

Implements exact parity with yudi-probe-v21.c line emission and checksum
semantics, plus unified EFI/FDT memory-ledger verification.
Never touches hardware and never fills missing fields with guesses.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from .memory_e6 import U64_LIMIT, intersect

MISSING = "missing"
PAGE_SIZE = 4096
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07")
PAGE_MARKER = "-- page: press any key (auto in 10s) --"

EFI_TYPES = {
    0: "EfiReservedMemoryType",
    1: "EfiLoaderCode",
    2: "EfiLoaderData",
    3: "EfiBootServicesCode",
    4: "EfiBootServicesData",
    5: "EfiRuntimeServicesCode",
    6: "EfiRuntimeServicesData",
    7: "EfiConventionalMemory",
    8: "EfiUnusableMemory",
    9: "EfiACPIReclaimMemory",
    10: "EfiACPIMemoryNVS",
    11: "EfiMemoryMappedIO",
    12: "EfiMemoryMappedIOPortSpace",
    13: "EfiPalCode",
    14: "EfiPersistentMemory",
    15: "EfiUnacceptedMemoryType",
}

LINE_PATTERNS = {
    "start": re.compile(r"^\[probe-v2/start\] (.+)$"),
    "firmware": re.compile(r"^firmware_rev=0x([0-9a-f]+) config_tables=(\d+)$"),
    "mrs_try": re.compile(r"^MRS try (CurrentEL|MPIDR_EL1|MIDR_EL1|CNTFRQ_EL0|CNTVCT_EL0)$"),
    "currentel": re.compile(r"^CPU CurrentEL=0x([0-9a-f]+) EL=(\d+)$"),
    "mpidr": re.compile(r"^CPU MPIDR_EL1=0x([0-9a-f]+) aff0=(\d+) aff1=(\d+) aff2=(\d+) aff3=(\d+) MT=(\d+) U=(\d+)$"),
    "midr": re.compile(r"^CPU MIDR_EL1=0x([0-9a-f]+) impl=0x([0-9a-f]+) part=0x([0-9a-f]+) variant=(\d+) rev=(\d+)$"),
    "cntfrq": re.compile(r"^CPU CNTFRQ_EL0=(\d+)$"),
    "cntvct": re.compile(r"^CPU CNTVCT t0=(\d+) t1=(\d+) delta_100ms=(\d+)$"),
    "mrs_skip": re.compile(r"^CPU MRS skipped: not aarch64 build$"),
    "mp": re.compile(r"^MP GetNumberOfProcessors status=0x([0-9a-f]+) total=(\d+) enabled=(\d+)$"),
    "mp_absent": re.compile(r"^MP protocol absent$"),
    "gop": re.compile(r"^GOP (\d+)x(\d+) stride_px=(\d+) format=(\d+)( BltOnly)?$"),
    "gop_fb": re.compile(r"^GOP fb_base=0x([0-9a-f]+) fb_bytes=(\d+)$"),
    "gop_absent": re.compile(r"^GOP absent$"),
    "table": re.compile(r"^TABLE FDT (present|absent) ACPI2 (present|absent)$"),
    "fdt_absent": re.compile(r"^FDT absent$"),
    "fdt_magic": re.compile(r"^FDT bad-magic 0x([0-9a-f]+)$"),
    "fdt_head": re.compile(r"^FDT total=(\d+) ver=(\d+) struct_off=(\d+) struct_sz=(\d+) strings_off=(\d+) strings_sz=(\d+)$"),
    "fdt_bounds": re.compile(r"^FDT bounds FAIL, not walked$"),
    "fdt_model": re.compile(r"^FDT model (.*)$"),
    "fdt_compat": re.compile(r"^FDT compatible\[0\] (.*)$"),
    "fdt_ac": re.compile(r"^FDT #address-cells=(\d+)$"),
    "fdt_sc": re.compile(r"^FDT #size-cells=(\d+)$"),
    "fdt_bootargs": re.compile(r"^FDT chosen/bootargs present len=(\d+) \(content withheld\)$"),
    "fdt_psci_c": re.compile(r"^FDT psci/compatible\[0\] (.*)$"),
    "fdt_psci_m": re.compile(r"^FDT psci/method (.*)$"),
    "fdt_reglen": re.compile(r"^FDT (memory(?:@\S+)?) reg_len=(\d+)$"),
    "fdt_memreg": re.compile(r"^FDT mem-reg base=0x([0-9a-f]+) size=0x([0-9a-f]+)$"),
    "fdt_memreg_unparsed": re.compile(r"^FDT mem-reg unparsed \(cells (\d+)/(\d+)\)$"),
    "fdt_walk": re.compile(r"^FDT walk nodes=(\d+) cpu_nodes=(\d+) cpu_enable_method=(\d+) memory_nodes=(\d+) psci_nodes=(\d+) (ok|TRUNCATED/BAD)$"),
    "fdt_base": re.compile(r"^FDT base=0x([0-9a-f]+)$"),
    "fdt_base_host": re.compile(r"^FDT base unavailable-host$"),
    "fdt_bootcpu": re.compile(r"^FDT boot_cpuid_phys=0x([0-9a-f]+)$"),
    "fdt_memrsv": re.compile(r"^FDT memrsv base=0x([0-9a-f]+) size=0x([0-9a-f]+)$"),
    "fdt_memrsv_trunc": re.compile(r"^FDT memrsv truncated cap=(\d+)$"),
    "fdt_rsv_node": re.compile(r"^FDT rsv-node (\d+) (\S+)$"),
    "fdt_rsv_reg": re.compile(r"^FDT rsv (\d+) (reg|alloc) base=0x([0-9a-f]+) size=0x([0-9a-f]+)$"),
    "fdt_rsv_flag": re.compile(r"^FDT rsv (\d+) flag (no-map|reusable)$"),
    "fdt_rsv_val": re.compile(r"^FDT rsv (\d+) (size|alignment)=0x([0-9a-f]+)$"),
    "fdt_rsv_str": re.compile(r"^FDT rsv (\d+) (label|status|compatible0) (\S+)$"),
    "fdt_initrd": re.compile(r"^FDT chosen initrd-(start|end)=0x([0-9a-f]+)$"),
    "fdt_cpu_reg": re.compile(r"^FDT cpu-reg (\S+) len=(\d+) v0=0x([0-9a-f]+) v1=0x([0-9a-f]+)$"),
    "fdt_mem_attr": re.compile(r"^FDT mem-attr (ddr_manufacturer_id|ddr_device_type|ddr_size)=0x([0-9a-f]+)$"),
    "fdt_memreg_trunc": re.compile(r"^FDT mem-reg truncated total_entries=(\d+)$"),
    "fdt_ext": re.compile(r"^FDT ext rsv_nodes=(\d+) rsv_regs=(\d+) memrsv=(\d+) cpu_regs=(\d+) initrd=(both|partial|absent)$"),
    "image": re.compile(r"^IMAGE base=0x([0-9a-f]+) size=(\d+) code_type=(\d+) data_type=(\d+)$"),
    "image_absent": re.compile(r"^IMAGE absent$"),
    "blockio": re.compile(r"^BLOCKIO handles status=0x([0-9a-f]+) count=(\d+) \(geometry only, no content read\)$"),
    "b_nomedia": re.compile(r"^B (\d+) no-media$"),
    "b_id": re.compile(r"^B (\d+) id=(\d+) rev=0x([0-9a-f]+) present=(\d+) removable=(\d+) logical=(\d+) readonly=(\d+)$"),
    "b_geo": re.compile(r"^B (\d+) block=(\d+) last=(\d+) bytes=(\d+) ioalign=(\d+)$"),
    "map_start": re.compile(r"^\[map/start\] status=0x([0-9a-f]+) bytes=(\d+) desc_sz=(\d+) desc_ver=(\d+)$"),
    "map_m": re.compile(r"^M type=(\d+) start=0x([0-9a-f]+) pages=(\d+) attr=0x([0-9a-f]+)$"),
    "map_end": re.compile(r"^\[map/end\] entries=(\d+) conventional_pages=(\d+) largest_conventional_pages=(\d+)$"),
    "map_unavail": re.compile(r"^\[map/end\] unavailable$"),
    "host_no_dtb": re.compile(r"^host: cannot open dtb$"),
    "check": re.compile(r"^\[probe-v2/check\] lines_before=(\d+) fnv1a32=0x([0-9a-f]+)$"),
    "end": re.compile(r"^\[probe-v2/end\]$"),
}


def fnv1a32(lines: List[str]) -> int:
    """Compute FNV-1a/32 hash over lines joined with LF, matching yudi-probe-v2.c."""
    h = 2166136261
    for line in lines:
        for b in (line + "\n").encode("utf-8"):
            h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return h


def _hx(s: str) -> int:
    return int(s, 16)


class ProbeParser:
    """Strict line-by-line parser for yudi-probe-v2 / v2.1 transcripts."""

    def __init__(self, text: str, meta: Optional[Dict[str, Any]] = None) -> None:
        self.errors: List[str] = []
        self.meta: Dict[str, Any] = meta or {}
        raw = [ANSI_RE.sub("", line).rstrip("\r") for line in text.split("\n")]
        starts = [i for i, line in enumerate(raw) if line.startswith("[probe-v2/start]")]
        if not starts:
            self.errors.append("no [probe-v2/start] line found")
            self.section: List[str] = []
            self.outside = len(raw)
            self.has_end = False
            return
        if len(starts) > 1:
            self.errors.append(
                f"{len(starts)} [probe-v2/start] lines; parsing the first only is refused as ambiguous"
            )
        s = starts[0]
        ends = [i for i in range(s, len(raw)) if raw[i] == "[probe-v2/end]"]
        e = ends[0] if ends else len(raw) - 1
        while e > s and raw[e] == "" and not ends:
            e -= 1
        self.section = raw[s:e + 1]
        self.outside = len(raw) - len(self.section)
        self.has_end = bool(ends)

    def _err(self, msg: str) -> None:
        self.errors.append(msg)

    def parse(self) -> Dict[str, Any]:
        """Parse and validate the probe transcript, returning structured evidence."""
        d: Dict[str, Any] = {
            "schema": "yudi-probe-v2-parsed/1",
            "mode": MISSING,
            "firmware": MISSING,
            "cpu": {},
            "mp_services": MISSING,
            "gop": MISSING,
            "tables": MISSING,
            "fdt_summaries": [],
            "blockio": MISSING,
            "memory_map": MISSING,
            "check": MISSING,
            "image": MISSING,
        }
        seen = set()
        fdt: Optional[Dict[str, Any]] = None
        blocks: Dict[int, Dict[str, Any]] = {}
        map_entries: List[Dict[str, Any]] = []
        page_lines = 0
        check_idx: Optional[int] = None
        counted: List[str] = []

        def once(key: str, ln: int) -> None:
            if key in seen:
                self._err(f"line {ln}: duplicate {key} line")
            seen.add(key)

        for ln, line in enumerate(self.section, 1):
            if line == PAGE_MARKER:
                page_lines += 1
                continue
            if check_idx is None and not line.startswith("[probe-v2/check]"):
                counted.append(line)

            hit_key: Optional[str] = None
            hit_match = None
            for k, pat in LINE_PATTERNS.items():
                m = pat.match(line)
                if m:
                    hit_key = k
                    hit_match = m
                    break
            if hit_key is None or hit_match is None:
                self._err(f"line {ln}: malformed/unknown line inside probe section: {line!r}")
                continue

            g = hit_match.groups()
            if hit_key == "start":
                once(hit_key, ln)
                d["start_banner"] = g[0]
                d["mode"] = "host-test" if g[0].startswith("HOST-TEST") else "uefi"
                d["probe_version"] = "2.1" if "v2.1" in g[0] else "2"
            elif hit_key == "firmware":
                once(hit_key, ln)
                d["firmware"] = {"firmware_rev": _hx(g[0]), "config_tables": int(g[1])}
            elif hit_key == "mrs_try":
                d["cpu"].setdefault("mrs_try", []).append(g[0])
            elif hit_key == "currentel":
                once(hit_key, ln)
                val = _hx(g[0])
                d["cpu"]["CurrentEL"] = val
                d["cpu"]["EL"] = int(g[1])
                if ((val >> 2) & 3) != int(g[1]):
                    self._err(f"line {ln}: EL={g[1]} != (CurrentEL>>2)&3={(val >> 2) & 3}")
            elif hit_key == "mpidr":
                once(hit_key, ln)
                val = _hx(g[0])
                want = [
                    val & 0xFF,
                    (val >> 8) & 0xFF,
                    (val >> 16) & 0xFF,
                    (val >> 32) & 0xFF,
                    (val >> 24) & 1,
                    (val >> 30) & 1,
                ]
                got = [int(x) for x in g[1:]]
                d["cpu"].update(
                    MPIDR_EL1=val, aff0=got[0], aff1=got[1], aff2=got[2],
                    aff3=got[3], MT=got[4], U=got[5]
                )
                if want != got:
                    self._err(f"line {ln}: MPIDR bitfields {got} != recomputed {want}")
            elif hit_key == "midr":
                once(hit_key, ln)
                val = _hx(g[0])
                want = [(val >> 24) & 0xFF, (val >> 4) & 0xFFF, (val >> 20) & 0xF, val & 0xF]
                got = [_hx(g[1]), _hx(g[2]), int(g[3]), int(g[4])]
                d["cpu"].update(MIDR_EL1=val, impl=got[0], part=got[1], variant=got[2], rev=got[3])
                if want != got:
                    self._err(f"line {ln}: MIDR bitfields {got} != recomputed {want}")
            elif hit_key == "cntfrq":
                once(hit_key, ln)
                d["cpu"]["CNTFRQ_EL0"] = int(g[0])
            elif hit_key == "cntvct":
                once(hit_key, ln)
                t0, t1, dl = int(g[0]), int(g[1]), int(g[2])
                d["cpu"]["CNTVCT"] = {"t0": t0, "t1": t1, "delta_100ms": dl}
                if (t1 - t0) % (1 << 64) != dl:
                    self._err(f"line {ln}: CNTVCT delta_100ms={dl} != t1-t0={t1 - t0}")
            elif hit_key == "mrs_skip":
                once(hit_key, ln)
                d["cpu"]["mrs_skipped"] = True
            elif hit_key == "mp":
                once("mp", ln)
                d["mp_services"] = {
                    "present": True, "status": _hx(g[0]),
                    "total": int(g[1]), "enabled": int(g[2])
                }
            elif hit_key == "mp_absent":
                once("mp", ln)
                d["mp_services"] = {"present": False}
            elif hit_key == "gop":
                once(hit_key, ln)
                d["gop"] = {
                    "present": True, "width": int(g[0]), "height": int(g[1]),
                    "stride_px": int(g[2]), "format": int(g[3]), "blt_only": bool(g[4])
                }
                if bool(g[4]) != (int(g[3]) == 3):
                    self._err(f"line {ln}: BltOnly marker inconsistent with format={g[3]}")
            elif hit_key == "gop_fb":
                once(hit_key, ln)
                if not isinstance(d["gop"], dict) or not d["gop"].get("present"):
                    self._err(f"line {ln}: GOP fb line without preceding GOP mode line")
                    d["gop"] = {"present": True}
                d["gop"].update(fb_base=_hx(g[0]), fb_bytes=int(g[1]))
            elif hit_key == "gop_absent":
                once("gop", ln)
                d["gop"] = {"present": False}
            elif hit_key == "table":
                once(hit_key, ln)
                d["tables"] = {"FDT": g[0], "ACPI2": g[1]}
            elif hit_key in ("fdt_absent", "fdt_magic", "fdt_head"):
                fdt = {"memory_regs": []}
                d["fdt_summaries"].append(fdt)
                if hit_key == "fdt_absent":
                    fdt["present"] = False
                elif hit_key == "fdt_magic":
                    fdt.update(present=True, bad_magic=_hx(g[0]))
                else:
                    fdt["present"] = True
                    fdt.update(zip(
                        ("total", "ver", "struct_off", "struct_sz", "strings_off", "strings_sz"),
                        map(int, g)
                    ))
            elif hit_key.startswith("fdt_"):
                if fdt is None:
                    self._err(f"line {ln}: {hit_key} line before any FDT summary start")
                    continue
                self._handle_fdt_line(hit_key, g, ln, fdt)
            elif hit_key == "image":
                once("image", ln)
                d["image"] = {
                    "base": _hx(g[0]), "size": int(g[1]),
                    "code_type": int(g[2]), "data_type": int(g[3]),
                    "note": "this probe image only, not ABL/kernel range"
                }
            elif hit_key == "image_absent":
                once("image", ln)
                d["image"] = {"present": False}
            elif hit_key == "blockio":
                once(hit_key, ln)
                d["blockio"] = {
                    "status": _hx(g[0]), "count": int(g[1]),
                    "geometry_only": True, "handles": []
                }
            elif hit_key in ("b_nomedia", "b_id", "b_geo"):
                idx = int(g[0])
                blk = blocks.setdefault(idx, {"index": idx})
                if hit_key == "b_nomedia":
                    blk["no_media"] = True
                elif hit_key == "b_id":
                    if "id" in blk:
                        self._err(f"line {ln}: duplicate BlockIO id line for handle {idx}")
                    blk.update(
                        id=int(g[1]), rev=_hx(g[2]), present=int(g[3]),
                        removable=int(g[4]), logical=int(g[5]), readonly=int(g[6])
                    )
                else:
                    if "block" in blk:
                        self._err(f"line {ln}: duplicate BlockIO geometry line for handle {idx}")
                    blk.update(
                        block=int(g[1]), last=int(g[2]),
                        bytes=int(g[3]), ioalign=int(g[4])
                    )
            elif hit_key == "map_start":
                once(hit_key, ln)
                d["memory_map"] = {
                    "status": _hx(g[0]), "bytes": int(g[1]),
                    "desc_sz": int(g[2]), "desc_ver": int(g[3]),
                    "entries_list": map_entries
                }
            elif hit_key == "map_m":
                if d["memory_map"] == MISSING:
                    self._err(f"line {ln}: M line before [map/start]")
                map_entries.append({
                    "type": int(g[0]), "start": _hx(g[1]),
                    "pages": int(g[2]), "attr": _hx(g[3])
                })
            elif hit_key == "map_end":
                once("map_end", ln)
                if d["memory_map"] == MISSING:
                    self._err(f"line {ln}: [map/end] without [map/start]")
                    d["memory_map"] = {"entries_list": map_entries}
                d["memory_map"].update(
                    entries=int(g[0]), conventional_pages=int(g[1]),
                    largest_conventional_pages=int(g[2])
                )
            elif hit_key == "map_unavail":
                once("map_end", ln)
                if isinstance(d["memory_map"], dict):
                    d["memory_map"]["unavailable"] = True
                else:
                    self._err(f"line {ln}: [map/end] unavailable without [map/start]")
            elif hit_key == "host_no_dtb":
                self._err(f"line {ln}: probe host test could not open dtb")
            elif hit_key == "check":
                once(hit_key, ln)
                check_idx = ln
                d["check"] = {"lines_before": int(g[0]), "fnv1a32": _hx(g[1])}
            elif hit_key == "end":
                once(hit_key, ln)

        d["page_lines"] = page_lines
        d["section_lines"] = len(self.section)
        d["lines_outside_section"] = self.outside
        if isinstance(d["blockio"], dict):
            d["blockio"]["handles"] = [blocks[i] for i in sorted(blocks)]
        elif blocks:
            self._err("BlockIO handle lines present without BLOCKIO header")

        self._validate(d, counted, check_idx, seen)
        d["fdt"] = d["fdt_summaries"][0] if d["fdt_summaries"] else MISSING
        d["evidence"] = self._evidence(d)
        d["e6_runtime_contract_v1"] = self._e6(d)
        d["memory_ledger"] = evaluate_memory_ledger(d)
        d["errors"] = self.errors
        d["valid"] = not self.errors
        return d

    def _handle_fdt_line(self, k: str, g: Tuple[str, ...], ln: int, fdt: Dict[str, Any]) -> None:
        if k == "fdt_bounds":
            fdt["bounds"] = "FAIL, not walked"
        elif k == "fdt_model":
            fdt["model"] = g[0]
        elif k == "fdt_compat":
            fdt["compatible0"] = g[0]
        elif k == "fdt_ac":
            fdt["address_cells"] = int(g[0])
        elif k == "fdt_sc":
            fdt["size_cells"] = int(g[0])
        elif k == "fdt_bootargs":
            fdt["chosen_bootargs_len"] = int(g[0])
        elif k == "fdt_psci_c":
            fdt["psci_compatible0"] = g[0]
        elif k == "fdt_psci_m":
            fdt["psci_method"] = g[0]
        elif k == "fdt_reglen":
            fdt.setdefault("memory_nodes_reg", []).append({"node": g[0], "reg_len": int(g[1])})
        elif k == "fdt_memreg":
            fdt["memory_regs"].append({"base": _hx(g[0]), "size": _hx(g[1])})
        elif k == "fdt_memreg_unparsed":
            fdt["mem_reg_unparsed_cells"] = [int(g[0]), int(g[1])]
        elif k == "fdt_base":
            fdt["base"] = _hx(g[0])
        elif k == "fdt_base_host":
            fdt["base"] = MISSING
        elif k == "fdt_bootcpu":
            fdt["boot_cpuid_phys"] = _hx(g[0])
        elif k == "fdt_memrsv":
            fdt.setdefault("memreserve", []).append({"base": _hx(g[0]), "size": _hx(g[1])})
        elif k == "fdt_memrsv_trunc":
            fdt["memreserve_truncated_cap"] = int(g[0])
            self._err(f"line {ln}: memreserve truncated at cap {g[0]}; list incomplete")
        elif k == "fdt_rsv_node":
            nodes = fdt.setdefault("reserved_nodes", [])
            if int(g[0]) != len(nodes):
                self._err(f"line {ln}: rsv-node index {g[0]} != expected {len(nodes)}")
            nodes.append({"index": int(g[0]), "name": g[1], "reg": [], "alloc": [], "flags": []})
        elif k in ("fdt_rsv_reg", "fdt_rsv_flag", "fdt_rsv_val", "fdt_rsv_str"):
            nodes = fdt.get("reserved_nodes", [])
            idx = int(g[0])
            if idx >= len(nodes):
                self._err(f"line {ln}: rsv {idx} line without rsv-node")
                return
            if k == "fdt_rsv_reg":
                nodes[idx][g[1]].append({"base": _hx(g[2]), "size": _hx(g[3])})
            elif k == "fdt_rsv_flag":
                nodes[idx]["flags"].append(g[1])
            elif k == "fdt_rsv_val":
                nodes[idx][g[1]] = _hx(g[2])
            else:
                nodes[idx][g[1]] = g[2]
        elif k == "fdt_initrd":
            fdt.setdefault("initrd", {})[g[0]] = _hx(g[1])
        elif k == "fdt_cpu_reg":
            fdt.setdefault("cpu_regs", []).append({
                "node": g[0], "len": int(g[1]), "v0": _hx(g[2]), "v1": _hx(g[3])
            })
        elif k == "fdt_mem_attr":
            fdt.setdefault("memory_attrs", {})[g[0]] = _hx(g[1])
        elif k == "fdt_memreg_trunc":
            fdt["mem_reg_total_entries"] = int(g[0])
            self._err(f"line {ln}: mem-reg truncated (total {g[0]}); F1 incomplete")
        elif k == "fdt_ext":
            fdt["ext"] = dict(
                zip(("rsv_nodes", "rsv_regs", "memrsv", "cpu_regs"), map(int, g[:4])),
                initrd=g[4]
            )
            nodes = fdt.get("reserved_nodes", [])
            got = (
                len(nodes),
                sum(len(x["reg"]) for x in nodes),
                len(fdt.get("memreserve", [])),
                len(fdt.get("cpu_regs", [])),
            )
            if got != tuple(map(int, g[:4])):
                self._err(f"line {ln}: FDT ext counts {tuple(map(int, g[:4]))} != parsed {got}")
            ir = fdt.get("initrd", {})
            want = "both" if len(ir) == 2 else "partial" if ir else "absent"
            if g[4] != want:
                self._err(f"line {ln}: FDT ext initrd={g[4]} != parsed {want}")
            if len(ir) == 2 and ir["end"] < ir["start"]:
                self._err(f"line {ln}: initrd end 0x{ir['end']:x} < start 0x{ir['start']:x}")
        elif k == "fdt_walk":
            fdt["walk"] = dict(
                zip(("nodes", "cpu_nodes", "cpu_enable_method", "memory_nodes", "psci_nodes"), map(int, g[:5])),
                result=g[5]
            )
            if g[5] != "ok":
                self._err(f"line {ln}: FDT walk reported {g[5]}")

    def _validate(self, d: Dict[str, Any], counted: List[str], check_idx: Optional[int], seen: set) -> None:
        if "start" not in seen:
            self._err("missing section: [probe-v2/start]")
        if not self.has_end:
            self._err("truncated: no [probe-v2/end] line")
        if check_idx is None:
            self._err("truncated/missing: no [probe-v2/check] line; line count and FNV unverifiable")
        else:
            c = d["check"]
            c["computed_lines_before"] = len(counted)
            c["computed_fnv1a32"] = fnv1a32(counted)
            if c["lines_before"] != len(counted):
                self._err(f"check: lines_before={c['lines_before']} != counted {len(counted)} content lines")
            if c["fnv1a32"] != c["computed_fnv1a32"]:
                self._err(
                    f"check: fnv1a32=0x{c['fnv1a32']:x} != computed 0x{c['computed_fnv1a32']:x}"
                )
            if self.has_end and check_idx != len(self.section) - 1:
                self._err("check line is not immediately before [probe-v2/end]")

        if d["mode"] == "uefi":
            for key, label in [
                ("firmware", "firmware_rev"), ("mp", "MP/MpServices"),
                ("gop", "GOP"), ("table", "TABLE FDT/ACPI2"),
                ("blockio", "BLOCKIO"), ("map_start", "[map/start]"),
                ("map_end", "[map/end]"),
            ]:
                if key not in seen:
                    self._err(f"missing section: {label}")
            if not d["fdt_summaries"]:
                self._err("missing section: FDT summary/absent")
            if d.get("probe_version") == "2.1" and "image" not in seen:
                self._err("missing section: IMAGE (v2.1)")
            if not d["cpu"].get("mrs_skipped"):
                for reg in ("CurrentEL", "MPIDR_EL1", "MIDR_EL1", "CNTFRQ_EL0", "CNTVCT"):
                    if reg not in d["cpu"]:
                        self._err(f"missing section: CPU {reg}")
            if isinstance(d["gop"], dict) and d["gop"].get("present") and "fb_base" not in d["gop"]:
                self._err("missing section: GOP fb_base/fb_bytes line")
            if isinstance(d["tables"], dict) and d["fdt_summaries"]:
                absent = d["fdt_summaries"][0].get("present") is False
                if (d["tables"]["FDT"] == "absent") != absent:
                    self._err(f"TABLE FDT {d['tables']['FDT']} inconsistent with FDT summary")
        elif d["mode"] == "host-test" and not d["fdt_summaries"]:
            self._err("missing section: FDT summary (host test)")

        blk = d["blockio"]
        if isinstance(blk, dict) and blk["status"] == 0:
            indices = [h["index"] for h in blk["handles"]]
            if indices != list(range(blk["count"])):
                self._err(f"BlockIO: count={blk['count']} but handle indices {indices}")
            for h in blk["handles"]:
                if h.get("no_media"):
                    continue
                if "id" not in h or "block" not in h:
                    self._err(f"BlockIO handle {h['index']}: incomplete (id/geometry line missing)")
                    continue
                want = (h["last"] + 1) * h["block"] if h["present"] else 0
                if h["bytes"] != want:
                    self._err(f"BlockIO handle {h['index']}: bytes={h['bytes']} != (last+1)*block={want}")

        mm = d["memory_map"]
        if isinstance(mm, dict) and "entries" in mm:
            entries = mm["entries_list"]
            conv = [e["pages"] for e in entries if e["type"] == 7]
            if mm["entries"] != len(entries):
                self._err(f"memory map: entries={mm['entries']} != {len(entries)} M lines")
            if mm.get("desc_sz") and mm["bytes"] // mm["desc_sz"] != mm["entries"]:
                self._err(f"memory map: bytes/desc_sz={mm['bytes'] // mm['desc_sz']} != entries={mm['entries']}")
            if mm["conventional_pages"] != sum(conv):
                self._err(f"memory map: conventional_pages={mm['conventional_pages']} != sum(type7)={sum(conv)}")
            if mm["largest_conventional_pages"] != (max(conv) if conv else 0):
                self._err(f"memory map: largest_conventional_pages={mm['largest_conventional_pages']} != recomputed")

    def _evidence(self, d: Dict[str, Any]) -> Dict[str, Any]:
        fdt = d["fdt_summaries"][0] if d["fdt_summaries"] else {}
        regs = fdt.get("memory_regs") or MISSING
        gop, cpu = d["gop"], d["cpu"]
        f8 = {r: cpu.get(r, MISSING) for r in ("CurrentEL", "MPIDR_EL1", "MIDR_EL1", "CNTFRQ_EL0")}
        f9_env = self.meta.get("collection_environment") or MISSING
        f9_sha = self.meta.get("image_sha256") or MISSING
        f9_time = self.meta.get("time") or MISSING
        bound = all(x != MISSING for x in (f9_env, f9_sha, f9_time))
        return {
            "F1_memory_reg": regs,
            "F2_reserved_memory": fdt.get("reserved_nodes") if "ext" in fdt else MISSING,
            "F2_memreserve": fdt.get("memreserve", []) if "ext" in fdt else MISSING,
            "F3_overlay_splash_rdump": (
                [x for x in fdt.get("reserved_nodes", [])
                 if any(s in (x["name"] + x.get("label", "")) for s in ("splash", "rdump", "ramoops"))]
                or "absent-in-fdt"
            ) if "ext" in fdt else MISSING,
            "F4_chosen_initrd": fdt.get("initrd", "absent-in-fdt") if "ext" in fdt else MISSING,
            "F4_bootargs_len_only": fdt.get("chosen_bootargs_len", MISSING),
            "F5_fdt_base": fdt.get("base", MISSING),
            "F5_fdt_totalsize": fdt.get("total", MISSING),
            "F5_entry_x0": MISSING,
            "F6_abl_load_range": MISSING,
            "F7_gop": gop if isinstance(gop, dict) and gop.get("present") else MISSING,
            "F8_mrs": f8,
            "F9_collection_environment": f9_env,
            "F9_image_sha256": f9_sha,
            "F9_time": f9_time,
            "F9_run_bound": bound,
            "binding_verdict": "BOUND" if bound else "PARSED_UNBOUND",
        }

    def _e6(self, d: Dict[str, Any]) -> Dict[str, Any]:
        ev, gop = d["evidence"], d["gop"]
        fb = [gop["fb_base"], gop["fb_bytes"]] if isinstance(gop, dict) and gop.get("fb_bytes") else MISSING
        return {
            "source": self.meta.get("collection_environment") or MISSING,
            "dram": [[r["base"], r["size"]] for r in ev["F1_memory_reg"]] if ev["F1_memory_reg"] != MISSING else MISSING,
            "reserved": (
                [[r["base"], r["size"]] for x in ev["F2_reserved_memory"] for r in x["reg"]]
                if isinstance(ev["F2_reserved_memory"], list) else MISSING
            ),
            "payload": MISSING,
            "framebuffer": fb,
            "fd": MISSING,
            "proposed": MISSING,
        }


def _map_problems(efi_descs: List[Dict[str, Any]]) -> List[str]:
    problems: List[str] = []
    for desc in efi_descs:
        start, end = desc["range"]
        if desc["pages"] <= 0:
            problems.append(f"{desc['id']}: pages<=0")
        if start % PAGE_SIZE:
            problems.append(f"{desc['id']}: start not 4KiB aligned")
        if end > U64_LIMIT:
            problems.append(f"{desc['id']}: end overflows u64")
        if desc["efi_type"] not in EFI_TYPES:
            problems.append(f"{desc['id']}: unknown EFI type {desc['efi_type']}")
    ordered = sorted(efi_descs, key=lambda item: item["range"][0])
    for a, b in zip(ordered, ordered[1:]):
        if intersect(a["range"], b["range"]) is not None:
            problems.append(f"{a['id']} overlaps {b['id']}")
    return problems


def evaluate_memory_ledger(parsed: Dict[str, Any]) -> Dict[str, Any]:
    """Reconcile EFI memory map, FDT ranges, and GOP framebuffer extent.

    screen_usable is always 'unproven' because UEFI probe output alone never
    proves visible FB writes, backlight control, or ExitBootServices persistence.
    """
    mm = parsed.get("memory_map")
    efi_descs: List[Dict[str, Any]] = []
    if isinstance(mm, dict) and mm.get("entries_list") is not None and not mm.get("unavailable"):
        for idx, entry in enumerate(mm["entries_list"]):
            start = entry["start"]
            size = entry["pages"] * PAGE_SIZE
            efi_descs.append({
                "id": f"efi[{idx}]",
                "range": (start, start + size),
                "pages": entry["pages"],
                "efi_type": entry["type"],
                "efi_type_name": EFI_TYPES.get(entry["type"], f"unknown({entry['type']})"),
            })

    map_problems = _map_problems(efi_descs) if efi_descs else ["efi-memory-map absent"]
    gop = parsed.get("gop")
    if not isinstance(gop, dict) or not gop.get("present"):
        return {
            "schema": "yudi-memory-ledger/1",
            "status": "NO-DISPLAY",
            "map_problems": map_problems,
            "screen_usable": "unproven",
        }

    if gop.get("blt_only") or not gop.get("fb_base"):
        return {
            "schema": "yudi-memory-ledger/1",
            "status": "UNRECONCILED-BLT-OR-ZERO-FB",
            "map_problems": map_problems,
            "screen_usable": "unproven",
        }

    fb_base = gop["fb_base"]
    exact_size = gop["stride_px"] * 4 * gop["height"]
    fb_range = (fb_base, fb_base + exact_size)
    matching = [
        d for d in efi_descs
        if d["range"][0] <= fb_range[0] and fb_range[1] <= d["range"][1]
    ]
    reconciled = (
        not map_problems
        and len(matching) == 1
        and matching[0]["efi_type"] in (0, 11)
    )
    return {
        "schema": "yudi-memory-ledger/1",
        "status": "RECONCILED-UNPROVEN" if reconciled else "NOT-RECONCILED",
        "fb_exact_range": [fb_range[0], fb_range[1]],
        "fb_exact_bytes": exact_size,
        "matching_efi_descriptors": [m["id"] for m in matching],
        "map_problems": map_problems,
        "screen_usable": "unproven",
    }


def parse_probe_log(text: str, meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Convenience entrypoint to parse and validate a yudi-probe-v2/v2.1 transcript."""
    return ProbeParser(text, meta).parse()
