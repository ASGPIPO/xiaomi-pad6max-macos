#!/usr/bin/env python3
"""Unified CLI for yudi-port-lab offline checks and post-BL-unlock data ingestion."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import List, Optional

from yudi_lab.macos_preflight import audit_macos_board
from yudi_lab.memory_e6 import run_e6_runtime_audit, run_e6_static_audit
from yudi_lab.pipeline import run_readiness_audit
from yudi_lab.post_unlock_gate import check_post_unlock_getvar, check_rollback_script_safety
from yudi_lab.probe_parser import parse_probe_log
from yudi_lab.root_policies_audit import verify_vroot_bundle


def _dump(obj: object, out_path: Optional[str]) -> None:
    text = json.dumps(obj, indent=2, ensure_ascii=False) + "\n"
    if out_path:
        Path(out_path).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_e6 = sub.add_parser("e6", help="Run E6 memory conflict check (static or --runtime JSON)")
    p_e6.add_argument("--runtime", help="Path to runtime F1-F9 JSON contract")
    p_e6.add_argument("--out", help="Write JSON output to file")

    p_probe = sub.add_parser("parse-probe", help="Parse and FNV-1a verify yudi-probe-v2/v2.1 log")
    p_probe.add_argument("log", help="Path to probe output text/log file")
    p_probe.add_argument("--collection-environment", help="F9 collection environment")
    p_probe.add_argument("--image-sha256", help="F9 boot image SHA-256")
    p_probe.add_argument("--time", help="F9 capture timestamp (ISO-8601)")
    p_probe.add_argument("--out", help="Write JSON output to file")

    p_unlock = sub.add_parser("post-unlock", help="Verify fastboot getvar all + anti + partition sizes")
    p_unlock.add_argument("getvar_file", help="Path to saved `fastboot getvar all` output")
    p_unlock.add_argument("--userdata-first-lba", help="Optional LUN0 userdata first_lba (hex or int)")
    p_unlock.add_argument("--rollback-script", help="Optional rollback script to safety-check")
    p_unlock.add_argument("--out", help="Write JSON output to file")

    p_pre = sub.add_parser("preflight", help="Audit macOS 27.3 (26C5035r) board.toml + defconfig")
    p_pre.add_argument("board_toml", help="Path to board TOML file")
    p_pre.add_argument("defconfig", help="Path to defconfig file")
    p_pre.add_argument("--out", help="Write JSON output to file")

    p_vr = sub.add_parser("root-policies", help="Validate VROOTB01 owner-signed root-policies bundle")
    p_vr.add_argument("bundle", help="Path to root-policies.bin")
    p_vr.add_argument("--windows-json", help="Optional JSON list of {name, volume_uuid, image_sha256}")
    p_vr.add_argument("--allow-non-header-only", action="store_true")
    p_vr.add_argument("--out", help="Write JSON output to file")

    p_audit = sub.add_parser("audit", help="Run full project readiness audit")
    p_audit.add_argument("--board-toml")
    p_audit.add_argument("--defconfig")
    p_audit.add_argument("--getvar")
    p_audit.add_argument("--probe-log")
    p_audit.add_argument("--collection-environment")
    p_audit.add_argument("--image-sha256")
    p_audit.add_argument("--time")
    p_audit.add_argument("--e6-runtime")
    p_audit.add_argument("--vroot-bundle")
    p_audit.add_argument("--userdata-first-lba")
    p_audit.add_argument("--out")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    if args.cmd == "e6":
        if args.runtime:
            res = run_e6_runtime_audit(json.loads(Path(args.runtime).read_text(encoding="utf-8")))
            _dump(res, args.out)
            return 0 if res["status"] == "PASS" else 1
        res = run_e6_static_audit()
        _dump(res, args.out)
        return 0

    if args.cmd == "parse-probe":
        meta = {
            "collection_environment": args.collection_environment,
            "image_sha256": args.image_sha256,
            "time": args.time,
        }
        res = parse_probe_log(Path(args.log).read_text(encoding="utf-8", errors="replace"), meta=meta)
        _dump(res, args.out)
        return 0 if res["valid"] else 1

    if args.cmd == "post-unlock":
        first_lba = int(args.userdata_first_lba, 0) if args.userdata_first_lba else None
        res = check_post_unlock_getvar(
            Path(args.getvar_file).read_text(encoding="utf-8", errors="replace"),
            userdata_first_lba=first_lba,
        )
        ok = res["status"] == "PASS"
        if args.rollback_script:
            rb_path = Path(args.rollback_script)
            rb = check_rollback_script_safety(rb_path.read_text(encoding="utf-8", errors="replace"), rb_path.name)
            res["rollback_safety"] = rb
            ok = ok and rb["safe_to_use"]
        _dump(res, args.out)
        return 0 if ok else 1

    if args.cmd == "preflight":
        res = audit_macos_board(
            Path(args.board_toml).read_text(encoding="utf-8"),
            Path(args.defconfig).read_text(encoding="utf-8"),
        )
        _dump(res, args.out)
        return 0 if res["status"] == "PASS" else 1

    if args.cmd == "root-policies":
        windows = json.loads(Path(args.windows_json).read_text(encoding="utf-8")) if args.windows_json else None
        res = verify_vroot_bundle(
            Path(args.bundle).read_bytes(),
            declared_windows=windows,
            require_header_only=not args.allow_non_header_only,
        )
        _dump(res, args.out)
        return 0 if res["status"] == "PASS_STRUCTURAL" else 1

    if args.cmd == "audit":
        meta = {
            "collection_environment": args.collection_environment,
            "image_sha256": args.image_sha256,
            "time": args.time,
        }
        res = run_readiness_audit(
            board_toml_path=Path(args.board_toml) if args.board_toml else None,
            defconfig_path=Path(args.defconfig) if args.defconfig else None,
            getvar_path=Path(args.getvar) if args.getvar else None,
            probe_log_path=Path(args.probe_log) if args.probe_log else None,
            probe_meta=meta,
            e6_runtime_path=Path(args.e6_runtime) if args.e6_runtime else None,
            vroot_bundle_path=Path(args.vroot_bundle) if args.vroot_bundle else None,
            userdata_first_lba=int(args.userdata_first_lba, 0) if args.userdata_first_lba else None,
        )
        _dump(res, args.out)
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
