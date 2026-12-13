"""Unified readiness audit & post-BL-unlock data ingestion pipeline."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional

from . import CONFIGS_DIR
from .macos_preflight import audit_macos_board
from .memory_e6 import run_e6_runtime_audit, run_e6_static_audit
from .post_unlock_gate import check_post_unlock_getvar
from .probe_parser import parse_probe_log
from .root_policies_audit import verify_vroot_bundle


def run_readiness_audit(
    board_toml_path: Optional[Path] = None,
    defconfig_path: Optional[Path] = None,
    getvar_path: Optional[Path] = None,
    probe_log_path: Optional[Path] = None,
    probe_meta: Optional[Dict[str, Any]] = None,
    e6_runtime_path: Optional[Path] = None,
    vroot_bundle_path: Optional[Path] = None,
    userdata_first_lba: Optional[int] = None,
) -> Dict[str, Any]:
    """Run all available offline and post-unlock real-device checks for yudi."""
    board_path = board_toml_path or (CONFIGS_DIR / "board-macos-26C5035r.toml")
    defcfg_path = defconfig_path or (CONFIGS_DIR / "yudi_macos_26C5035r_defconfig")

    report: Dict[str, Any] = {
        "schema": "yudi-readiness-audit/1",
        "device": "yudi (Xiaomi Pad 6 Max 14)",
        "bootloader_unlocked_declared": True,
        "target_os": "macOS 27.3 (26C5035r)",
        "policy_mode": "owner-signed-root-policies",
        "e6_static": run_e6_static_audit(),
        "macos_preflight": audit_macos_board(
            Path(board_path).read_text(encoding="utf-8"),
            Path(defcfg_path).read_text(encoding="utf-8"),
        ),
    }

    if getvar_path is not None:
        report["post_unlock_getvar"] = check_post_unlock_getvar(
            Path(getvar_path).read_text(encoding="utf-8", errors="replace"),
            userdata_first_lba=userdata_first_lba,
        )
    else:
        report["post_unlock_getvar"] = {
            "status": "PENDING_REAL_DEVICE",
            "reason": "no fastboot getvar all capture supplied",
        }

    if probe_log_path is not None:
        parsed_probe = parse_probe_log(
            Path(probe_log_path).read_text(encoding="utf-8", errors="replace"),
            meta=probe_meta,
        )
        report["probe"] = parsed_probe
    else:
        report["probe"] = {
            "status": "PENDING_REAL_DEVICE",
            "reason": "no yudi-probe-v2/v2.1 transcript supplied",
        }

    if e6_runtime_path is not None:
        rt_json = json.loads(Path(e6_runtime_path).read_text(encoding="utf-8"))
        report["e6_runtime"] = run_e6_runtime_audit(rt_json)
    else:
        report["e6_runtime"] = {
            "status": "PENDING_REAL_DEVICE",
            "reason": "no runtime F1-F9 contract JSON supplied",
        }

    if vroot_bundle_path is not None:
        report["root_policies"] = verify_vroot_bundle(Path(vroot_bundle_path).read_bytes())
    else:
        report["root_policies"] = {
            "status": "PENDING_BUNDLE",
            "reason": "no VROOTB01 bundle supplied",
        }

    hardware_ready = (
        report["post_unlock_getvar"].get("status") == "PASS"
        and report["probe"].get("valid") is True
        and report["probe"].get("evidence", {}).get("F9_run_bound") is True
        and report["e6_runtime"].get("status") == "PASS"
        and report["e6_runtime"].get("hardware_evidence") is True
    )
    preflight_ready = report["macos_preflight"]["status"] == "PASS"
    policy_ready = report["root_policies"].get("status") == "PASS_STRUCTURAL"

    report["summary"] = {
        "hardware_f1_f9_verified": hardware_ready,
        "preflight_11_gates_passed": preflight_ready,
        "vroot_bundle_verified": policy_ready,
        "ready_for_integration_build": hardware_ready and preflight_ready and policy_ready,
        "boot_status": "READY_FOR_CONTROLLED_BRINGUP" if (hardware_ready and preflight_ready and policy_ready) else "DO NOT BOOT",
    }
    return report
